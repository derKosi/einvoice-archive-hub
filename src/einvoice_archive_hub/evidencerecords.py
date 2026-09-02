"""Evidence Records — TR-ESOR/ARS-Anlehnung (ROADMAP v0.2, bewusst "Anlehnung").

Periodische Beweisrecords über den Archivindex (RFC-4998-Gedanke, vereinfacht
und explizit dokumentiert statt voller TR-ESOR-Konformität):

- Je Lauf (Standard: **inkrementell**, nur neue Indexeinträge) wird ein
  **Merkle-Baum** über die SHA-256 der abgedeckten Belege gebaut und der
  Merkle-Root per RFC-3161-TSA zeitgestempelt (gleiche TSA-Infrastruktur wie
  der Dokument-Zeitstempel). Record + Token landen append-only in
  ``evidencerecords/`` (ers-000001.json/.tsr, …).
- Records sind **verkettet** (prev_ers_sha256) und verankern zusätzlich den
  Hash-Chain-Tip (chain_tip) zum Erzeugungszeitpunkt — ERS und GoBD-Chain
  belegen sich gegenseitig.
- ``verify_evidence_records`` rekonstruiert je Record den Baum **aus dem
  Live-Index** und prüft: Positionen (append-only-Invariante), Root,
  Token-Imprint + CMS-Signatur (opt-in Kette/Widerruf wie bei --tsa) und die
  Record-Kette. Ergebnismodell wie überall: failed ist nie still ok.

Bewusste Vereinfachungen gegenüber RFC 4998/TR-ESOR (dokumentiert, nicht
verschwiegen): keine einzelnen Audit-Paths (Verifikation rechnet den
vollständigen Baum nach — für unseren Anwendungsfall strikt stärker), keine
Reduktions-/Renewal-Kaskade pro Blatt, SHA-256 als einzige Kryptosuite.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .gobd import DEFAULT_TSA_URL_FALLBACK, ArchiveStore

ERS_DIR = "evidencerecords"
ERS_SCHEMA = "ers-v1"

# Domain-getrennte Hashes (RFC-6962-Stil): Blätter/Nodes sind kollisions-
# sicher unterscheidbar, ein Blatt-Hash kann nie als Node-Hash durchgehen.
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"

ALGORITHM = {
    "leaf": "sha256(0x00 || sha256_hex_ascii)",
    "node": "sha256(0x01 || left || right)",
    "odd_nodes": "duplicated (RFC 6962 style)",
    "digest": "sha256",
}


def leaf_hash(sha256_hex: str) -> bytes:
    """Blatt-Hash über den dokumentierten Beleg-Hash (hex, lowercase)."""
    return hashlib.sha256(_LEAF_PREFIX + sha256_hex.lower().encode("ascii")).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def merkle_root(leaves: list[bytes]) -> bytes:
    """Root über Blatt-Hashes; ungerade Restknoten werden dupliziert (RFC 6962)."""
    if not leaves:
        raise ValueError("Merkle-Baum braucht mindestens ein Blatt")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


@dataclass
class ErsResult:
    """Ergebnis eines Record-Laufs (für CLI-Ausgabe + VDoku-fähige Details)."""

    status: str  # ok | empty | nothing_new | tsa_failed
    record_path: str | None = None
    covers: tuple[int, int] | None = None  # (start_index, end_index)
    merkle_root: str | None = None
    error: str | None = None
    tsa_status: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def _record_paths(store: ArchiveStore) -> list[Path]:
    d = store.root / ERS_DIR
    if not d.is_dir():
        return []
    return sorted(d.glob("ers-*.json"))


def _next_seq(store: ArchiveStore) -> int:
    paths = _record_paths(store)
    if not paths:
        return 1
    try:
        return int(paths[-1].stem.split("-")[1]) + 1
    except (IndexError, ValueError):
        return len(paths) + 1


def _prev_chain(store: ArchiveStore) -> str | None:
    paths = _record_paths(store)
    if not paths:
        return None
    return hashlib.sha256(paths[-1].read_bytes()).hexdigest()


def build_evidence_record(
    store: ArchiveStore,
    tsa_url: str = DEFAULT_TSA_URL_FALLBACK,
    full: bool = False,
) -> ErsResult:
    """Erzeugt einen Evidence Record (Standard: inkrementell, --full: alles)."""
    entries = store.list_entries()
    if not entries:
        return ErsResult(status="empty")

    start = 0 if full else len(_load_covered_count(store))
    covered = entries[start:]
    if not covered:
        return ErsResult(status="nothing_new", covers=(start, start - 1))

    leaves = [leaf_hash(e.sha256) for e in covered]
    root = merkle_root(leaves)

    from .timestamping import request_timestamp_for_digest

    ts = request_timestamp_for_digest(root, tsa_url=tsa_url)
    if not ts.ok or not ts.token_bytes:
        return ErsResult(
            status="tsa_failed",
            error=ts.error or "TSA hat keinen Token geliefert",
            tsa_status=ts.status,
        )

    seq = _next_seq(store)
    ers_dir = store.root / ERS_DIR
    ers_dir.mkdir(parents=True, exist_ok=True)
    token_rel = f"{ERS_DIR}/ers-{seq:06d}.tsr"
    _atomic_write(ers_dir / f"ers-{seq:06d}.tsr", ts.token_bytes)

    record = {
        "schema": ERS_SCHEMA,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "covers": {"start_index": start, "end_index": start + len(covered) - 1, "count": len(covered)},
        "entries": [
            {"index": start + i, "doc_id": e.doc_id, "sha256": e.sha256}
            for i, e in enumerate(covered)
        ],
        "algorithm": ALGORITHM,
        "merkle_root": root.hex(),
        "tsa_token": token_rel,
        "tsa": {
            "status": ts.status,
            "gen_time": ts.gen_time.isoformat() if ts.gen_time else None,
            "serial": ts.serial,
            "signature_ok": ts.signature_ok,
            "cert_subject": ts.cert_subject,
        },
        "chain_tip": covered[-1].entry_hash,
        "prev_ers_sha256": _prev_chain(store),
    }
    record_path = ers_dir / f"ers-{seq:06d}.json"
    _atomic_write(
        record_path,
        (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    return ErsResult(
        status="ok",
        record_path=str(record_path),
        covers=(start, start + len(covered) - 1),
        merkle_root=root.hex(),
        tsa_status=ts.status,
    )


def _load_covered_count(store: ArchiveStore) -> list[int]:
    """Bereits durch Records abgedeckte Indexpositionen (inkrementeller Start)."""
    covered: list[int] = []
    for path in _record_paths(store):
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
            c = rec.get("covers") or {}
            covered.extend(range(int(c["start_index"]), int(c["end_index"]) + 1))
        except (OSError, ValueError, KeyError, TypeError):
            continue  # Korrupte Records blockieren keine neuen Läufe (fail-open)
    return covered


def _atomic_write(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)


@dataclass
class ErsVerification:
    """Prüf-Ergebnis eines Records (Philosophie wie verify_timestamps)."""

    record: str
    status: str  # ok | failed
    detail: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.status == "ok"


def verify_evidence_records(
    store: ArchiveStore,
    trust_roots: Sequence[bytes | str | Path] | None = None,
    check_revocation: bool = False,
) -> list[ErsVerification]:
    """Prüft alle Records gegen den Live-Index und die TSA-Signaturen.

    Positionen müssen exakt zur append-only-Reihenfolge passen (Index-
    Manipulationen zwischen zwei Records werden so sichtbar), der Root
    wird aus den Live-Belegen nachgebaut, der Token-Imprint gegen den
    Root geprüft (Kette/Widerruf opt-in) und die Record-Kette verifiziert.
    """
    from .timestamping import verify_token_for_digest

    entries = store.list_entries()
    results: list[ErsVerification] = []
    prev_sha: str | None = None

    for path in _record_paths(store):
        v = ErsVerification(record=str(path), status="ok")
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            v.status = "failed"
            v.errors.append(f"Record nicht lesbar: {exc}")
            results.append(v)
            continue

        if rec.get("schema") != ERS_SCHEMA:
            v.errors.append(f"Unbekanntes Schema {rec.get('schema')!r}")

        # Record-Kette: prev_ers_sha256 muss auf den Vorgänger passen
        expected_prev = prev_sha
        if rec.get("prev_ers_sha256") != expected_prev:
            v.errors.append(
                "Record-Kette gebrochen: prev_ers_sha256 passt nicht zum Vorgänger"
            )
        prev_sha = hashlib.sha256(path.read_bytes()).hexdigest()

        entries_rec = rec.get("entries") or []
        covers = rec.get("covers") or {}
        start, end = covers.get("start_index"), covers.get("end_index")
        if not isinstance(start, int) or not isinstance(end, int) or len(entries_rec) != end - start + 1:
            v.errors.append("covers/entries inkonsistent")
        else:
            # Interne Konsistenz: Root aus den Record-Einträgen nachbauen
            try:
                root = merkle_root([leaf_hash(item["sha256"]) for item in entries_rec])
                if root.hex() != rec.get("merkle_root"):
                    v.errors.append("Merkle-Root passt nicht zum nachgebauten Baum")
            except (KeyError, TypeError, ValueError) as exc:
                v.errors.append(f"Record-Einträge nicht auswertbar: {exc}")
            # Append-only-Invariante: Positionen müssen zum Live-Index passen
            for i, item in enumerate(entries_rec):
                pos = start + i
                live = entries[pos] if pos < len(entries) else None
                if live is None or live.doc_id != item.get("doc_id") or live.sha256 != item.get("sha256"):
                    v.errors.append(
                        f"Index-Position {pos} passt nicht (live={getattr(live, 'sha256', None)}, "
                        f"record={item.get('sha256')})"
                    )
                    break

        # TSA-Token: Imprint gegen Root + CMS-Signatur (opt-in Kette/Widerruf)
        token_rel = rec.get("tsa_token")
        token_path = store.root / token_rel if token_rel else None
        if not token_rel or not (token_path and token_path.is_file()):
            v.status = "failed"
            v.errors.append(f"TSA-Token fehlt: {token_rel}")
            v.detail["tsa"] = "fehlend"
            results.append(v)
            continue
        try:
            root_bytes = bytes.fromhex(rec.get("merkle_root") or "")
            tv = verify_token_for_digest(
                token_path.read_bytes(), root_bytes,
                trust_roots=trust_roots, check_revocation=check_revocation,
            )
            v.detail["tsa"] = {
                "signature_ok": tv.signature_ok,
                "hash_match": tv.hash_match,
                "chain_ok": tv.chain_ok,
                "revocation": tv.revocation,
                "gen_time": tv.gen_time.isoformat() if tv.gen_time else None,
            }
            # tsa-Block des Records gegen den Token binden (serial/gen_time
            # sind fälschungssicher im Token) — Metadaten-Manipulation fällt auf.
            rec_tsa = rec.get("tsa") or {}
            if rec_tsa.get("serial") != tv.serial:
                v.errors.append("Record-tsa.serial passt nicht zum Token")
            if rec_tsa.get("gen_time") != (tv.gen_time.isoformat() if tv.gen_time else None):
                v.errors.append("Record-tsa.gen_time passt nicht zum Token")
            if tv.signature_ok is False:
                v.errors.append("CMS-Signatur des Tokens ungültig")
            if tv.hash_match is False:
                v.errors.append("Token-Imprint passt nicht zum Merkle-Root")
            if tv.chain_ok is False:
                v.errors.append(f"Zertifikatskette fehlgeschlagen: {tv.chain_detail}")
            if tv.revocation == "failed":
                v.errors.append(f"Widerrufsprüfung fehlgeschlagen: {tv.revocation_detail}")
        except (ValueError, TypeError) as exc:
            v.errors.append(f"Token-Prüfung nicht auswertbar: {exc}")

        if v.errors:
            v.status = "failed"
        results.append(v)

    return results
