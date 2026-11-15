"""Evidence Records — TR-ESOR/ARS-Anlehnung (ROADMAP v0.2 + M-A-Härtung).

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
- **Imprint-Versionierung (M-A)**: Der TSA-Imprint neuer Records liegt über
  ``sha256(merkle_root ‖ prev_ers_sha256)`` (``imprint_version`` 2) statt
  nur über den Root — jeder Folgerecord ist damit token-evident an seinen
  Vorgänger gebunden: Löschen eines Records bricht die Beweiskette für alle
  späteren Records, deren Token den Vorgänger-Hash impriniert. Bestehende
  Records (Imprint nur über den Root) verifizieren weiterhin und werden als
  ``legacy-imprint`` gekennzeichnet — kein Migrationszwang.
- **Head-Externalisierung (M-A)**: Der ERS-Head (SHA-256 des jüngsten
  Record-Files) wird von ``ers``/``verify --ers``/VDoku/Z7-Report ausgegeben
  und ist vom Betreiber extern abzulegen (Tresor/Druck/Anlage zur VDoku).
  Die interne Kette allein kann das Löschen des JÜNGSTEN Records nicht
  sehen (alle verbleibenden Records bleiben untereinander konsistent) —
  dagegen hilft nur der externe Vergleichswert:
  ``eah archive verify --ers --expect-head <head>`` (Exit 1 bei Abweichung;
  der Leer-Head — keine Records — ist ``EMPTY_ERS_HEAD``).
- **Lücken-Semantik bei korrupten Alt-Records (M-A)**: Korrupte/unkennbare
  Records werden beim Laden übersprungen, aber NICHT mehr still mitgezählt
  (kein fail-open): Ihr Cover-Intervall gilt nur als gedeckt, wenn es aus
  der Record-Kette rekonstruierbar ist UND der zugehörige TSA-Token
  (``ers-NNNNNN.tsr``, gleiche Namenskonvention wie das Record-File)
  existiert — sonst wäre korruptes JSON + gelöschter Token dauerhaft
  „gedeckt", ohne dass ein Beweisstück vorliegt. Start = Ende des letzten
  lesbaren Vorgängers + 1 (der erste Record beginnt strukturell bei 0),
  Ende = Start des nächsten lesbaren Nachfolgers − 1. Sonst bleibt die
  Abdeckung als Lücke offen und der nächste Record beginnt an der kleinsten
  nicht nachweisbar gedeckten Indexposition; notfalls wird bereits
  (vermutlich) Gedecktes erneut gedeckt — niemals umgekehrt eine Lücke
  still gelassen. ``verify_evidence_records`` meldet lesbar/unlesbar
  getrennt und unterscheidet in der CLI-Ausgabe „Lücke → Neuabdeckung im
  nächsten Lauf" von „gedeckt-aber-flagged".
- ``verify_evidence_records`` rekonstruiert je Record den Baum **aus dem
  Live-Index** und prüft: Positionen (append-only-Invariante), Root,
  Token-Imprint (versioniert, s.o.) + CMS-Signatur (opt-in Kette/Widerruf
  wie bei --tsa) und die Record-Kette. Ergebnismodell wie überall: failed
  ist nie still ok.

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
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .gobd import DEFAULT_TSA_URL_FALLBACK, ArchiveStore

ERS_DIR = "evidencerecords"
ERS_SCHEMA = "ers-v1"

# Imprint-Version: 1 = legacy (nur Merkle-Root, Bestands-Records), 2 =
# sha256(merkle_root ‖ prev_ers_sha256) — siehe Modul-Docstring.
IMPRINT_VERSION = 2

# ERS-Head eines leeren Archivs (keine Records): 64×'0' — gleiche
# Genesis-Konvention wie der prev_hash der GoBD-Chain (gobd.GENESIS).
EMPTY_ERS_HEAD = "0" * 64

# Domain-getrennte Hashes (RFC-6962-Stil): Blätter/Nodes sind kollisions-
# sicher unterscheidbar, ein Blatt-Hash kann nie als Node-Hash durchgehen.
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"

ALGORITHM = {
    "leaf": "sha256(0x00 || sha256_hex_ascii)",
    "node": "sha256(0x01 || left || right)",
    "odd_nodes": "duplicated (RFC 6962 style)",
    "digest": "sha256",
    # Imprint-Basen je imprint_version (1 = Bestands-Records, 2 = neu):
    "imprint_v1": "merkle_root (raw 32 bytes) — legacy",
    "imprint_v2": "sha256(merkle_root || prev_ers_sha256_raw32; genesis: 32×0x00)",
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


def _ers_imprint_digest(root_bytes: bytes, prev_ers_sha256: str | None) -> bytes:
    """Imprint-Basis von imprint_version 2 (siehe Modul-Docstring).

    Der Vorgänger-Record-Hash geht als rohe 32-Byte-Digest ein; ohne
    Vorgänger (erster Record) 32 Null-Bytes (Genesis-Konvention). Feste
    32+32-Byte-Struktur → die Basis ist eindeutig zerlegbar, Root und
    prev können einander nicht vortäuschen. Die Länge wird EXPLIZIT
    geprüft (fail-closed mit klarer Meldung) statt still vom Rebuild-Check
    des Verifizierers abhängig zu sein.
    """
    try:
        prev_raw = bytes.fromhex(prev_ers_sha256) if prev_ers_sha256 else b"\x00" * 32
    except ValueError as exc:
        raise ValueError(f"prev_ers_sha256 ist kein gültiger Hex-Digest: {exc}") from exc
    if len(root_bytes) != 32:
        raise ValueError(f"merkle_root ergibt {len(root_bytes)} Bytes statt 32")
    if len(prev_raw) != 32:
        raise ValueError(f"prev_ers_sha256 ergibt {len(prev_raw)} Bytes statt 32")
    return hashlib.sha256(root_bytes + prev_raw).digest()


@dataclass
class ErsResult:
    """Ergebnis eines Record-Laufs (für CLI-Ausgabe + VDoku-fähige Details)."""

    status: str  # ok | empty | nothing_new | tsa_failed
    record_path: str | None = None
    covers: tuple[int, int] | None = None  # (start_index, end_index)
    merkle_root: str | None = None
    error: str | None = None
    tsa_status: str | None = None
    # Hinweis zur Lücken-Semantik (unlesbare Alt-Records), für die CLI-Ausgabe
    note: str | None = None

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


@dataclass
class _RecordFile:
    """Geladener Record: record=None bei korrupt/unkennbar (Grund in error)."""

    path: Path
    record: dict | None
    error: str | None


def _load_record_state(store: ArchiveStore) -> list[_RecordFile]:
    """Tolerantes Laden aller Record-Files, aber ehrlich klassifiziert.

    ``record is None`` = unlesbar (JSON-Fehler, unbekanntes Schema oder
    unbrauchbares covers-Intervall) — solche Records zählen NICHT still
    als Abdeckung, sondern werden als Lücke behandelt (siehe
    ``_covered_positions``) und von verify als FEHLER ausgewiesen.
    """
    state: list[_RecordFile] = []
    for path in _record_paths(store):
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(rec, dict) or rec.get("schema") != ERS_SCHEMA:
                raise ValueError(f"unbekanntes Schema {rec.get('schema')!r}")
            covers = rec.get("covers") or {}
            start, end = covers.get("start_index"), covers.get("end_index")
            if (
                not isinstance(start, int)
                or not isinstance(end, int)
                or end < start
            ):
                raise ValueError("covers-Intervall unlesbar")
            state.append(_RecordFile(path=path, record=rec, error=None))
        except (OSError, ValueError) as exc:
            state.append(_RecordFile(path=path, record=None, error=str(exc)))
    return state


def _token_file_for(record_path: Path) -> Path:
    """TSA-Token-File eines Records (Namenskonvention: <stem>.tsr, wie beim Schreiben)."""
    return record_path.with_suffix(".tsr")


def _reconstructed_interval(state: list[_RecordFile], i: int) -> tuple[int, int] | None:
    """Cover-Intervall des unlesbaren Records an Position i aus der Kette rekonstruiert.

    Start = Ende des letzten lesbaren Vorgängers + 1 (der erste Record
    beginnt strukturell bei 0), Ende = Start des nächsten lesbaren
    Nachfolgers − 1. ``None`` = nicht rekonstruierbar (Lücke).
    """
    if i == 0:
        r_start: int | None = 0
    else:
        pred_end = None
        for j in range(i - 1, -1, -1):
            other = state[j].record
            if other is not None:
                pred_end = int(other["covers"]["end_index"])
                break
        r_start = None if pred_end is None else pred_end + 1
    r_end: int | None = None
    for j in range(i + 1, len(state)):
        other = state[j].record
        if other is not None:
            r_end = int(other["covers"]["start_index"]) - 1
            break
    if r_start is None or r_end is None or r_start > r_end:
        return None
    return r_start, r_end


def _covered_positions(state: list[_RecordFile]) -> set[int]:
    """Nachweisbar durch lesbare Records gedeckte Indexpositionen.

    Lücken-Semantik (M-A, siehe Modul-Docstring): unlesbare Records zählen
    nur, wenn ihr Intervall aus der Record-Kette rekonstruierbar ist UND
    ihr TSA-Token existiert (korruptes JSON + gelöschter Token darf nie
    dauerhaft als "gedeckt" durchgehen).
    """
    covered: set[int] = set()
    for rf in state:
        if rf.record is not None:
            c = rf.record["covers"]
            covered.update(range(int(c["start_index"]), int(c["end_index"]) + 1))
    for i, rf in enumerate(state):
        if rf.record is not None:
            continue
        # Token-Existenz: ohne das Beweisstück (.tsr) ist die rekonstruierte
        # Abdeckung unbelegbar → bewusst als Lücke behandeln (Neuabdeckung
        # im nächsten Lauf), nicht als still gedeckt.
        if not _token_file_for(rf.path).is_file():
            continue
        interval = _reconstructed_interval(state, i)
        if interval is not None:
            covered.update(range(interval[0], interval[1] + 1))
    return covered


def ers_record_summary(store: ArchiveStore) -> dict:
    """ERS-Stand für CLI/VDoku/Z7 (Head-Externalisierung, M-A).

    head_sha256: SHA-256 des jüngsten Record-Files (None: keine Records
        ODER Head-File nicht lesbar — dann steht der Grund in head_error;
        kein Traceback, Verbraucher müssen None handhaben).
    head_error: Lesefehler am Head-File (z. B. PermissionError) oder None.
    readable/unreadable: Zahl der auswertbaren bzw. korrupt/unkennbar
        übersprungenen Records (Lücken-Semantik, siehe Modul-Docstring).
    """
    paths = _record_paths(store)
    state = _load_record_state(store)
    head: str | None = None
    head_error: str | None = None
    if paths:
        try:
            head = hashlib.sha256(paths[-1].read_bytes()).hexdigest()
        except OSError as exc:
            head_error = f"jüngster Record {paths[-1].name} nicht lesbar: {exc}"
    return {
        "head_sha256": head,
        "head_error": head_error,
        "record_count": len(paths),
        "readable": sum(1 for rf in state if rf.record is not None),
        "unreadable": sum(1 for rf in state if rf.record is None),
    }


def build_evidence_record(
    store: ArchiveStore,
    tsa_url: str = DEFAULT_TSA_URL_FALLBACK,
    full: bool = False,
) -> ErsResult:
    """Erzeugt einen Evidence Record (Standard: inkrementell, --full: alles).

    Läuft unter derselben exklusiven Archiv-Sperre wie store() — parallele
    ers-Läufe können sich Seq-Nummer, Vorgänger-Hash und Record-Datei nicht
    gegenseitig überschreiben (der TSA-Aufruf findet wie bei
    store(timestamp=True) unter der Sperre statt; siehe gobd._archive_lock).

    Inkrementeller Start = kleinste Indexposition, die nicht NACHWEISBAR
    durch lesbare Records gedeckt ist (Lücken-Semantik, Modul-Docstring).
    """
    with store._archive_lock():  # noqa: SLF001 — bewusst dieselbe Sperre wie store()
        return _build_evidence_record_locked(store, tsa_url=tsa_url, full=full)


def _build_evidence_record_locked(
    store: ArchiveStore,
    tsa_url: str,
    full: bool,
) -> ErsResult:
    entries = store.list_entries()
    if not entries:
        return ErsResult(status="empty")

    note: str | None = None
    if full:
        start = 0
    else:
        state = _load_record_state(store)
        covered = _covered_positions(state)
        first_uncovered: int | None = next(
            (i for i in range(len(entries)) if i not in covered), None
        )
        unreadable = sum(1 for rf in state if rf.record is None)
        if first_uncovered is None:
            return ErsResult(status="nothing_new", covers=(len(entries), len(entries) - 1))
        start = first_uncovered
        if unreadable:
            missing_token = sum(
                1 for rf in state if rf.record is None and not _token_file_for(rf.path).is_file()
            )
            parts = [f"{unreadable} unlesbare(r) Record(s) übersprungen"]
            if missing_token:
                parts.append(f"{missing_token} davon ohne TSA-Token (.tsr) — deren Cover gilt als Lücke")
            note = (
                "; ".join(parts) + f" — Abdeckung beginnt bei Index {start} "
                "(Lücken-Semantik: unlesbare Records gelten nur als gedeckt, wenn ihr "
                "Token existiert und ihr Intervall aus der Record-Kette rekonstruierbar ist)."
            )
    covered_entries = entries[start:]
    if not covered_entries:
        return ErsResult(status="nothing_new", covers=(start, start - 1))

    leaves = [leaf_hash(e.sha256) for e in covered_entries]
    root = merkle_root(leaves)

    from .timestamping import request_timestamp_for_digest

    # Imprint v2: Root ‖ Vorgänger-Record — jede Folge-Version ist
    # token-evident an ihren Vorgänger gebunden (Modul-Docstring).
    prev_hex = _prev_chain(store)
    imprint = _ers_imprint_digest(root, prev_hex)

    ts = request_timestamp_for_digest(imprint, tsa_url=tsa_url)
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
        "imprint_version": IMPRINT_VERSION,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "covers": {"start_index": start, "end_index": start + len(covered_entries) - 1, "count": len(covered_entries)},
        "entries": [
            {"index": start + i, "doc_id": e.doc_id, "sha256": e.sha256}
            for i, e in enumerate(covered_entries)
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
        "chain_tip": covered_entries[-1].entry_hash,
        "prev_ers_sha256": prev_hex,
    }
    record_path = ers_dir / f"ers-{seq:06d}.json"
    _atomic_write(
        record_path,
        (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
    )
    return ErsResult(
        status="ok",
        record_path=str(record_path),
        covers=(start, start + len(covered_entries) - 1),
        merkle_root=root.hex(),
        tsa_status=ts.status,
        note=note,
    )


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


@dataclass
class ErsVerifyReport:
    """Aggregiertes ERS-Prüfergebnis (Head-Externalisierung, M-A).

    head_sha256: SHA-256 des jüngsten Record-Files (None: keine Records
        oder Head-File nicht lesbar — dann ist head_error gesetzt) —
        vom Betreiber extern ablegen und künftig mit --expect-head vergleichen.
    head_error: Lesefehler am Head-File (z. B. PermissionError) — fail-closed
        statt Traceback; die CLI behandelt ihn wie eine nicht bestandene Prüfung.
    readable/unreadable: auswertbare vs. korrupt/unkennbar übersprungene
        Records; unlesbare erscheinen zusätzlich als FEHLER in results.
    unreadable_gaps: Zahl der unlesbaren Records, deren Cover als LÜCKE
        gilt (Token fehlt oder Intervall nicht rekonstruierbar) — die CLI
        unterscheidet damit "Lücke → Neuabdeckung im nächsten Lauf" von
        "gedeckt-aber-flagged".
    """

    results: list[ErsVerification] = field(default_factory=list)
    head_sha256: str | None = None
    head_error: str | None = None
    readable: int = 0
    unreadable: int = 0
    unreadable_gaps: int = 0

    @property
    def ok(self) -> bool:
        return all(v.ok for v in self.results) and self.unreadable == 0


def _imprint_digest_for_record(rec: dict) -> bytes:
    """Imprint-Basis eines Records gemäß seiner imprint_version.

    Raise ValueError mit klarer Meldung bei unbrauchbarer Basis (kein
    gültiger 32-Byte-Hex-Digest für merkle_root/prev_ers_sha256) —
    fail-closed, statt still None zu liefern und nur vom Rebuild-Check
    des Verifizierers abhängig zu sein.
    """
    try:
        root_bytes = bytes.fromhex(rec.get("merkle_root") or "")
    except ValueError as exc:
        raise ValueError(f"merkle_root ist kein gültiger Hex-Digest: {exc}") from exc
    if len(root_bytes) != 32:
        raise ValueError(f"merkle_root ergibt {len(root_bytes)} Bytes statt 32")
    if rec.get("imprint_version", 1) == IMPRINT_VERSION:
        return _ers_imprint_digest(root_bytes, rec.get("prev_ers_sha256"))
    return root_bytes  # legacy (imprint_version 1 / ohne Feld)


def verify_evidence_records(
    store: ArchiveStore,
    trust_roots: Sequence[bytes | str | Path] | None = None,
    check_revocation: bool = False,
) -> ErsVerifyReport:
    """Prüft alle Records gegen den Live-Index und die TSA-Signaturen.

    Positionen müssen exakt zur append-only-Reihenfolge passen (Index-
    Manipulationen zwischen zwei Records werden so sichtbar), der Root
    wird aus den Live-Belegen nachgebaut, der Token-Imprint versions-
    abhängig geprüft (v2: Root ‖ Vorgänger-Record; Bestands-Records ohne
    ``imprint_version``: nur Root → 'legacy-imprint'; unbekannte Version
    → failed) und die Record-Kette verifiziert. Rückgabe als Report mit
    Head-Hash und lesbar/unlesbar-Quote (siehe ErsVerifyReport).
    """
    from .timestamping import verify_token_for_digest

    entries = store.list_entries()
    paths = _record_paths(store)
    head_sha256: str | None = None
    head_error: str | None = None
    if paths:
        try:
            head_sha256 = hashlib.sha256(paths[-1].read_bytes()).hexdigest()
        except OSError as exc:  # z. B. PermissionError — sauberer Verify-Fehler statt Traceback
            head_error = f"jüngster Record {paths[-1].name} nicht lesbar: {exc}"
    report = ErsVerifyReport(head_sha256=head_sha256, head_error=head_error)
    prev_sha: str | None = None

    for path in paths:
        v = ErsVerification(record=str(path), status="ok")
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            v.status = "failed"
            v.errors.append(f"Record nicht lesbar: {exc}")
            report.results.append(v)
            report.unreadable += 1
            continue
        report.readable += 1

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

        # TSA-Token: Imprint (versioniert) + CMS-Signatur (opt-in Kette/Widerruf)
        token_rel = rec.get("tsa_token")
        token_path = store.root / token_rel if token_rel else None
        if not token_rel or not (token_path and token_path.is_file()):
            v.status = "failed"
            v.errors.append(f"TSA-Token fehlt: {token_rel}")
            v.detail["tsa"] = "fehlend"
            report.results.append(v)
            continue

        imprint_version = rec.get("imprint_version", 1)
        digest: bytes | None
        if imprint_version in (IMPRINT_VERSION, 1):
            v.detail["imprint"] = (
                "imprint-v2" if imprint_version == IMPRINT_VERSION else "legacy-imprint"
            )
            try:
                digest = _imprint_digest_for_record(rec)
            except ValueError as exc:
                # Fail-closed: unbrauchbare Imprint-Basis ist ein klarer
                # Prüffehler (Längen/Hex-Verstoß), kein stiller Verzicht auf
                # den Imprint-Abgleich.
                digest = None
                v.errors.append(f"Imprint-Basis unbrauchbar: {exc}")
        else:
            v.detail["imprint"] = f"unbekannt (imprint_version={imprint_version!r})"
            v.errors.append(
                f"Unbekannte imprint_version {imprint_version!r} — Token-Imprint nicht prüfbar"
            )
            digest = None

        try:
            tv = verify_token_for_digest(
                token_path.read_bytes(), digest if digest is not None else b"",
                trust_roots=trust_roots, check_revocation=check_revocation,
            )
            if digest is None:
                # Imprint-Basis fehlt/unlesbar — der Vergleich ist ausdrücklich
                # NICHT auswertbar (Fehler ist bereits gesetzt), die CMS-Signatur
                # bleibt unabhängig davon prüfbar.
                tv.hash_match = None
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
                v.errors.append(
                    "Token-Imprint passt nicht (Root bzw. Root ‖ Vorgänger-Record)"
                )
            if tv.chain_ok is False:
                v.errors.append(f"Zertifikatskette fehlgeschlagen: {tv.chain_detail}")
            if tv.revocation == "failed":
                v.errors.append(f"Widerrufsprüfung fehlgeschlagen: {tv.revocation_detail}")
        except (ValueError, TypeError) as exc:
            v.errors.append(f"Token-Prüfung nicht auswertbar: {exc}")

        if v.errors:
            v.status = "failed"
        report.results.append(v)

    # Lücken-Sicht auch im Verify (Token-Existenz-Semantik): unlesbare
    # Records zählen als gedeckt nur mit Token + rekonstruierbarem Intervall —
    # die CLI leitet daraus "Lücke → Neuabdeckung" vs. "gedeckt-aber-flagged" ab.
    state = _load_record_state(store)
    for i, rf in enumerate(state):
        if rf.record is None and (
            not _token_file_for(rf.path).is_file()
            or _reconstructed_interval(state, i) is None
        ):
            report.unreadable_gaps += 1

    return report


def anchor_ers_head(
    head: str,
    *,
    anchor_file: str | Path | None = None,
    anchor_webhook: str | None = None,
    timeout: float = 10.0,
    extra: dict | None = None,
) -> dict:
    """Sichert einen ERS-Head extern (append-only JSONL-Datei und/oder HTTP-Webhook).

    Rückgabe: Dict mit ``file``/``webhook`` Status-Einträgen (``ok`` | ``error``);
    fail-open, Fehler werden sichtbar zurückgegeben, niemals still geschluckt.
    """
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    payload: dict = {"ts": ts, "ers_head": head}
    if extra:
        payload.update(extra)
    out: dict = {"ers_head": head}

    if anchor_file is not None:
        p = Path(anchor_file)
        try:
            p.parent.mkdir(parents=True, exist_ok=True)
            with p.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, ensure_ascii=False) + "\n")
            out["file"] = {"status": "ok", "path": str(p)}
        except OSError as exc:
            out["file"] = {"status": "error", "path": str(p), "detail": str(exc)}

    if anchor_webhook is not None:
        if not anchor_webhook.startswith(("http://", "https://")):
            out["webhook"] = {
                "status": "error",
                "url": anchor_webhook,
                "detail": "nur http:// oder https:// erlaubt",
            }
        else:
            req = urllib.request.Request(
                anchor_webhook,
                data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    out["webhook"] = {"status": "ok", "url": anchor_webhook, "http_status": resp.status}
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                out["webhook"] = {"status": "error", "url": anchor_webhook, "detail": str(exc)}

    return out


def read_latest_anchor_head(anchor_file: str | Path) -> str | None:
    """Liest den jüngsten gültigen ``ers_head`` aus einer externen Anker-JSONL."""
    p = Path(anchor_file)
    if not p.is_file():
        return None
    latest: str | None = None
    try:
        with p.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                head = (rec or {}).get("ers_head")
                if isinstance(head, str) and len(head) == 64 and all(c in "0123456789abcdef" for c in head.lower()):
                    latest = head.lower()
    except OSError:
        return None
    return latest
