"""GoBD-orientierter Archiv-Store.

Eigenschaften:
- Unveränderlichkeit: Jedes Dokument wird als Content-Addressed Blob
  (SHA-256) gespeichert; Metadaten sind append-only (JSONL-Index).
- Hash-Chain: Jeder Index-Eintrag verknüpft sich mit dem vorherigen
  Eintrags-Hash (Tamper-Evidenz, Verfahrensdokumentations-freundlich).
- XML-native: Original-XML wird vollständig erhalten und zusätzlich
  ein strukturierter Business-Index (Strukturdaten) abgelegt.
- PDF-Persistenz: Optionale PDF-Repräsentation (z. B. ZUGFeRD-PDF)
  wird als eigener SHA-256-Blob abgelegt und im Entry referenziert
  (gleiche Metadaten-Konvention wie der PDF-Ingest in cli.py).
- Robustheit: Korrupte/abgeschnittene Index-Zeilen werden toleranter
  geladen, in Quarantäne (index.quarantine.jsonl) verschoben und von
  verify_chain() präzise gemeldet. store() läuft unter exklusiver
  Dateisperre (flock, index.lock) gegen parallele Schreiber.
- Deep-Verifikation: verify_chain(deep=True) hasht zusätzlich alle
  Content-Blobs nach (XML-Blob + referenzierte PDF-Blobs).

Bewusste Grenzen: Keine qualifizierten Zeitstempel (eIDAS) und keine
TR-ESOR-Einbettung (siehe ROADMAP.md). RFC-3161-Zeitstempel werden mit
ihrer CMS-Signatur gegen das im Token enthaltene TSA-Zertifikat geprüft
(timestamping.py); Zertifikatskette (Trust-Anker) und Widerrufsprüfung
(CRL/OCSP) sind opt-in über verify_timestamps()/`eah archive verify --tsa`
 verfügbar. Die Hash-Chain beweist Integrität ab Aufnahmezeit.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import tempfile
import time
from contextlib import contextmanager
from dataclasses import MISSING, asdict, dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path

try:
    import fcntl  # POSIX
except ImportError:  # Nicht-POSIX (z. B. Windows)
    fcntl = None  # type: ignore[assignment]

try:
    import msvcrt  # Windows
except ImportError:
    msvcrt = None  # type: ignore[assignment]

GENESIS = "0" * 64
DEFAULT_TSA_URL_FALLBACK = "https://freetsa.org/tsr"
SCHEMA_VERSION = "1"
LOCK_NAME = "index.lock"
QUARANTINE_NAME = "index.quarantine.jsonl"
CACHE_NAME = "index.cache.sqlite"
CACHE_VERSION = "1"
# 30 s statt 10 s: store() hält die Sperre über den optionalen
# RFC-3161-TSA-Netzwerkaufruf (timeout ≈ 20 s, siehe timestamping.py);
# Begründung siehe _archive_lock-Docstring.
LOCK_TIMEOUT_S = 30.0
LOCK_POLL_S = 0.05


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    """SHA-256 einer Datei, streaming (große Blobs ohne RAM-Druck)."""
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class ArchiveEntry:
    doc_id: str
    sha256: str
    received_at: str
    scenario: str | None
    spec_id: str | None
    valid: bool
    finding_count: int
    filename: str
    business: dict = field(default_factory=dict)
    prev_hash: str = GENESIS
    entry_hash: str = ""
    schema_version: str = SCHEMA_VERSION

    def compute_hash(self) -> str:
        """SHA-256 über die Hash-Basis des Eintrags (Schema v1).

        Hash-Basis-Entscheidung (schema_version): Das Feld schema_version
        ist bewusst NICHT Teil der v1-Hash-Basis. Die Basis ist damit
        byte-identisch zur historischen (vor Einführung des Feldes), und
        Bestandsarchive ohne schema_version verifizieren unverändert.
        Eine künftige Schema-Version 2 darf die Basis NICHT still ändern,
        sondern muss sie versionieren (z. B. "hash_version" in den Payload
        aufnehmen oder einen neuen Feldnamen einführen).
        """
        payload = json.dumps(
            {
                "doc_id": self.doc_id,
                "sha256": self.sha256,
                "received_at": self.received_at,
                "scenario": self.scenario,
                "spec_id": self.spec_id,
                "valid": self.valid,
                "business": self.business,
                "prev_hash": self.prev_hash,
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# Bekannte bzw. Pflicht-Felder (für tolerantes Laden: unbekannte
# zukünftige JSON-Felder werden ignoriert, fehlende Pflichtfelder
# führen in die Quarantäne statt zum Crash).
_ENTRY_FIELD_NAMES = frozenset(f.name for f in fields(ArchiveEntry))
_ENTRY_REQUIRED_FIELDS = frozenset(
    f.name
    for f in fields(ArchiveEntry)
    if f.default is MISSING and f.default_factory is MISSING
)


@contextmanager
def _exclusive_file_lock(lock_path: Path, timeout: float = LOCK_TIMEOUT_S):
    """Exklusive Dateisperre auf einem Lock-File — Grundmechanik von
    ``ArchiveStore._archive_lock``, auch ohne Store-Objekt nutzbar (z. B.
    Mandanten-Gate in cli.py, das VOR jedem Store-Konstruktor laufen muss).

    POSIX nutzt ``fcntl.flock``; Windows fällt auf ``msvcrt.locking`` zurück.
    Systeme ohne beide Mechanismen werfen einen harten RuntimeError.
    """
    if fcntl is None and msvcrt is None:
        raise RuntimeError(
            "Exklusive Archiv-Sperre benötigt POSIX (fcntl.flock) oder "
            "Windows (msvcrt.locking); auf diesem System nicht verfügbar — "
            "Schreibzugriff wird verweigert."
        )
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                if fcntl is not None:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    assert msvcrt is not None
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
                break
            except OSError as err:
                if time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"Archiv-Sperre {lock_path} nicht innerhalb "
                        f"von {timeout:.1f}s erhalten"
                    ) from err
                time.sleep(LOCK_POLL_S)
        try:
            yield
        finally:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)
            else:
                assert msvcrt is not None
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
    finally:
        os.close(fd)


class ArchiveStore:
    """Dateisystem-basierter, append-only Archivspeicher."""

    INDEX_NAME = "index.jsonl"

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.blobs = self.root / "blobs"
        self.index_path = self.root / self.INDEX_NAME
        self.views = self.root / "views"
        self.lock_path = self.root / LOCK_NAME
        self.quarantine_path = self.root / QUARANTINE_NAME
        self.cache_path = self.root / CACHE_NAME
        for d in (self.blobs, self.views):
            d.mkdir(parents=True, exist_ok=True)

    # ---------- Basis ----------

    @contextmanager
    def _archive_lock(self, timeout: float = LOCK_TIMEOUT_S):
        """Exklusive Dateisperre (flock) um die Mutationssequenz von store().

        Design: nicht-blockierendes flock in Poll-Loop mit Timeout statt
        blockierendem flock. Begründung: blockierendes flock kennt kein
        Timeout — ein hängender Schreiber (gestoppter Prozess, NFS) würde
        CLI/Web-UI dauerhaft anhalten. Bei Append-Zeiten im Millisekunden-
        bereich ist das 50-ms-Polling praktisch konfliktfrei und die
        CPU-Last vernachlässigbar. flock wirkt pro offenem Dateideskriptor
        und damit zuverlässig zwischen Prozessen und Threads.

        Timeout 30 s (früher 10 s): Unter der Sperre laufen neben dem
        Index-Append auch das optionale HTML-View-Rendering und der
        opt-in RFC-3161-TSA-Netzwerkaufruf (request_timestamp mit
        timeout ≈ 20 s, siehe timestamping.py). Ein paralleler Schreiber
        muss diesen Worst Case abwarten können; mit 10 s scheiterte er
        mit TimeoutError, obwohl nur legitim gewartet wurde (keine
        Korruption, aber vermeidbare Fehlschläge). Bewusste Alternative:
        Den TSA-Aufruf NICHT vor die Sperre verlagern — der
        Idempotenz-Check gegen Duplikate läuft unter Sperre, ein
        vorgelagerter TSA-Aufruf würde für Duplikate unnötig
        TSA-Token einkaufen und die Mutationssequenz (prev_hash-Ermittlung
        + Append müssen atomar bleiben) umstrukturieren; dieses
        Umbau-Risiko ist größer als der Nutzen eines kürzeren
        Warte-Fensters.

        Auf Nicht-POSIX-Systemen (kein fcntl, z. B. Windows) bewusst harter
        RuntimeError statt stiller Degradation: GoBD-Integrität geht vor
        Verfügbarkeit.
        """
        with _exclusive_file_lock(self.lock_path, timeout):
            yield

    @staticmethod
    def _quarantine_record(lineno: int, line: str, reason: str) -> dict:
        return {
            "line": lineno,
            "reason": reason,
            "raw": line[:500],
            "raw_sha256": hashlib.sha256(line.encode("utf-8")).hexdigest(),
        }

    def _write_quarantine(self, records: list[dict]) -> None:
        """Hängt neue Quarantäne-Records append-only an (Dedup per raw_sha256).

        Best effort: Auf read-only-Medien wird die Datei übersprungen,
        statt Lesezugriffe (list/query/verify) scheitern zu lassen.
        """
        if not records:
            return
        try:
            seen = set()
            if self.quarantine_path.exists():
                with self.quarantine_path.open("r", encoding="utf-8") as fh:
                    for raw in fh:
                        try:
                            seen.add(json.loads(raw).get("raw_sha256"))
                        except ValueError:
                            continue
            with self.quarantine_path.open("a", encoding="utf-8") as fh:
                for rec in records:
                    if rec["raw_sha256"] in seen:
                        continue
                    seen.add(rec["raw_sha256"])
                    out = dict(rec)
                    out["recorded_at"] = _utcnow_iso()
                    fh.write(json.dumps(out, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _read_index(self) -> tuple[list[ArchiveEntry], list[dict]]:
        """Tolerantes Laden: (gültige Einträge, Quarantäne-Records).

        - Korrupte/abgeschnittene Zeilen und Einträge ohne Pflichtfelder
          werden übersprungen, gesammelt und in die Quarantäne-Datei
          geschrieben (statt zu crashen).
        - Reine Leerzeilen sind kein Fehler und werden still übersprungen
          (Doppel-Newlines/Zeilenumbrüche sind kein Korruptionsfall).
        - Unbekannte zukünftige JSON-Felder werden ignoriert.
        """
        if not self.index_path.exists():
            return [], []
        entries: list[ArchiveEntry] = []
        quarantine: list[dict] = []
        with self.index_path.open("r", encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, start=1):
                line = raw.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except ValueError as exc:  # json.JSONDecodeError erbt von ValueError
                    quarantine.append(
                        self._quarantine_record(lineno, line, f"ungültiges JSON: {exc}")
                    )
                    continue
                if not isinstance(d, dict):
                    quarantine.append(
                        self._quarantine_record(lineno, line, "JSON ist kein Objekt")
                    )
                    continue
                filtered = {k: v for k, v in d.items() if k in _ENTRY_FIELD_NAMES}
                missing = sorted(_ENTRY_REQUIRED_FIELDS - filtered.keys())
                if missing:
                    quarantine.append(
                        self._quarantine_record(
                            lineno, line, "fehlende Pflichtfelder: " + ", ".join(missing)
                        )
                    )
                    continue
                if not isinstance(filtered.get("business", {}), dict):
                    quarantine.append(
                        self._quarantine_record(lineno, line, "business ist kein Objekt")
                    )
                    continue
                try:
                    entries.append(ArchiveEntry(**filtered))
                except TypeError as exc:
                    quarantine.append(
                        self._quarantine_record(lineno, line, f"Eintrag unlesbar: {exc}")
                    )
        self._write_quarantine(quarantine)
        return entries, quarantine

    def _load_entries(self) -> list[ArchiveEntry]:
        entries, _quarantine = self._read_index()
        return entries

    def _append_entry(self, entry: ArchiveEntry) -> None:
        with self.index_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")

    def _verify_blobs(self, entry: ArchiveEntry) -> list[str]:
        """Deep-Check eines Eintrags: XML-Blob + referenzierte PDF-Blobs."""
        errors: list[str] = []
        xml_path = self.blobs / f"{entry.sha256}.xml"
        if not xml_path.exists():
            errors.append(
                f"Blob fehlt: {entry.doc_id} "
                f"(erwartet sha256={entry.sha256} als {xml_path.name})"
            )
        else:
            actual = _sha256_file(xml_path)
            if actual != entry.sha256:
                errors.append(
                    f"Blob verändert: {entry.doc_id} "
                    f"(erwartet sha256={entry.sha256}, gefunden {actual})"
                )
        biz = entry.business or {}
        pdf_ref = biz.get("pdf_blob")
        if pdf_ref:
            pdf_ref = str(pdf_ref)
            pdf_path = self.root / pdf_ref
            expected = biz.get("pdf_sha256") or Path(pdf_ref).stem
            if not pdf_path.exists():
                errors.append(
                    f"PDF-Blob fehlt: {entry.doc_id} "
                    f"({pdf_ref}, erwartet sha256={expected})"
                )
            else:
                actual = _sha256_file(pdf_path)
                if actual != expected:
                    errors.append(
                        f"PDF-Blob verändert: {entry.doc_id} "
                        f"({pdf_ref}, erwartet sha256={expected}, gefunden {actual})"
                    )
        return errors

    def verify_chain(self, deep: bool = False) -> tuple[bool, str | None]:
        """Prüft die komplette Hash-Chain. Rückgabe: (ok, Fehlermeldung).

        deep=False (Default): nur die Index-Chain (Eintrags-Hashes,
        Verkettung, schema_version) sowie beschädigte Index-Zeilen, die
        in Quarantäne mussten — Blob-Inhalte werden nicht geprüft.
        deep=True: zusätzlich werden alle Content-Blobs neu gehasht und
        gegen entry.sha256 (XML) bzw. die referenzierten PDF-Blob-Hashes
        (business["pdf_blob"] / business["pdf_sha256"]) verglichen;
        fehlende/veränderte Blobs werden mit doc_id + erwartetem SHA-256
        gemeldet.

        Die Fehlermeldung enthält alle gefundenen Brüche ("; "-getrennt);
        die Aufrufer-Signatur (ok, err) bleibt kompatibel.
        """
        errors: list[str] = []
        entries, quarantined = self._read_index()
        if quarantined:
            details = "; ".join(
                f"Zeile {q['line']}: {q['reason']}" for q in quarantined
            )
            errors.append(
                f"{len(quarantined)} beschädigte Index-Zeile(n) in Quarantäne: {details}"
            )
        prev = GENESIS
        for entry in entries:
            if entry.schema_version != SCHEMA_VERSION:
                errors.append(
                    f"Unbekannte schema_version {entry.schema_version!r} bei {entry.doc_id}"
                )
            if entry.prev_hash != prev:
                errors.append(
                    f"Chain-Bruch bei {entry.doc_id}: prev_hash passt nicht "
                    f"(erwartet {prev[:12]}…, gefunden {entry.prev_hash[:12]}…)"
                )
            if entry.compute_hash() != entry.entry_hash:
                errors.append(f"Eintrag manipuliert: {entry.doc_id}")
            prev = entry.entry_hash
            if deep:
                errors.extend(self._verify_blobs(entry))
        if errors:
            return False, "; ".join(errors)
        return True, None

    # ---------- Aufnahme ----------

    def verify_timestamps(
        self,
        trust_roots: list[bytes | str | Path] | None = None,
        check_revocation: bool = False,
    ) -> list[dict]:
        """Prüft alle gespeicherten Zeitstempel-Token gegen ihre Belege.

        Je Eintrag mit Token (business["ts_token"]): Imprint-Abgleich und
        CMS-Signatur, optional Zertifikatskette (trust_roots) und
        Widerrufsprüfung (check_revocation) — via timestamping.verify_token.
        Der Index bleibt unangetastet (append-only); die Ergebnisse sind
        flüchtig und werden über `eah archive verify --tsa` ausgewiesen.

        Aggregation je Beleg als worst-of:
        "failed" (Imprint-/Signatur-/Kettenprüfung fehlgeschlagen oder
        Token widerrufen) > "unbekannt" (nicht auswertbar: Token fehlt/
        nicht parsbar, keine Trust-Anker, CRL/OCSP-Abruffehler) > "ok".
        Fehler werden niemals still als "ok" gemeldet.

        Rückgabe: Liste je geprüftem Token mit doc_id, status, Einzelergebnissen
        und Detail-Begründung.
        """
        from .timestamping import verify_token

        results: list[dict] = []
        for e in self.list_entries():
            b = e.business or {}
            token_rel = b.get("ts_token")
            if not token_rel:
                continue
            row: dict = {"doc_id": e.doc_id, "token": token_rel, "status": "unbekannt"}
            results.append(row)
            token_path = self.root / token_rel
            if not token_path.is_file():
                row["error"] = f"Token-Datei fehlt: {token_rel}"
                continue
            xml_bytes = self.get_blob(e.sha256)
            if xml_bytes is None:
                row["error"] = f"Beleg-Blob fehlt: {e.sha256[:12]}…"
                continue
            v = verify_token(
                token_path.read_bytes(), xml_bytes,
                trust_roots=trust_roots, check_revocation=check_revocation,
            )
            row["signature_ok"] = v.signature_ok
            row["imprint_ok"] = v.hash_match
            row["chain_ok"] = v.chain_ok
            row["revocation"] = v.revocation
            if (
                v.hash_match is False
                or v.signature_ok is False
                or v.chain_ok is False
                or v.revocation == "revoked"
            ):
                row["status"] = "failed"
            elif (
                v.hash_match is None
                or v.error
                or (trust_roots is not None and v.chain_ok is None)
                or v.revocation == "unbekannt"
            ):
                row["status"] = "unbekannt"
            else:
                row["status"] = "ok"
            details = [d for d in (v.error, v.chain_detail, v.revocation_detail) if d]
            if details:
                row["detail"] = "; ".join(details)
        return results

    def store(
        self,
        xml_bytes: bytes,
        validation_result,
        business: dict | None = None,
        filename: str = "invoice.xml",
        render_view: bool = True,
        engine=None,
        timestamp: bool = False,
        tsa_url: str | None = None,
        pdf_bytes: bytes | None = None,
        pdf_filename: str | None = None,
    ) -> ArchiveEntry:
        """Archiviert ein Dokument (append-only) und gibt den Entry zurück.

        pdf_bytes: optionale PDF-Repräsentation (z. B. ZUGFeRD-PDF). Wird
        als SHA-256-Blob unter blobs/<sha>.pdf abgelegt und in den
        Entry-Metadaten referenziert — gleiche Konvention wie der
        PDF-Ingest in cli.py: business["pdf_sha256"], business["pdf_blob"]
        ("blobs/<sha>.pdf") und business["pdf_filename"] (Fallback:
        <Stem von filename>.pdf).

        Die gesamte Mutationssequenz (Idempotenz-Check, Blob-Ablage,
        prev_hash-Ermittlung, Index-Append) läuft unter exklusiver
        Dateisperre — parallele store()-Aufrufe können die Chain nicht
        auseinanderlaufen lassen (siehe _archive_lock).
        """
        with self._archive_lock():
            doc_sha = hashlib.sha256(xml_bytes).hexdigest()
            doc_id = doc_sha[:16]

            # Idempotenz & prev_hash: O(1) über abgeleiteten SQLite-Cache,
            # Fallback auf _load_entries() wenn noch kein Index/Cache existiert.
            prev_hash = GENESIS
            conn = self._ensure_cache()
            if conn is not None:
                try:
                    row = conn.execute(
                        "SELECT entry_json FROM entries WHERE sha256 = ? ORDER BY seq ASC LIMIT 1",
                        (doc_sha,),
                    ).fetchone()
                    if row is not None:
                        return ArchiveEntry(**json.loads(row[0]))
                    tail = conn.execute(
                        "SELECT entry_json FROM entries ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    if tail is not None:
                        prev_hash = str(json.loads(tail[0])["entry_hash"])
                except (sqlite3.Error, json.JSONDecodeError, KeyError, TypeError):
                    conn.close()
                    conn = None
                else:
                    conn.close()
            if conn is None:
                entries = self._load_entries()
                for existing in entries:
                    if existing.sha256 == doc_sha:
                        return existing
                prev_hash = entries[-1].entry_hash if entries else GENESIS

            blob_path = self.blobs / f"{doc_sha}.xml"
            if not blob_path.exists():
                # atomar schreiben ( überschreibt nur den frischen Temp-File )
                fd, tmp = tempfile.mkstemp(dir=self.blobs)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(xml_bytes)
                os.replace(tmp, blob_path)

            biz = dict(business or {})
            if pdf_bytes is not None:
                pdf_sha = hashlib.sha256(pdf_bytes).hexdigest()
                pdf_blob = self.blobs / f"{pdf_sha}.pdf"
                if not pdf_blob.exists():
                    # atomar schreiben, wie oben
                    fd, tmp = tempfile.mkstemp(dir=self.blobs)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(pdf_bytes)
                    os.replace(tmp, pdf_blob)
                biz["pdf_sha256"] = pdf_sha
                biz["pdf_blob"] = f"blobs/{pdf_sha}.pdf"
                biz["pdf_filename"] = pdf_filename or (Path(filename).stem + ".pdf")

            entry = ArchiveEntry(
                doc_id=doc_id,
                sha256=doc_sha,
                received_at=_utcnow_iso(),
                scenario=validation_result.scenario,
                spec_id=validation_result.spec_id,
                valid=validation_result.valid,
                finding_count=len(validation_result.findings),
                filename=filename,
                business=biz,
                prev_hash=prev_hash,
            )

            # HTML-View erzeugen (offizieller KoSIT-Viewer), wenn möglich
            if render_view and engine is not None:
                try:
                    html = engine.render_html(xml_bytes)
                    view_path = self.views / f"{doc_id}.html"
                    fd, tmp = tempfile.mkstemp(dir=self.views)
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(html)
                    os.replace(tmp, view_path)
                    entry.business["view"] = f"views/{doc_id}.html"
                except Exception:  # noqa: BLE001  — View ist nice-to-have
                    pass

            # RFC-3161-Zeitstempel (opt-in), je Dokument
            if timestamp:
                from .timestamping import request_timestamp

                tsa_url = tsa_url or DEFAULT_TSA_URL_FALLBACK
                ts = request_timestamp(xml_bytes, tsa_url=tsa_url)
                entry.business["ts_time"] = ts.gen_time.isoformat() if ts.gen_time else None
                entry.business["ts_serial"] = ts.serial
                entry.business["ts_tsa"] = ts.tsa
                entry.business["ts_imprint_ok"] = ts.imprint_matches
                entry.business["ts_status"] = ts.status
                # CMS-Signaturprüfung (gegen das im Token enthaltene
                # TSA-Zertifikat; siehe timestamping.verify_token).
                entry.business["ts_signature_ok"] = ts.signature_ok
                entry.business["ts_cert_subject"] = ts.cert_subject
                if ts.token_bytes:
                    ts_dir = self.root / "timestamps"
                    ts_dir.mkdir(parents=True, exist_ok=True)
                    fd, tmp = tempfile.mkstemp(dir=ts_dir)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(ts.token_bytes)
                    os.replace(tmp, ts_dir / f"{doc_id}.tsr")
                    entry.business["ts_token"] = f"timestamps/{doc_id}.tsr"
                if not ts.ok:
                    entry.business["ts_error"] = ts.error

            entry.entry_hash = entry.compute_hash()
            self._append_entry(entry)
            self._append_to_cache(entry)
            return entry

    def _append_to_cache(self, entry: ArchiveEntry) -> None:
        """Hängt einen einzelnen Eintrag best-effort an index.cache.sqlite an."""
        if not self.cache_path.exists() or not self.index_path.exists():
            return
        try:
            st = self.index_path.stat()
            conn = sqlite3.connect(str(self.cache_path), timeout=5.0)
            try:
                max_seq = conn.execute("SELECT COALESCE(MAX(seq), -1) FROM entries").fetchone()[0]
                b = entry.business or {}
                total_raw = b.get("total_amount")
                try:
                    total_val: float | None = float(total_raw) if total_raw is not None else None
                except (TypeError, ValueError):
                    total_val = None
                with conn:
                    conn.execute(
                        "INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            int(max_seq) + 1,
                            entry.doc_id,
                            entry.sha256,
                            1 if entry.valid else 0,
                            str(b.get("buyer_name") or ""),
                            str(b.get("supplier_name") or ""),
                            str(b.get("currency") or ""),
                            total_val,
                            str(b.get("issue_date") or ""),
                            json.dumps(asdict(entry), ensure_ascii=False),
                        ),
                    )
                    conn.execute("DELETE FROM meta")
                    conn.executemany(
                        "INSERT INTO meta (key, value) VALUES (?, ?)",
                        [
                            ("cache_version", CACHE_VERSION),
                            ("index_mtime_ns", str(st.st_mtime_ns)),
                            ("index_size", str(st.st_size)),
                        ],
                    )
            finally:
                conn.close()
        except (OSError, sqlite3.Error):
            pass

    # ---------- Abfragen & Abgeleiteter SQLite-Suchindex ----------

    @staticmethod
    def _escape_like(val: str) -> str:
        return val.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def _ensure_cache(self) -> sqlite3.Connection | None:
        """Hält index.cache.sqlite synchron zu index.jsonl (reiner Lese-Cache).

        Source of Truth bleibt strikt index.jsonl; bei Fehlern (z. B. Read-Only-FS)
        gibt diese Methode None zurück, und Abfragen fallen auf _load_entries() zurück.
        """
        if not self.index_path.exists():
            return None
        try:
            st = self.index_path.stat()
            mtime_ns = str(st.st_mtime_ns)
            size_s = str(st.st_size)
            conn = sqlite3.connect(str(self.cache_path), timeout=5.0)
            conn.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS entries (
                    seq INTEGER PRIMARY KEY,
                    doc_id TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    valid INTEGER NOT NULL,
                    buyer_name TEXT NOT NULL,
                    supplier_name TEXT NOT NULL,
                    currency TEXT NOT NULL,
                    total_amount REAL,
                    issue_date TEXT NOT NULL,
                    entry_json TEXT NOT NULL
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_entries_sha ON entries(sha256)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_entries_valid ON entries(valid)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_entries_date ON entries(issue_date)")
            meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
            if (
                meta.get("cache_version") == CACHE_VERSION
                and meta.get("index_mtime_ns") == mtime_ns
                and meta.get("index_size") == size_s
            ):
                return conn

            # Cache neu aus index.jsonl (Source of Truth) aufbauen
            entries = self._load_entries()
            rows = []
            for seq, e in enumerate(entries):
                b = e.business or {}
                total_raw = b.get("total_amount")
                try:
                    total_val: float | None = float(total_raw) if total_raw is not None else None
                except (TypeError, ValueError):
                    total_val = None
                rows.append((
                    seq,
                    e.doc_id,
                    e.sha256,
                    1 if e.valid else 0,
                    str(b.get("buyer_name") or ""),
                    str(b.get("supplier_name") or ""),
                    str(b.get("currency") or ""),
                    total_val,
                    str(b.get("issue_date") or ""),
                    json.dumps(asdict(e), ensure_ascii=False),
                ))
            with conn:
                conn.execute("DELETE FROM entries")
                conn.executemany(
                    "INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
                conn.execute("DELETE FROM meta")
                conn.executemany(
                    "INSERT INTO meta (key, value) VALUES (?, ?)",
                    [
                        ("cache_version", CACHE_VERSION),
                        ("index_mtime_ns", mtime_ns),
                        ("index_size", size_s),
                    ],
                )
            return conn
        except (OSError, sqlite3.Error):
            return None

    def list_entries(self) -> list[ArchiveEntry]:
        conn = self._ensure_cache()
        if conn is not None:
            try:
                rows = conn.execute("SELECT entry_json FROM entries ORDER BY seq ASC").fetchall()
                return [ArchiveEntry(**json.loads(r[0])) for r in rows]
            except (sqlite3.Error, json.JSONDecodeError, TypeError):
                pass
            finally:
                conn.close()
        return self._load_entries()

    def get_blob(self, sha256: str) -> bytes | None:
        p = self.blobs / f"{sha256}.xml"
        return p.read_bytes() if p.exists() else None

    def query(
        self,
        buyer: str | None = None,
        supplier: str | None = None,
        valid: bool | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        min_total: float | None = None,
        currency: str | None = None,
    ) -> list[ArchiveEntry]:
        conn = self._ensure_cache()
        if conn is not None:
            try:
                clauses: list[str] = []
                params: list[object] = []
                if buyer:
                    clauses.append("LOWER(buyer_name) LIKE ? ESCAPE '\\'")
                    params.append(f"%{self._escape_like(buyer)}%")
                if supplier:
                    clauses.append("LOWER(supplier_name) LIKE ? ESCAPE '\\'")
                    params.append(f"%{self._escape_like(supplier)}%")
                if valid is not None:
                    clauses.append("valid = ?")
                    params.append(1 if valid else 0)
                if currency:
                    clauses.append("UPPER(currency) = ?")
                    params.append(currency.upper())
                if min_total is not None:
                    clauses.append("total_amount IS NOT NULL AND total_amount >= ?")
                    params.append(float(min_total))
                if date_from:
                    clauses.append("issue_date >= ?")
                    params.append(date_from)
                if date_to:
                    clauses.append("issue_date <= ?")
                    params.append(date_to)
                where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
                rows = conn.execute(
                    f"SELECT entry_json FROM entries{where} ORDER BY seq ASC",
                    params,
                ).fetchall()
                return [ArchiveEntry(**json.loads(r[0])) for r in rows]
            except (sqlite3.Error, json.JSONDecodeError, TypeError):
                pass
            finally:
                conn.close()

        def _m(e: ArchiveEntry) -> bool:
            b = e.business or {}
            if buyer and buyer.lower() not in (b.get("buyer_name") or "").lower():
                return False
            if supplier and supplier.lower() not in (b.get("supplier_name") or "").lower():
                return False
            if valid is not None and e.valid != valid:
                return False
            if currency and (b.get("currency") or "").upper() != currency.upper():
                return False
            total = b.get("total_amount")
            if min_total is not None and (total is None or float(total) < min_total):
                return False
            issued = b.get("issue_date") or ""
            if date_from and issued < date_from:
                return False
            if date_to and issued > date_to:
                return False
            return True

        return [e for e in self._load_entries() if _m(e)]

    def export_audit_bundle(self, out_dir: str | Path) -> Path:
        """Erzeugt ein Prüfungs-Bundle: Index + Blobs + Chain-Report.

        Kopiert überlappend (dirs_exist_ok) statt zu löschen — append-only.
        """
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        ok, err = self.verify_chain()
        report = {
            "generated_at": _utcnow_iso(),
            "chain_ok": ok,
            "chain_error": err,
            "entry_count": len(self.list_entries()),
        }
        (out / "chain-report.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        shutil.copy2(self.index_path, out / self.INDEX_NAME)
        shutil.copytree(self.blobs, out / "blobs", dirs_exist_ok=True)
        return out
