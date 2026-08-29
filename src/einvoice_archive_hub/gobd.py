"""GoBD-orientierter Archiv-Store.

Eigenschaften:
- Unveränderlichkeit: Jedes Dokument wird als Content-Addressed Blob
  (SHA-256) gespeichert; Metadaten sind append-only (JSONL-Index).
- Hash-Chain: Jeder Index-Eintrag verknüpft sich mit dem vorherigen
  Eintrags-Hash (Tamper-Evidenz, Verfahrensdokumentations-freundlich).
- XML-native: Original-XML wird vollständig erhalten und zusätzlich
  ein strukturierter Business-Index (Strukturdaten) abgelegt.

Bewusste Grenzen (v0.1): Keine kryptografischen Zeitstempel (RFC 3161),
keine TR-ESOR-Einbettung — beides ist als Erweiterung vorgesehen
(siehe ROADMAP.md). Die Hash-Chain beweist Integrität ab Aufnahmezeit.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

GENESIS = "0" * 64
DEFAULT_TSA_URL_FALLBACK = "http://freetsa.org/tsr"


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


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

    def compute_hash(self) -> str:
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


class ArchiveStore:
    """Dateisystem-basierter, append-only Archivspeicher."""

    INDEX_NAME = "index.jsonl"

    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.blobs = self.root / "blobs"
        self.index_path = self.root / self.INDEX_NAME
        self.views = self.root / "views"
        for d in (self.blobs, self.views):
            d.mkdir(parents=True, exist_ok=True)

    # ---------- Basis ----------

    def _load_entries(self) -> list[ArchiveEntry]:
        if not self.index_path.exists():
            return []
        entries: list[ArchiveEntry] = []
        with self.index_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                d = json.loads(line)
                entries.append(ArchiveEntry(**d))
        return entries

    def _append_entry(self, entry: ArchiveEntry) -> None:
        with self.index_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(entry), ensure_ascii=False) + "\n")

    def verify_chain(self) -> tuple[bool, str | None]:
        """Prüft die komplette Hash-Chain. Rückgabe: (ok, erster Fehler)."""
        prev = GENESIS
        for entry in self._load_entries():
            if entry.prev_hash != prev:
                return False, f"Chain-Bruch bei {entry.doc_id}: prev_hash passt nicht"
            if entry.compute_hash() != entry.entry_hash:
                return False, f"Eintrag manipuliert: {entry.doc_id}"
            prev = entry.entry_hash
        return True, None

    # ---------- Aufnahme ----------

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
    ) -> ArchiveEntry:
        doc_sha = hashlib.sha256(xml_bytes).hexdigest()
        doc_id = doc_sha[:16]

        # Idempotenz: identisches Dokument wird nicht doppelt abgelegt.
        for existing in self._load_entries():
            if existing.sha256 == doc_sha:
                return existing

        blob_path = self.blobs / f"{doc_sha}.xml"
        if not blob_path.exists():
            # atomar schreiben ( überschreibt nur den frischen Temp-File )
            fd, tmp = tempfile.mkstemp(dir=self.blobs)
            with os.fdopen(fd, "wb") as fh:
                fh.write(xml_bytes)
            os.replace(tmp, blob_path)

        entries = self._load_entries()
        prev_hash = entries[-1].entry_hash if entries else GENESIS

        entry = ArchiveEntry(
            doc_id=doc_id,
            sha256=doc_sha,
            received_at=_utcnow_iso(),
            scenario=validation_result.scenario,
            spec_id=validation_result.spec_id,
            valid=validation_result.valid,
            finding_count=len(validation_result.findings),
            filename=filename,
            business=dict(business or {}),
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
        return entry

    # ---------- Abfragen ----------

    def list_entries(self) -> list[ArchiveEntry]:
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
