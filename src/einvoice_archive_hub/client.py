"""Einfaches Python-SDK für die einvoice-archive-hub HTTP-API.

Zero-Dependency (stdlib urllib). Beispiel:

    from einvoice_archive_hub.client import ArchiveClient

    c = ArchiveClient("http://127.0.0.1:8731")
    result = c.ingest_file("rechnung.xml")   # oder .pdf (ZUGFeRD)
    print(result.valid, result.doc_id)
    for e in c.entries(valid=True, q="Musterfirma"):
        print(e.business.get("supplier_name"))
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote


def _content_disposition(filename: str) -> str:
    """Content-Disposition-Headerwert mit Dateiname.

    ASCII-Namen werden gequotet, sonst RFC-5987 (filename*=UTF-8''…)
    — beide Formen versteht der Web-Server.
    """
    try:
        filename.encode("ascii")
    except UnicodeEncodeError:
        return "attachment; filename*=UTF-8''" + quote(filename)
    safe = filename.replace("\\", "\\\\").replace('"', '\\"')
    return f'attachment; filename="{safe}"'


@dataclass
class Entry:
    doc_id: str
    sha256: str
    valid: bool
    scenario: str | None
    business: dict
    entry_hash: str


@dataclass
class IngestResult:
    doc_id: str
    valid: bool
    scenario: str | None
    findings: int
    business: dict = field(default_factory=dict)
    view_url: str | None = None
    webhooks: list[dict] | None = None  # je Ziel {"url", "status", "detail"}; None = keine konfiguriert


class ArchiveError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class ArchiveClient:
    def __init__(self, base_url: str = "http://127.0.0.1:8731", timeout: int = 60):
        self.base = base_url.rstrip("/")
        self.timeout = timeout

    # ---------- intern ----------

    def _get(self, path: str) -> tuple[int, bytes]:
        req = urllib.request.Request(self.base + path)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def _post(self, path: str, body: bytes, ctype: str,
              disposition: str | None = None) -> tuple[int, bytes]:
        headers = {"Content-Type": ctype}
        if disposition:
            # Dateiname mitsenden — der Server nutzt ihn als
            # pdf_filename (PDF-Ingest) bzw. Entry-Dateinamen (XML-Ingest).
            headers["Content-Disposition"] = _content_disposition(disposition)
        req = urllib.request.Request(self.base + path, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    # ---------- API ----------

    def validate_bytes(self, data: bytes, filename: str = "invoice.xml") -> dict:
        """Validate-only: prüft ohne zu archivieren. Gibt den vollen Report zurück."""
        ctype = "application/pdf" if filename.lower().endswith(".pdf") or data[:5] == b"%PDF-" else "application/xml"
        status, body = self._post("/api/validate", data, ctype)
        if status != 200:
            try:
                err = json.loads(body).get("error", body.decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                err = body.decode("utf-8", "replace")
            raise ArchiveError(status, str(err))
        return json.loads(body)

    def validate_file(self, path: str | Path) -> dict:
        p = Path(path)
        return self.validate_bytes(p.read_bytes(), filename=p.name)

    def ingest_bytes(self, data: bytes, filename: str = "upload.xml") -> IngestResult:
        ctype = "application/pdf" if filename.lower().endswith(".pdf") or data[:5] == b"%PDF-" else "application/xml"
        status, body = self._post("/api/ingest", data, ctype, disposition=filename)
        if status != 200:
            try:
                err = json.loads(body).get("error", body.decode("utf-8", "replace"))
            except Exception:  # noqa: BLE001
                err = body.decode("utf-8", "replace")
            raise ArchiveError(status, str(err))
        j = json.loads(body)
        return IngestResult(
            doc_id=j["doc_id"], valid=j["valid"], scenario=j.get("scenario"),
            findings=j.get("findings", 0), business=j.get("business", {}),
            view_url=j.get("view_url"), webhooks=j.get("webhooks"),
        )

    def ingest_file(self, path: str | Path) -> IngestResult:
        p = Path(path)
        return self.ingest_bytes(p.read_bytes(), filename=p.name)

    def entries(self, q: str | None = None, valid: bool | None = None,
                date_from: str | None = None, date_to: str | None = None) -> list[Entry]:
        params = []
        if q:
            params.append(f"q={quote(q)}")
        if valid is not None:
            params.append(f"valid={'1' if valid else '0'}")
        if date_from:
            params.append(f"from={date_from}")
        if date_to:
            params.append(f"to={date_to}")
        _, body = self._get("/api/entries" + ("?" + "&".join(params) if params else ""))
        return [
            Entry(
                doc_id=d["doc_id"], sha256=d["sha256"], valid=d["valid"],
                scenario=d.get("scenario"), business=d.get("business", {}),
                entry_hash=d.get("entry_hash", ""),
            )
            for d in json.loads(body)
        ]

    def download_xml(self, sha256: str) -> bytes:
        _, body = self._get(f"/blob/{sha256}.xml")
        return body

    def viewer_url(self, doc_id: str) -> str:
        return f"{self.base}/doc/{doc_id}"

    def entry_url(self, doc_id: str) -> str:
        return f"{self.base}/entry/{doc_id}"
