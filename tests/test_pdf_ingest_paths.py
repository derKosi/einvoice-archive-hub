"""Tests Teilschritt 1b: PDF-Persistenz über CLI- und Web-Ingest.

Beide Ingest-Pfade (CLI `archive put` und POST /api/ingest) müssen das
ZUGFeRD-PDF über ArchiveStore.store(pdf_bytes=...) als SHA-256-Blob
ablegen (Metadaten-Konvention: pdf_sha256 / pdf_blob / pdf_filename) —
und `eah archive verify --deep` muss manipulierte Blobs am Exit-Code
und mit doc_id melden.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.request
from pathlib import Path

from einvoice_archive_hub.cli import main as cli_main
from einvoice_archive_hub.gobd import ArchiveStore

REPO = Path(__file__).resolve().parents[1]
FIX = REPO / "tests" / "fixtures"
PDF_FIXTURE = FIX / "zugferd-sample.pdf"


def _pdf_sha(pdf: bytes) -> str:
    return hashlib.sha256(pdf).hexdigest()


def _put_pdf_via_cli(root: Path, tmp_path: Path, pdf: bytes) -> None:
    pdf_file = tmp_path / "zugferd-sample.pdf"
    pdf_file.write_bytes(pdf)
    assert cli_main(["archive", "--root", str(root), "put", str(pdf_file)]) == 0


def _single_entry(root: Path, pdf: bytes):
    """Store + den einen Entry + erwarteten PDF-SHA zurückgeben."""
    store = ArchiveStore(root)
    entries = store.list_entries()
    assert len(entries) == 1
    return store, entries[0], _pdf_sha(pdf)


# ---------- CLI: archive put (PDF) ----------

def test_cli_put_pdf_persists_pdf_blob(tmp_path):
    """CLI-Put mit ZUGFeRD-PDF → PDF-Blob existiert, SHA stimmt, Entry-Metadaten."""
    root = tmp_path / "arch"
    pdf = PDF_FIXTURE.read_bytes()
    _put_pdf_via_cli(root, tmp_path, pdf)

    store, entry, sha = _single_entry(root, pdf)
    assert (store.blobs / f"{sha}.pdf").read_bytes() == pdf
    assert entry.business["pdf_sha256"] == sha
    assert entry.business["pdf_blob"] == f"blobs/{sha}.pdf"
    assert entry.business["pdf_filename"] == "zugferd-sample.pdf"
    # Der XML-Blob des Eintrags ist die extrahierte E-Rechnungs-XML
    assert (store.blobs / f"{entry.sha256}.xml").exists()


# ---------- CLI: archive verify --deep ----------

def test_cli_verify_deep_ok_on_intact_archive(tmp_path):
    """Intaktes Archiv (inkl. PDF-Blob) → Exit 0, "Chain OK"."""
    root = tmp_path / "arch"
    _put_pdf_via_cli(root, tmp_path, PDF_FIXTURE.read_bytes())

    rc = cli_main(["archive", "--root", str(root), "verify", "--deep"])

    assert rc == 0


def test_cli_verify_deep_detects_manipulated_pdf_blob(tmp_path, capsys):
    """Manipulierter PDF-Blob → Exitcode != 0, Meldung mit doc_id + erwartetem SHA."""
    root = tmp_path / "arch"
    pdf = PDF_FIXTURE.read_bytes()
    _put_pdf_via_cli(root, tmp_path, pdf)
    store, entry, sha = _single_entry(root, pdf)

    (store.blobs / f"{sha}.pdf").write_bytes(pdf + b"\n%manipuliert")

    rc = cli_main(["archive", "--root", str(root), "verify", "--deep"])
    out = capsys.readouterr().out

    assert rc != 0
    assert "CHAIN FEHLER" in out
    assert entry.doc_id in out  # Fehlermeldung nennt die doc_id
    assert sha in out           # ... und den erwarteten SHA-256


# ---------- Web-UI: POST /api/ingest (PDF) ----------

def _start_server(root: Path, port: int) -> None:
    from einvoice_archive_hub.webui import run_server

    t = threading.Thread(
        target=run_server, args=(str(root), "127.0.0.1", port), daemon=True
    )
    t.start()
    time.sleep(2.0)


def test_webui_ingest_pdf_persists_pdf_blob(tmp_path):
    """Web-Ingest mit ZUGFeRD-Fixture → 200 wie bisher, PDF wird jetzt persistiert."""
    from einvoice_archive_hub.client import ArchiveClient

    root = tmp_path / "arch"
    _start_server(root, 8753)
    c = ArchiveClient("http://127.0.0.1:8753")

    pdf = PDF_FIXTURE.read_bytes()
    r = c.ingest_bytes(pdf, "zugferd.pdf")

    assert r.valid
    assert r.scenario == "XRechnung 3.0.2 (UN/CEFACT CII)"
    assert r.doc_id and isinstance(r.findings, int)  # Antwortformat wie bisher
    sha = _pdf_sha(pdf)
    # Das SDK sendet seit v0.4.0 Content-Disposition mit Dateinamen → der
    # Server übernimmt ihn als pdf_filename (Fallback "upload.pdf" greift
    # nur noch bei Requests ohne Header — siehe SDK-Test unten).
    assert r.business["pdf_sha256"] == sha
    assert r.business["pdf_blob"] == f"blobs/{sha}.pdf"
    assert r.business["pdf_filename"] == "zugferd.pdf"
    # PDF-Blob existiert im Archiv, SHA stimmt
    store = ArchiveStore(root)
    entries = store.list_entries()
    assert len(entries) == 1
    assert (store.blobs / f"{sha}.pdf").read_bytes() == pdf
    assert entries[0].business["pdf_sha256"] == sha
    assert entries[0].business["pdf_blob"] == f"blobs/{sha}.pdf"
    assert entries[0].business["pdf_filename"] == "zugferd.pdf"


def test_webui_ingest_pdf_content_disposition_filename(tmp_path):
    """Content-Disposition: filename="…" landet als pdf_filename im Entry."""
    root = tmp_path / "arch"
    _start_server(root, 8754)
    pdf = PDF_FIXTURE.read_bytes()

    req = urllib.request.Request(
        "http://127.0.0.1:8754/api/ingest",
        data=pdf,
        headers={
            "Content-Type": "application/pdf",
            "Content-Disposition": 'attachment; filename="meine-rechnung.pdf"',
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        assert resp.status == 200
        body = json.loads(resp.read())

    assert body["doc_id"]
    assert body["business"]["pdf_filename"] == "meine-rechnung.pdf"
    store = ArchiveStore(root)
    entry = store.list_entries()[0]
    assert entry.business["pdf_filename"] == "meine-rechnung.pdf"
    # Blob existiert und enthält die Original-PDF-Bytes
    assert (store.root / entry.business["pdf_blob"]).read_bytes() == pdf
    assert entry.business["pdf_sha256"] == _pdf_sha(pdf)


# ---------- SDK: Content-Disposition mit Dateiname ----------

def test_sdk_sends_content_disposition_filename(tmp_path):
    """SDK ingest_bytes/ingest_file sendet Content-Disposition; der
    Dateiname landet serverseitig: PDF-Ingest → pdf_filename,
    XML-Ingest → Entry-Dateiname (filename)."""
    import threading

    from einvoice_archive_hub.client import ArchiveClient
    from einvoice_archive_hub.webui import build_server

    root = tmp_path / "arch"
    srv = build_server(str(root), "127.0.0.1", 0)  # Port 0 = freier Port
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        c = ArchiveClient(f"http://127.0.0.1:{srv.server_address[1]}")

        # PDF-Ingest: Dateiname → business["pdf_filename"]
        pdf = PDF_FIXTURE.read_bytes()
        r = c.ingest_bytes(pdf, "meine-rechnung.pdf")
        assert r.valid
        assert r.business["pdf_filename"] == "meine-rechnung.pdf"

        # XML-Ingest (ASCII-Name): Dateiname → Entry-Dateiname
        xml1 = (REPO / "data" / "kosuit-testsuite" / "01.01a-INVOICE_ubl.xml").read_bytes()
        r1 = c.ingest_bytes(xml1, "rechnung-2026.xml")
        assert r1.valid

        # XML-Ingest (Nicht-ASCII → RFC-5987 filename*): ebenfalls übernommen
        xml2 = (REPO / "data" / "kosuit-testsuite" / "01.15a-INVOICE_ubl.xml").read_bytes()
        r2 = c.ingest_bytes(xml2, "guthaben-auslagen-ü.xml")
        assert r2.valid

        names = {e.filename for e in ArchiveStore(root).list_entries()}
        assert names == {"meine-rechnung.pdf", "rechnung-2026.xml", "guthaben-auslagen-ü.xml"}

        # Fallback ohne Content-Disposition (raw Request): pdf_filename =
        # <Stem von "upload.xml"> + ".pdf" — wie vor dem SDK-Header.
        root2 = tmp_path / "arch2"
        srv2 = build_server(str(root2), "127.0.0.1", 0)
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv2.server_address[1]}/api/ingest",
                data=PDF_FIXTURE.read_bytes(),
                headers={"Content-Type": "application/pdf"},  # kein Filename-Header
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=60) as resp:
                assert resp.status == 200
                assert json.loads(resp.read())["business"]["pdf_filename"] == "upload.pdf"
        finally:
            srv2.shutdown()
            srv2.server_close()
    finally:
        srv.shutdown()
        srv.server_close()
