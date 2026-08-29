"""Tests für v0.3: Z7/GDPdU-Export und das HTTP-SDK (gegen die echte Web-UI)."""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from einvoice_archive_hub.engine import ValidationEngine
from einvoice_archive_hub.gobd import ArchiveStore
from einvoice_archive_hub.indexer import extract_business
from einvoice_archive_hub.z7export import export_z7, INDEX_FIELDS

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"


@pytest.fixture(scope="module")
def store_with_data(tmp_path_factory):
    store = ArchiveStore(tmp_path_factory.mktemp("z7arch") / "arch")
    engine = ValidationEngine()
    for name in ("01.01a-INVOICE_ubl.xml", "01.01a-INVOICE_uncefact.xml"):
        d = (DATA / name).read_bytes()
        store.store(d, engine.validate_bytes(d, name), business=extract_business(d), render_view=False)
    return store


def test_z7_export_structure(store_with_data, tmp_path):
    out = export_z7(store_with_data, tmp_path / "z7")
    assert (out / "index.xml").exists()
    assert (out / "rechnungen.csv").exists()
    assert (out / "SHA256SUMS").exists()
    assert (out / "chain-report.json").exists()
    belege = list((out / "belege").glob("*.xml"))
    assert len(belege) == 2


def test_z7_index_xml_documents_all_fields(store_with_data, tmp_path):
    out = export_z7(store_with_data, tmp_path / "z7")
    xml = (out / "index.xml").read_text(encoding="utf-8")
    assert "<Name>rechnungen</Name>" in xml
    assert "<Encoding>UTF-8</Encoding>" in xml
    assert "<Trennzeichen>;</Trennzeichen>" in xml
    for f in INDEX_FIELDS:
        assert f"<Name>{f[0]}</Name>" in xml, f"Indexfeld {f[0]} fehlt in index.xml"


def test_z7_csv_rows_match_entries(store_with_data, tmp_path):
    import csv as _csv

    out = export_z7(store_with_data, tmp_path / "z7")
    with (out / "rechnungen.csv").open(encoding="utf-8") as fh:
        rows = list(_csv.reader(fh, delimiter=";"))
    assert rows[0] == [f[0] for f in INDEX_FIELDS]
    assert len(rows) == 3  # header + 2 Einträge
    idx = rows[0].index("total_amount")
    assert any(r[idx] for r in rows[1:])


def test_z7_sha256sums_valid(store_with_data, tmp_path):
    import hashlib

    out = export_z7(store_with_data, tmp_path / "z7")
    for line in (out / "SHA256SUMS").read_text().strip().splitlines():
        sha, name = line.split("  ")
        actual = hashlib.sha256((out / "belege" / name).read_bytes()).hexdigest()
        assert sha == actual


def test_sdk_against_live_server(store_with_data):
    """SDK-Test gegen echte Web-UI in einem Thread."""
    import tempfile

    from einvoice_archive_hub.webui import run_server
    from einvoice_archive_hub.client import ArchiveClient

    tmp = Path(tempfile.mkdtemp(prefix="sdk-arch-"))
    t = threading.Thread(
        target=run_server, args=(str(tmp), "127.0.0.1", 8751), daemon=True
    )
    t.start()
    time.sleep(2.0)

    c = ArchiveClient("http://127.0.0.1:8751")

    # Ingest XML
    xml = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()
    r = c.ingest_bytes(xml, "test.xml")
    assert r.valid
    assert r.scenario == "XRechnung 3.0.2 (UBL Invoice)"
    assert r.view_url  # Viewer wurde gerendert

    # Ingest ZUGFeRD-PDF
    pdf = (REPO / "tests/fixtures/zugferd-sample.pdf").read_bytes()
    r2 = c.ingest_bytes(pdf, "zugferd.pdf")
    assert r2.valid
    assert r2.scenario == "XRechnung 3.0.2 (UN/CEFACT CII)"

    # Entries + Filter
    entries = c.entries()
    assert len(entries) == 2
    ok = c.entries(valid=True)
    assert len(ok) == 2
    none_usd = c.entries(q="zzz-nicht-existiert")
    assert none_usd == []

    # Download
    blob = c.download_xml(entries[0].sha256)
    assert blob.startswith(b"<?xml")

    # 422 für sinnloses PDF
    from einvoice_archive_hub.client import ArchiveError

    with pytest.raises(ArchiveError) as ei:
        c.ingest_bytes(b"%PDF-1.4 no attachment", "broken.pdf")
    assert ei.value.status == 422


def test_validate_only_endpoint(store_with_data):
    """Validate-only: prüft, ändert das Archiv NICHT."""
    import tempfile

    from einvoice_archive_hub.webui import run_server
    from einvoice_archive_hub.client import ArchiveClient

    tmp = Path(tempfile.mkdtemp(prefix="val-arch-"))
    t = threading.Thread(target=run_server, args=(str(tmp), "127.0.0.1", 8752), daemon=True)
    t.start()
    time.sleep(2.0)
    c = ArchiveClient("http://127.0.0.1:8752")

    xml = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    rep = c.validate_bytes(xml, "inv.xml")
    assert rep["valid"] is True
    assert rep["scenario"] == "XRechnung 3.0.2 (UBL Invoice)"
    assert isinstance(rep["findings"], list)
    assert rep["business"].get("invoice_number")

    # Archiv bleibt leer
    assert c.entries() == []

    # Broken: valid=false statt HTTP-Fehler (Report, nicht Exception)
    bad = xml.replace(b"EUR", b"USD", 1)
    rep2 = c.validate_bytes(bad, "inv.xml")
    assert rep2["valid"] is False
    assert any(f["severity"] in ("error", "warning") for f in rep2["findings"])
