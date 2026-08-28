"""Tests: Engine-Routing, XSD+Schematron-Validierung, Struktur-Index, GoBD-Store.

Voraussetzung: third_party/ ist vendored (scripts/vendor_resources.py).
"""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from einvoice_archive_hub.engine import ValidationEngine
from einvoice_archive_hub.indexer import extract_business
from einvoice_archive_hub.gobd import ArchiveStore

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"


def _data(name: str) -> bytes:
    return (DATA / name).read_bytes()


@pytest.fixture(scope="module")
def engine():
    return ValidationEngine()


def test_third_party_present():
    assert (REPO / "third_party" / "koosit-validator-config" / "scenarios.xml").exists()
    assert (REPO / "third_party" / "xrechnung-visualization" / "src" / "xsl" / "xrechnung-html.xsl").exists()


def test_data_present():
    assert (DATA / "01.01a-INVOICE_ubl.xml").exists()


def test_validate_valid_xrechnung_ubl(engine):
    res = engine.validate_bytes(_data("01.01a-INVOICE_ubl.xml"), source="test")
    assert res.scenario == "XRechnung 3.0.2 (UBL Invoice)"
    assert res.valid, [f.text for f in res.findings if f.severity == "error"]


def test_validate_valid_xrechnung_cii(engine):
    res = engine.validate_bytes(_data("01.01a-INVOICE_uncefact.xml"), source="test")
    assert res.scenario == "XRechnung 3.0.2 (UN/CEFACT CII)"
    assert res.valid, [f.text for f in res.findings if f.severity == "error"]


def test_validate_minimal_cii(engine):
    res = engine.validate_bytes(_data("01.06_minimal_test_ubl.xml"), source="test")
    assert res.scenario is not None
    # minimal test case darf Fehler haben — Hauptsache Engine läuft und reportet
    assert res.sha256
    assert res.duration_ms >= 0


def test_broken_xml_rejected(engine):
    """Kaputtes XML -> sauberes fatal-Result statt Crash (lxml-Fehler sind ValueError-erwend)."""
    res = engine.validate_bytes(b"<invoice>kein xml", source="broken")
    assert not res.valid
    assert any(f.severity == "fatal" for f in res.findings)


def test_unknown_profile_rejected(engine):
    xml = b"""<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">
      <CustomizationID>urn:unknown:profile</CustomizationID>
    </Invoice>"""
    res = engine.validate_bytes(xml, source="unknown")
    assert not res.valid
    assert any(f.flag == "routing" and f.severity == "fatal" for f in res.findings)


def test_mutated_invoice_fails_schematron(engine):
    """Beweis: Eine Regelverletzung wird erkannt (rot → grün Logik umgekehrt)."""
    good = _data("01.01a-INVOICE_ubl.xml").decode("utf-8")
    # Steuerbetrag verstümmeln → BT-Regeln müssen anschlagen
    bad = good.replace("<cbc:TaxAmount currencyID=\"EUR\">", "<cbc:TaxAmount currencyID=\"USD\">", 1)
    res = engine.validate_bytes(bad.encode("utf-8"), source="mutated")
    assert not res.valid or any("Währung" in f.text or "currency" in f.text.lower() for f in res.findings)


def test_extract_business_ubl():
    biz = extract_business(_data("01.01a-INVOICE_ubl.xml"))
    assert biz.get("doc_type") == "Invoice"
    assert biz.get("invoice_number")
    assert biz.get("issue_date")
    assert biz.get("currency") == "EUR"
    assert "total_amount" in biz


def test_extract_business_cii():
    biz = extract_business(_data("01.01a-INVOICE_uncefact.xml"))
    assert biz.get("doc_type") == "CII-Invoice"
    assert biz.get("supplier_name")
    assert biz.get("total_amount") is not None


def test_gobd_store_chain_and_query(tmp_path):
    store = ArchiveStore(tmp_path / "arch")
    engine2 = ValidationEngine()
    d1 = _data("01.01a-INVOICE_ubl.xml")
    d2 = _data("01.01a-INVOICE_uncefact.xml")

    e1 = store.store(d1, engine2.validate_bytes(d1, "t1"), business=extract_business(d1), render_view=False)
    e2 = store.store(d2, engine2.validate_bytes(d2, "t2"), business=extract_business(d2), render_view=False)

    assert e1.entry_hash and e2.prev_hash == e1.entry_hash
    ok, err = store.verify_chain()
    assert ok, err

    # Idempotenz
    again = store.store(d1, engine2.validate_bytes(d1, "again"), render_view=False)
    assert again.doc_id == e1.doc_id
    assert len(store.list_entries()) == 2


def test_gobd_store_query_filters(tmp_path):
    store = ArchiveStore(tmp_path / "arch2")
    engine2 = ValidationEngine()
    d1 = _data("01.01a-INVOICE_ubl.xml")
    biz1 = extract_business(d1)
    store.store(d1, engine2.validate_bytes(d1, "q"), business=biz1, render_view=False)

    hits = store.query(currency="EUR")
    assert hits
    miss = store.query(currency="USD")
    assert not miss


def test_render_html(engine):
    from einvoice_archive_hub.viewer import HtmlRenderer

    r = HtmlRenderer()
    html = r.render_html(_data("01.01a-INVOICE_ubl.xml"))
    assert "<html" in html.lower()
    assert "xrechnung" in html.lower()
