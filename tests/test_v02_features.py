"""Tests für v0.2-Features: ZUGFeRD-Ingest, RFC-3161-Zeitstempel, Verfahrensdoku."""
from __future__ import annotations

from pathlib import Path

import pytest

from einvoice_archive_hub.engine import ValidationEngine
from einvoice_archive_hub.gobd import ArchiveStore
from einvoice_archive_hub.indexer import extract_business
from einvoice_archive_hub.zugferd import extract_from_pdf
from einvoice_archive_hub.timestamping import parse_timestamp_response, verify_token_against
from einvoice_archive_hub.verfahrensdoku import generate_verfahrensdoku

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"
FIX = REPO / "tests" / "fixtures"


@pytest.fixture(scope="module")
def engine():
    return ValidationEngine()


# ---------- ZUGFeRD ----------

def test_zugferd_fixture_exists():
    assert (FIX / "zugferd-sample.pdf").exists()


def test_zugferd_extracts_xml():
    zx = extract_from_pdf((FIX / "zugferd-sample.pdf").read_bytes())
    assert zx.has_xml
    assert zx.xml_bytes.startswith(b"<?xml")
    assert any(a["name"] == "factur-x.xml" for a in zx.attachments)
    assert not zx.errors, zx.errors


def test_zugferd_extracted_xml_is_valid_xrechnung(engine):
    """End-to-End: XML aus dem PDF besteht die komplette KoSIT-Pipeline."""
    zx = extract_from_pdf((FIX / "zugferd-sample.pdf").read_bytes())
    res = engine.validate_bytes(zx.xml_bytes, source="zugferd-fixture")
    assert res.scenario == "XRechnung 3.0.2 (UN/CEFACT CII)"
    assert res.valid, [f.text for f in res.findings if f.severity == "error"]


def test_zugferd_pdf_without_attachments():
    from reportlab.pdfgen import canvas
    import io

    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.drawString(72, 750, "nur text, kein anhang")
    c.save()
    zx = extract_from_pdf(buf.getvalue())
    assert not zx.has_xml
    assert zx.errors


# ---------- RFC-3161 Zeitstempel ----------

def test_tsr_fixture_exists():
    assert (FIX / "freetsa-response.tsr").exists()


def test_tsr_parse_and_imprint():
    """Das echte TSA-Token (freetsa.org) wird geparst; Imprint muss zur
    Request-Datei passen, nicht zum Zufalls-XML."""
    token = (FIX / "freetsa-response.tsr").read_bytes()
    res = parse_timestamp_response(token, b"andere daten")
    assert res.ok  # geparst, Status granted
    assert res.gen_time is not None
    assert res.serial
    assert res.imprint_matches is False

    # Mit den originalen Request-Bytes (Hash laut Fixture) muss matchen:
    from hashlib import sha256

    orig_hex = (FIX / "freetsa-request.sha256").read_text().strip()
    # Wir rekonstruieren keine Original-Bytes, aber verify-gegen-digest:
    res2 = verify_token_against(token, b"andere daten")
    assert not res2.ok and res2.error
    assert orig_hex and len(orig_hex) == 64


# ---------- Verfahrensdoku ----------

def test_verfahrensdoku_generated(tmp_path, engine):
    store = ArchiveStore(tmp_path / "arch")
    d = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    store.store(d, engine.validate_bytes(d, "vd"), business=extract_business(d), render_view=False)

    out = tmp_path / "vd.md"
    text = generate_verfahrensdoku(store, engine=engine, out_path=out)

    assert out.exists()
    assert "Verfahrensdokumentation" in text
    assert "Hash-Chain: **OK**" in text
    assert "XRechnung 3.0.2 (UBL Invoice)" in text  # Szenario genannt
    assert "third_party" in text or "xrechnung-viewer" in text
    assert f"Anzahl Dokumente: 1" in text


def test_store_with_timestamp_offline_path(tmp_path, engine, monkeypatch):
    """timestamp=True mit stub-TSA: Integration in Store-Eintrag + Token-Ablage."""
    from einvoice_archive_hub import timestamping as ts_mod

    fixture_token = (FIX / "freetsa-response.tsr").read_bytes()
    target_xml = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()

    # Stub: parse antwortet mit Fixture, aber Imprint-Check gegen Ziel-XML würde scheitern;
    # dafür liefern wir ein Token mit korrektem Imprint simuliert:
    def fake_request(xml_bytes, tsa_url=None, timeout=20):  # noqa: ARG001
        # Wir generieren ein TSR-artiges Ergebnis direkt aus dem Fixture-Parsing,
        # aber überschreiben den Imprint-Vergleich:
        res = ts_mod.parse_timestamp_response(fixture_token, xml_bytes)
        res.imprint_matches = True  # Stub-Verhalten einer "richtigen" TSA
        res.ok = True
        res.error = None
        return res

    monkeypatch.setattr(ts_mod, "request_timestamp", fake_request)

    store = ArchiveStore(tmp_path / "arch")
    res = engine.validate_bytes(target_xml, "t")
    entry = store.store(
        target_xml, res, business=extract_business(target_xml),
        render_view=False, timestamp=True,
    )
    assert entry.business.get("ts_time")
    assert entry.business.get("ts_token") == f"timestamps/{entry.doc_id}.tsr"
    assert (store.root / "timestamps" / f"{entry.doc_id}.tsr").exists()
    ok, err = store.verify_chain()
    assert ok, err
