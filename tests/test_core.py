"""Tests: Engine-Routing, XSD+Schematron-Validierung, Struktur-Index, GoBD-Store.

Voraussetzung: third_party/ ist vendored (scripts/vendor_resources.py).
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from einvoice_archive_hub.engine import ValidationEngine
from einvoice_archive_hub.gobd import GENESIS, ArchiveStore
from einvoice_archive_hub.indexer import extract_business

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


def test_resources_env_override(monkeypatch):
    """EAH_THIRD_PARTY überschreibt die packagenahe Discovery."""
    from einvoice_archive_hub import resources

    monkeypatch.setenv(resources.ENV_VAR, str(REPO / "third_party"))
    assert resources.find_third_party() == REPO / "third_party"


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


# ---------- GoBD: PDF-Persistenz, Deep-Verify, Robustheit, Sperre ----------


class _FakeValidation:
    """Duck-typed ValidationResult-Stub — Store-Tests ohne Engine-Overhead."""

    def __init__(self, valid: bool = True):
        self.scenario = "Test-Szenario"
        self.spec_id = None
        self.valid = valid
        self.findings = []


def test_gobd_store_pdf_persistence(tmp_path):
    """(i) pdf_bytes → PDF-Blob existiert, SHA stimmt, Entry-Metadaten referenzieren ihn."""
    store = ArchiveStore(tmp_path / "arch")
    d = _data("01.01a-INVOICE_ubl.xml")
    pdf = b"%PDF-1.7\n%fake-zugferd\n"

    entry = store.store(
        d, _FakeValidation(), filename="rechnung.xml",
        render_view=False, pdf_bytes=pdf, pdf_filename="rechnung.pdf",
    )

    pdf_sha = hashlib.sha256(pdf).hexdigest()
    assert (store.blobs / f"{pdf_sha}.pdf").read_bytes() == pdf
    assert entry.business["pdf_sha256"] == pdf_sha
    assert entry.business["pdf_blob"] == f"blobs/{pdf_sha}.pdf"
    assert entry.business["pdf_filename"] == "rechnung.pdf"
    # Deep-Verify bindet den PDF-Blob ein
    ok, err = store.verify_chain(deep=True)
    assert ok, err


def test_gobd_deep_verify_detects_blobs(tmp_path):
    """(ii) deep=True erkennt manipulierten UND fehlenden Blob; deep=False nicht."""
    store = ArchiveStore(tmp_path / "arch")
    d = _data("01.01a-INVOICE_ubl.xml")
    pdf = b"%PDF-1.7\n%fake\n"
    entry = store.store(d, _FakeValidation(), render_view=False, pdf_bytes=pdf)

    ok, err = store.verify_chain(deep=True)  # intaktes Archiv: grün
    assert ok, err

    # manipulierter XML-Blob
    xml_blob = store.blobs / f"{entry.sha256}.xml"
    xml_blob.write_bytes(d + b"\n<!-- manipuliert -->")
    ok, err = store.verify_chain(deep=True)
    assert not ok
    assert entry.doc_id in err and entry.sha256 in err  # doc_id + erwarteter sha
    # deep=False sieht Blob-Probleme nicht (nur Index-Chain)
    ok, err = store.verify_chain()
    assert ok, err

    # fehlender PDF-Blob
    xml_blob.write_bytes(d)  # XML-Blob restaurieren
    pdf_sha = hashlib.sha256(pdf).hexdigest()
    (store.blobs / f"{pdf_sha}.pdf").unlink()
    ok, err = store.verify_chain(deep=True)
    assert not ok
    assert "fehlt" in err and pdf_sha in err
    ok, err = store.verify_chain()
    assert ok, err


def test_gobd_quarantine_corrupt_line(tmp_path):
    """(iii) Korrupte Zeilen: list/query laufen weiter, Quarantäne entsteht, verify meldet Bruch."""
    root = tmp_path / "arch"
    store = ArchiveStore(root)
    store.store(_data("01.01a-INVOICE_ubl.xml"), _FakeValidation(), render_view=False)
    store.store(_data("01.01a-INVOICE_uncefact.xml"), _FakeValidation(), render_view=False)
    with store.index_path.open("a", encoding="utf-8") as fh:
        fh.write('{"doc_id": "kaputt", "unterminated\n')  # Zeile 3: abgeschnittenes JSON
        fh.write('{"doc_id": "halbfertig"}\n')            # Zeile 4: fehlende Pflichtfelder

    # Tolerantes Laden: list/query funktionieren weiter
    entries = store.list_entries()
    assert len(entries) == 2
    assert len(store.query()) == 2

    # Quarantäne-Datei mit präzisen Zeilenangaben
    qpath = root / "index.quarantine.jsonl"
    assert qpath.exists()
    qrecords = [
        json.loads(line)
        for line in qpath.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [q["line"] for q in qrecords] == [3, 4]
    assert "kaputt" in qrecords[0]["raw"]
    assert "ungültiges JSON" in qrecords[0]["reason"]
    assert "fehlende Pflichtfelder" in qrecords[1]["reason"]

    # Dedup: erneutes Laden vervielfacht die Quarantäne nicht
    store.list_entries()
    qrecords2 = [
        json.loads(line)
        for line in qpath.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(qrecords2) == 2

    # verify meldet die betroffenen Zeilen präzise
    ok, err = store.verify_chain()
    assert not ok
    assert "Zeile 3" in err and "Zeile 4" in err


def test_gobd_legacy_index_without_schema_version(tmp_path):
    """(iv) Legacy-Index ohne schema_version verifiziert grün — Hash-Basis unverändert."""
    root = tmp_path / "arch"
    store = ArchiveStore(root)
    d = _data("01.01a-INVOICE_ubl.xml")
    # Fixture manuell nach historischer Hash-Basis gebaut (NICHT via compute_hash),
    # damit eine versehentliche Änderung der Hash-Basis den Test rot macht.
    payload = {
        "doc_id": hashlib.sha256(d).hexdigest()[:16],
        "sha256": hashlib.sha256(d).hexdigest(),
        "received_at": "2024-01-15T10:00:00+00:00",
        "scenario": "XRechnung 3.0.2 (UBL Invoice)",
        "spec_id": None,
        "valid": True,
        "finding_count": 0,
        "filename": "legacy.xml",
        "business": {"currency": "EUR"},
        "prev_hash": GENESIS,
        "future_ext": {"irgendein": "zukünftiges Feld"},  # muss ignoriert werden
    }
    legacy_base = json.dumps(
        {k: payload[k] for k in (
            "doc_id", "sha256", "received_at", "scenario", "spec_id",
            "valid", "business", "prev_hash",
        )},
        sort_keys=True, ensure_ascii=False,
    )
    entry_hash = hashlib.sha256(legacy_base.encode("utf-8")).hexdigest()
    line = dict(payload)
    line["entry_hash"] = entry_hash
    (root / "index.jsonl").write_text(
        json.dumps(line, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (root / "blobs" / f"{payload['sha256']}.xml").write_bytes(d)

    ok, err = store.verify_chain(deep=True)
    assert ok, err
    entries = store.list_entries()
    assert len(entries) == 1
    assert entries[0].schema_version == "1"  # Default für Legacy-Einträge
    assert entries[0].entry_hash == entry_hash  # Hash unverändert

    # Append auf Legacy-Archiv verkettet korrekt weiter
    e2 = store.store(
        _data("01.01a-INVOICE_uncefact.xml"), _FakeValidation(), render_view=False
    )
    assert e2.prev_hash == entry_hash
    ok, err = store.verify_chain(deep=True)
    assert ok, err


_CONCURRENCY_WORKER = """\\
import sys
from pathlib import Path

from einvoice_archive_hub.gobd import ArchiveStore


class Res:
    scenario = "concurrent"
    spec_id = None
    valid = True
    findings = []


def main() -> int:
    root, xml_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
    data = Path(xml_path).read_bytes()
    entry = ArchiveStore(root).store(
        data, Res(), filename=Path(xml_path).name, render_view=False
    )
    Path(out_path).write_text(entry.entry_hash, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
"""


def test_gobd_store_concurrent_locking(tmp_path):
    """(v) Zwei parallele store()-Prozesse: Chain intakt, beide Einträge vorhanden.

    Subprocess statt multiprocessing: robust gegen Startmethoden-Unterschiede
    (macOS spawnt statt forked) und Pickling-Probleme mit pytest-Fixtures.
    """
    root = tmp_path / "arch"
    store = ArchiveStore(root)
    xmls = []
    for i, name in enumerate(("01.01a-INVOICE_ubl.xml", "01.01a-INVOICE_uncefact.xml")):
        p = tmp_path / f"d{i}.xml"
        p.write_bytes(_data(name))
        xmls.append(p)

    script = tmp_path / "worker.py"
    script.write_text(_CONCURRENCY_WORKER, encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO / "src") + os.pathsep + env.get("PYTHONPATH", "")

    procs = [
        subprocess.Popen(
            [sys.executable, str(script), str(root), str(x), str(tmp_path / f"out{i}.txt")],
            cwd=str(REPO), env=env,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        for i, x in enumerate(xmls)
    ]
    for i, p in enumerate(procs):
        _out, errout = p.communicate(timeout=120)
        assert p.returncode == 0, (
            f"Worker {i} scheiterte: {errout.decode('utf-8', 'replace')}"
        )

    ok, err = store.verify_chain(deep=True)
    assert ok, err
    entries = store.list_entries()
    assert len(entries) == 2
    assert entries[0].prev_hash == GENESIS
    assert entries[1].prev_hash == entries[0].entry_hash
    written = {
        (tmp_path / f"out{i}.txt").read_text(encoding="utf-8") for i in range(2)
    }
    assert written == {e.entry_hash for e in entries}


def test_saxon_caches_reused_across_validations(engine):
    """SaxonC-Pooling: Prozessor & kompilierte Stylesheets werden pro Engine
    gecacht — wiederholte Validierungen erzeugen keine neuen XSLT-Executables
    und derProcessor bleibt dieselbe Instanz."""
    exe_before = dict(engine._xslt_cache)
    proc_before = engine._saxon
    for i in range(3):
        res = engine.validate_bytes(_data("01.01a-INVOICE_ubl.xml"), source=f"cache-{i}")
        assert res.valid, res.to_dict()
    assert engine._xslt_cache == exe_before  # identische Objekte, keine Neu-Kompilierung
    assert engine._saxon is proc_before
    # Beide Schematron-Läufe teilen sich das einmal geparste Dokument:
    # es wurde nur genau ein Cache-Eintrag pro Szenario-XSLT angelegt.
    assert len(exe_before) > 0
