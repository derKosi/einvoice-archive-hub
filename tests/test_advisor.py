"""Tests für advisor.py: Praxis-Hinweise, Fehler-Erklärungen und Rückmelde-Vorlage."""
from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from einvoice_archive_hub.advisor import analyze_invoice, explain_finding
from einvoice_archive_hub.cli import main as cli_main
from einvoice_archive_hub.engine import Finding
from einvoice_archive_hub.gobd import ArchiveStore
from einvoice_archive_hub.webui import build_server

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"

_UBL_SAMPLE = b"""<?xml version="1.0" encoding="UTF-8"?>
<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
         xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
         xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:ID>RE-2026-01</cbc:ID>
  <cbc:IssueDate>2026-02-01</cbc:IssueDate>
  <cac:PaymentTerms>
    <cbc:Note>2% Skonto bis 10.02.2026, 1% Skonto bis 20.02.2026, netto bis 01.03.2026</cbc:Note>
  </cac:PaymentTerms>
  <cac:LegalMonetaryTotal>
    <cbc:PayableAmount currencyID="EUR">119.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
  <cac:InvoiceLine>
    <cbc:ID>1</cbc:ID>
    <cbc:InvoicedQuantity unitCode="C62">0</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="EUR">0.00</cbc:LineExtensionAmount>
    <cac:Price><cbc:PriceAmount currencyID="EUR">0.00</cbc:PriceAmount></cac:Price>
  </cac:InvoiceLine>
</Invoice>
"""

_CII_SAMPLE = b"""<?xml version="1.0" encoding="UTF-8"?>
<rsm:CrossIndustryInvoice
    xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
    xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100"
    xmlns:udt="urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100">
  <rsm:SupplyChainTradeTransaction>
    <ram:IncludedSupplyChainTradeLineItem>
      <ram:AssociatedDocumentLineDocument><ram:LineID>T1</ram:LineID></ram:AssociatedDocumentLineDocument>
      <ram:SpecifiedLineTradeAgreement>
        <ram:NetPriceProductTradePrice><ram:ChargeAmount>0.00</ram:ChargeAmount></ram:NetPriceProductTradePrice>
      </ram:SpecifiedLineTradeAgreement>
      <ram:SpecifiedLineTradeDelivery><ram:BilledQuantity unitCode="C62">0</ram:BilledQuantity></ram:SpecifiedLineTradeDelivery>
      <ram:SpecifiedLineTradeSettlement>
        <ram:SpecifiedTradeSettlementLineMonetarySummation>
          <ram:LineTotalAmount>0.00</ram:LineTotalAmount>
        </ram:SpecifiedTradeSettlementLineMonetarySummation>
      </ram:SpecifiedLineTradeSettlement>
    </ram:IncludedSupplyChainTradeLineItem>
    <ram:ApplicableHeaderTradeAgreement/>
    <ram:ApplicableHeaderTradeSettlement>
      <ram:SpecifiedTradeSettlementHeaderMonetarySummation>
        <ram:DuePayableAmount>100.00</ram:DuePayableAmount>
      </ram:SpecifiedTradeSettlementHeaderMonetarySummation>
    </ram:ApplicableHeaderTradeSettlement>
  </rsm:SupplyChainTradeTransaction>
</rsm:CrossIndustryInvoice>
"""


def test_advisor_detects_skonto_and_text_position_ubl():
    rep = analyze_invoice(
        _UBL_SAMPLE,
        findings=[Finding("error", "schematron", "BR-DE-15 failed", rule_id="BR-DE-15")],
        business={"invoice_id": "RE-2026-01", "issue_date": "2026-02-01", "supplier_name": "Muster GmbH"},
    )
    codes = {h.code for h in rep.hints}
    assert "SKONTO_UNSTRUCTURED" in codes
    assert "SKONTO_MULTIPLE_DATES" in codes
    assert "TEXT_ONLY_LINE_ITEM" in codes
    assert "MISSING_BUYER_REFERENCE" in codes
    assert len(rep.explained_findings) == 1
    assert "Leitweg-ID" in rep.explained_findings[0].summary
    assert "RE-2026-01" in rep.issuer_feedback
    assert "Muster GmbH" in rep.issuer_feedback
    assert "#SKONTO#" in rep.issuer_feedback


def test_advisor_detects_cii_missing_due_date_and_text_line():
    rep = analyze_invoice(_CII_SAMPLE)
    codes = {h.code for h in rep.hints}
    assert "MISSING_DUE_DATE" in codes
    assert "MISSING_BUYER_REFERENCE" in codes
    assert "TEXT_ONLY_LINE_ITEM" in codes


def test_advisor_structured_skonto_clean_and_duplicate_tier():
    clean_ubl = _UBL_SAMPLE.replace(
        b"2% Skonto bis 10.02.2026, 1% Skonto bis 20.02.2026, netto bis 01.03.2026",
        b"#SKONTO#TAGE=14#PROZENT=2.00#\n#SKONTO#TAGE=30#PROZENT=1.00#",
    )
    rep_clean = analyze_invoice(clean_ubl)
    assert not any(h.code.startswith("SKONTO_") for h in rep_clean.hints)

    dup_ubl = _UBL_SAMPLE.replace(
        b"2% Skonto bis 10.02.2026, 1% Skonto bis 20.02.2026, netto bis 01.03.2026",
        b"#SKONTO#TAGE=14#PROZENT=2.00#\n#SKONTO#TAGE=14#PROZENT=1.00#",
    )
    rep_dup = analyze_invoice(dup_ubl)
    assert any(h.code == "SKONTO_DUPLICATE_TIER" for h in rep_dup.hints)


def test_explain_finding_xsd_and_routing():
    ef_xsd = explain_finding(Finding("error", "xsd", "Element foo invalid"))
    assert "XML-Strukturfehler" in ef_xsd.summary
    ef_route = explain_finding(Finding("fatal", "routing", "unknown"))
    assert "EN16931" in ef_route.summary


def test_cli_archive_explain_json(tmp_path, capsys):
    root = tmp_path / "arch"
    xml_path = tmp_path / "sample.xml"
    xml_path.write_bytes(_UBL_SAMPLE)
    rc_put = cli_main(["archive", "--root", str(root), "put", str(xml_path)])
    assert rc_put == 1  # invalide Rechnung wird archiviert (Exit 1)
    capsys.readouterr()

    doc_id = ArchiveStore(root).list_entries()[0].doc_id
    rc = cli_main(["archive", "--root", str(root), "explain", doc_id[:8], "--json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["doc_id"] == doc_id
    assert payload["valid"] is False
    assert any(h["code"] == "SKONTO_UNSTRUCTURED" for h in payload["hints"])
    assert "Rückmeldung" in payload["issuer_feedback"]


def test_webui_entry_page_renders_advisor_feedback(tmp_path):
    class _FakeVal:
        scenario = "Test"
        spec_id = None
        valid = False
        findings: list = []

    root = tmp_path / "arch"
    store = ArchiveStore(root)
    entry = store.store(
        _UBL_SAMPLE,
        _FakeVal(),
        business={"invoice_id": "RE-2026-01", "supplier_name": '<script>alert("x")</script>'},
        filename="sample.xml",
        render_view=False,
    )

    srv = build_server(str(root), "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{srv.server_address[1]}/entry/{entry.doc_id}",
            timeout=10,
        ) as resp:
            html_body = resp.read().decode("utf-8")
        assert "Praxis-Hinweise" in html_body
        assert "Rückmelde-Vorlage für Rechnungssteller" in html_body
        assert "SKONTO_UNSTRUCTURED" in html_body or "Skonto nur als Freitext" in html_body
        assert "<script>alert" not in html_body
    finally:
        srv.shutdown()
        srv.server_close()
