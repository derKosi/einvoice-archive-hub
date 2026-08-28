"""Struktur-Index: Extraktion zentraler Geschäftsfelder aus UBL/CII-Rechnungen.

Damit wird das XML maschinenlesbar über Jahre haltbar abfragbar
(USt-Summen pro Lieferant, Beträge pro Zeitraum usw.).
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation

from lxml import etree

from . import specs

UBL = specs
UBL_NS = {
    "cbc": specs.CBC_NS,
    "cac": specs.CAC_NS,
}
BT_ISSUE_DATE = "issue_date"


def _txt(el) -> str | None:
    if el is None:
        return None
    t = (el.text or "").strip()
    return t or None


def _dec(v):
    if v is None:
        return None
    try:
        return float(Decimal(v.replace(",", ".")) if isinstance(v, str) else Decimal(str(v)))
    except (InvalidOperation, ValueError):
        return None


def extract_business(xml_bytes: bytes) -> dict:
    """Extrahiert Kernfelder (bewusst klein & robust gehalten)."""
    try:
        root = etree.fromstring(xml_bytes)
    except etree.XMLSyntaxError:
        return {}
    ns_root = specs.root_tag_ns(root.tag)

    if ns_root == specs.UBL_NS_INV:
        return _from_ubl(root, "Invoice")
    if ns_root == specs.UBL_NS_CN:
        return _from_ubl(root, "CreditNote")
    if ns_root == specs.RSM_NS:
        return _from_cii(root)
    return {}


def _from_ubl(root, doc_type: str) -> dict:
    NS = {
        "cbc": specs.CBC_NS,
        "cac": specs.CAC_NS,
    }
    get = lambda xp: root.findtext(xp, namespaces=NS)  # noqa: E731

    supplier = root.find("cac:AccountingSupplierParty/cac:Party", NS)
    buyer = root.find("cac:AccountingCustomerParty/cac:Party", NS)
    total = root.find("cac:LegalMonetaryTotal", NS)
    tax_total = root.find("cac:TaxTotal", NS)

    out = {
        "doc_type": doc_type,
        "invoice_number": get("cbc:ID"),
        "issue_date": get("cbc:IssueDate"),
        "due_date": get("cbc:DueDate"),
        "currency": get("cbc:DocumentCurrencyCode"),
        "supplier_name": _party_name(supplier),
        "buyer_name": _party_name(buyer),
        "buyer_leitweg_id": _leitweg(root),
        "total_amount": _dec(get("cbc:TaxInclusiveAmount") if total is None else total.findtext("cbc:TaxInclusiveAmount", namespaces=NS)),
        "net_amount": _dec(get("cbc:TaxExclusiveAmount")),
        "tax_amount": _dec(tax_total.findtext("cbc:TaxAmount", namespaces=NS) if tax_total is not None else None),
        "buyer_vat_id": get("cac:AccountingCustomerParty/cac:Party/cac:PartyTaxScheme/cbc:CompanyID"),
        "supplier_vat_id": get("cac:AccountingSupplierParty/cac:Party/cac:PartyTaxScheme/cbc:CompanyID"),
        "line_count": len(root.findall("cac:InvoiceLine", NS)) or len(root.findall("cac:CreditNoteLine", NS)),
    }
    return {k: v for k, v in out.items() if v is not None}


def _party_name(party) -> str | None:
    if party is None:
        return None
    n = party.find(".//cac:PartyLegalEntity/cbc:RegistrationName", UBL_NS)
    if n is None:
        n = party.find(".//cac:PartyName/cbc:Name", UBL_NS)
    return _txt(n)


def _leitweg(root) -> str | None:
    # XRechnung: BuyerReference (BT-10) trägt die Leitweg-ID bei B2G.
    v = root.findtext("cac:BuyerReference", namespaces=UBL_NS)
    if v and v.strip().startswith(("0", "9")) and "-" in v:
        return v.strip()
    return None


def _norm_date(v: str | None) -> str | None:
    """CII-Datumsformat (YYYYMMDD) nach ISO (YYYY-MM-DD) normieren."""
    if v and len(v) == 8 and v.isdigit():
        return f"{v[0:4]}-{v[4:6]}-{v[6:8]}"
    return v


def _from_cii(root) -> dict:
    NS = {
        "rsm": specs.RSM_NS,
        "ram": specs.RAM_NS,
        "udt": "urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100",
    }
    get = lambda xp: root.findtext(xp, namespaces=NS)  # noqa: E731

    def _party(party_path: str) -> str | None:
        p = root.find(party_path, NS)
        if p is None:
            return None
        n = p.find(".//ram:Name", NS)
        return _txt(n)

    spec_el = root.find(
        "rsm:ExchangedDocumentContext/ram:GuidelineSpecifiedDocumentContextParameter/ram:ID", NS
    )
    return {
        "doc_type": "CII-Invoice",
        "invoice_number": get("rsm:ExchangedDocument/ram:ID"),
        "issue_date": _norm_date(get("rsm:ExchangedDocument/ram:IssueDateTime/udt:DateTimeString")),
        "currency": get("rsm:SupplyChainTradeTransaction/ram:ApplicableHeaderTradeSettlement/ram:InvoiceCurrencyCode"),
        "supplier_name": _party("rsm:SupplyChainTradeTransaction/ram:ApplicableHeaderTradeAgreement/ram:SellerTradeParty"),
        "buyer_name": _party("rsm:SupplyChainTradeTransaction/ram:ApplicableHeaderTradeAgreement/ram:BuyerTradeParty"),
        "total_amount": _dec(
            get("rsm:SupplyChainTradeTransaction/ram:ApplicableHeaderTradeSettlement/ram:SpecifiedTradeSettlementHeaderMonetarySummation/ram:GrandTotalAmount")
        ),
        "net_amount": _dec(
            get("rsm:SupplyChainTradeTransaction/ram:ApplicableHeaderTradeSettlement/ram:SpecifiedTradeSettlementHeaderMonetarySummation/ram:TaxBasisTotalAmount")
        ),
        "tax_amount": _dec(
            get("rsm:SupplyChainTradeTransaction/ram:ApplicableHeaderTradeSettlement/ram:SpecifiedTradeSettlementHeaderMonetarySummation/ram:TaxTotalAmount")
        ),
        "spec_id": _txt(spec_el),
    }
