"""Praxis-Hinweise & Fehler-Erklärungen für den Rechnungseingang (advisory-only).

Wichtige Abgrenzung:
- Dieses Modul verändert **niemals** das KoSIT-Validierungsergebnis (`valid`)
  und schreibt nichts in den append-only GoBD-Index.
- Es übersetzt technische XSD-/Schematron-Findings in verständliches Deutsch
  und erkennt typische Praxis-Stolpersteine (z. B. unstrukturierte/mehrfache
  Skonti in BT-20, 0-Euro-/Textpositionen in BG-25, fehlendes Fälligkeitsdatum),
  inkl. kopierbarer Rückmelde-Vorlage für den Rechnungssteller.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from decimal import Decimal, InvalidOperation

from lxml import etree

from . import specs
from .engine import Finding
from .indexer import extract_business

_SKONTO_TAG_RE = re.compile(r"#SKONTO#TAGE=(\d+)#PROZENT=([0-9]+(?:[.,][0-9]+)?)#", re.IGNORECASE)
_DATE_TOKEN_RE = re.compile(r"\b\d{1,2}\.\d{1,2}\.\d{2,4}\b")

# Bekannte XRechnung/EN16931-Regeln -> verständliche Erklärung + Handlungsempfehlung
_RULE_EXPLANATIONS: dict[str, tuple[str, str]] = {
    "BR-DE-1": (
        "Zahlungsbedingungen (BT-20) oder Fälligkeitsdatum fehlen bzw. sind unvollständig.",
        "In der Rechnungssoftware ein Fälligkeitsdatum (BT-9) oder gültige Zahlungsbedingungen (BT-20) hinterlegen.",
    ),
    "BR-DE-15": (
        "Die Leitweg-ID / Käuferreferenz (BT-10) fehlt.",
        "Vom Rechnungsempfänger eine Käuferreferenz / Leitweg-ID erfragen und im Feld BT-10 (BuyerReference) eintragen.",
    ),
    "BR-DE-16": (
        "Bei Überweisung fehlen Bankverbindung/IBAN (BT-84) oder Zahlungsanweisungen.",
        "IBAN (BT-84) und Zahlungsart (z. B. Code 58 SEPA-Überweisung) in den Zahlungsdaten ergänzen.",
    ),
    "BR-DE-17": (
        "Der Zahlungsart-Code (BT-81) ist für XRechnung nicht zulässig.",
        "Einen gültigen UNTDID-4461-Code (z. B. 58 für SEPA-Überweisung) in der Rechnungssoftware wählen.",
    ),
    "BR-DE-21": (
        "Die Spezifikationskennung (BT-24) passt nicht zu XRechnung 3.0.",
        "Export-Profil in der Rechnungssoftware auf XRechnung 3.0.x aktualisieren.",
    ),
    "BR-CO-10": (
        "Die Summe der Positions-Nettobeträge (BT-106) stimmt nicht mit der Summe der einzelnen Positionen (BT-131) überein.",
        "Rundung und Positions-Summen in der Rechnungssoftware prüfen (Nettobeträge je Position müssen exakt aufsummieren).",
    ),
    "BR-CO-13": (
        "Der Rechnungs-Nettobetrag (BT-109) passt nicht zu Summe Positionen minus Abschläge plus Zuschläge.",
        "Dokumenten-Zu-/Abschläge (BG-20/BG-21) und Netto-Gesamtsumme abgleichen.",
    ),
    "BR-CO-15": (
        "Der Bruttobetrag (BT-112) weicht von Nettobetrag (BT-109) + Steuerbetrag (BT-110) ab.",
        "Steuerberechnung und Rundungsregeln in der Rechnungssoftware korrigieren.",
    ),
    "BR-CO-16": (
        "Der fällige Zahlbetrag (BT-115) passt nicht zu Bruttobetrag minus Vorauszahlungen.",
        "Anzahlungen / bereits gezahlte Beträge (BT-113) und Zahlbetrag (BT-115) prüfen.",
    ),
    "BR-S-08": (
        "Die Steueraufschlüsselung für den Steuersatz 'S' (Standard) stimmt rechnerisch nicht.",
        "Nettobasis und USt-Betrag je Steuersatz in der Steuerzusammenfassung (BG-23) korrigieren.",
    ),
}


@dataclass
class AdvisoryHint:
    """Einzelner Praxis-Hinweis (ohne Einfluss auf KoSIT `valid`)."""

    code: str
    title: str
    detail: str
    issuer_action: str
    location: str | None = None


@dataclass
class ExplainedFinding:
    """Verständliche Übersetzung eines technischen Validierungs-Findings."""

    severity: str
    rule_id: str | None
    summary: str
    issuer_action: str
    location: str | None = None
    raw_text: str = ""


@dataclass
class AdvisoryReport:
    """Gesamtbericht aus Fehler-Erklärungen, Praxis-Hinweisen und Rückmelde-Text."""

    explained_findings: list[ExplainedFinding] = field(default_factory=list)
    hints: list[AdvisoryHint] = field(default_factory=list)
    issuer_feedback: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def explain_finding(finding: Finding) -> ExplainedFinding:
    """Übersetzt ein einzelnes `Finding` in Klartext + Korrekturhinweis."""
    rid = (finding.rule_id or "").strip()
    if rid in _RULE_EXPLANATIONS:
        summary, action = _RULE_EXPLANATIONS[rid]
    elif finding.flag == "xsd":
        summary = "Technischer XML-Strukturfehler (XSD-Schema): " + finding.text[:220]
        action = "Die Rechnungssoftware erzeugt ungültiges XML-Schema — Software-Update oder Export-Einstellungen prüfen."
    elif finding.flag == "routing":
        summary = "Das XML-Format bzw. Profil wird nicht als gültige EN16931-/XRechnung-Datei erkannt."
        action = "Rechnung als XRechnung (UBL oder CII) oder ZUGFeRD-XML exportieren, kein proprietäres XML."
    else:
        summary = finding.text[:240]
        action = "Angaben in der Rechnungssoftware entsprechend der Regelprüfung korrigieren."

    return ExplainedFinding(
        severity=finding.severity,
        rule_id=finding.rule_id,
        summary=summary,
        issuer_action=action,
        location=finding.location,
        raw_text=finding.text,
    )


def _parse_decimal(raw: str | None) -> Decimal | None:
    if raw is None:
        return None
    s = raw.strip().replace(",", ".")
    if not s:
        return None
    try:
        return Decimal(s)
    except InvalidOperation:
        return None


def _analyze_payment_terms(payment_terms: list[str]) -> list[AdvisoryHint]:
    hints: list[AdvisoryHint] = []
    if not payment_terms:
        return hints

    joined = "\n".join(payment_terms)
    has_skonto_word = "skonto" in joined.lower()
    tag_matches = _SKONTO_TAG_RE.findall(joined)

    if has_skonto_word and not tag_matches:
        hints.append(
            AdvisoryHint(
                code="SKONTO_UNSTRUCTURED",
                title="Skonto nur als Freitext (nicht maschinenlesbar)",
                detail=(
                    "Die Zahlungsbedingungen (BT-20) erwähnen Skonto als Freitext ohne "
                    "XRechnung-#SKONTO#-Syntax. Buchhaltungsprogramme (z. B. DATEV) können "
                    "Skontofrist und Prozentsatz nicht automatisch auslesen."
                ),
                issuer_action=(
                    "Skonto in BT-20 nach XRechnung-Konvention strukturieren, z. B. "
                    "'#SKONTO#TAGE=14#PROZENT=2.00#' (eine Zeile je Skontostaffel)."
                ),
                location="BT-20",
            )
        )

    # Mehrere Daten oder mehrere Skonto-Zeilen im Freitext erkennen
    date_mentions = _DATE_TOKEN_RE.findall(joined)
    if len(date_mentions) >= 2 and not tag_matches:
        hints.append(
            AdvisoryHint(
                code="SKONTO_MULTIPLE_DATES",
                title="Mehrere Zahlungs-/Skontodaten im Freitext",
                detail=(
                    f"In BT-20 stehen mehrere Datumsangaben ({', '.join(date_mentions[:4])}) "
                    "im Freitext. Bei gestaffelten Skonti ohne #SKONTO#-Syntax drohen "
                    "Verwechslungen oder manuelle Rückfragen."
                ),
                issuer_action=(
                    "Gestaffelte Skonti je Zeile eindeutig als '#SKONTO#TAGE=…#PROZENT=…#' "
                    "angeben (statt mehrerer Datumsangaben im Fließtext)."
                ),
                location="BT-20",
            )
        )
    elif len(tag_matches) > 1:
        # Prüfen, ob Tage streng aufsteigend und Prozentsätze absteigend sind
        try:
            tiers = [(int(d), Decimal(p.replace(",", "."))) for d, p in tag_matches]
            days_list = [d for d, _ in tiers]
            if len(set(days_list)) != len(days_list):
                hints.append(
                    AdvisoryHint(
                        code="SKONTO_DUPLICATE_TIER",
                        title="Doppelte Skonto-Frist in #SKONTO#-Zeilen",
                        detail="Mehrere #SKONTO#-Einträge verwenden dieselbe Tagesfrist (TAGE=…).",
                        issuer_action="Jede Skontostaffel mit eindeutiger Frist (TAGE) und absteigendem Prozentwert angeben.",
                        location="BT-20",
                    )
                )
        except (ValueError, InvalidOperation):
            pass

    return hints


def analyze_xml_hints(xml_bytes: bytes) -> list[AdvisoryHint]:
    """Erkennt typische Praxis-Probleme in UBL- oder CII-Rechnungen."""
    try:
        root = etree.fromstring(xml_bytes)
    except etree.XMLSyntaxError:
        return []

    ns_root = specs.root_tag_ns(root.tag)
    hints: list[AdvisoryHint] = []

    if ns_root in (specs.UBL_NS_INV, specs.UBL_NS_CN):
        ns = {"cbc": specs.CBC_NS, "cac": specs.CAC_NS}
        terms = [
            (el.text or "").strip()
            for el in root.findall(".//cac:PaymentTerms/cbc:Note", ns)
            if (el.text or "").strip()
        ]
        hints.extend(_analyze_payment_terms(terms))

        due_date = (root.findtext("cbc:DueDate", namespaces=ns) or "").strip()
        payable = _parse_decimal(root.findtext("cac:LegalMonetaryTotal/cbc:PayableAmount", namespaces=ns))
        if payable is not None and payable > 0 and not due_date and not terms:
            hints.append(
                AdvisoryHint(
                    code="MISSING_DUE_DATE",
                    title="Fälligkeitsdatum und Zahlungsbedingungen fehlen",
                    detail="Bei positivem Zahlbetrag (BT-115) fehlen sowohl Fälligkeitsdatum (BT-9) als auch Zahlungsbedingungen (BT-20).",
                    issuer_action="Fälligkeitsdatum (BT-9) oder Zahlungsbedingungen (BT-20) in der Rechnung ergänzen.",
                    location="BT-9 / BT-20",
                )
            )

        buyer_ref = (root.findtext("cbc:BuyerReference", namespaces=ns) or "").strip()
        if not buyer_ref:
            hints.append(
                AdvisoryHint(
                    code="MISSING_BUYER_REFERENCE",
                    title="Käuferreferenz (BT-10) ist leer",
                    detail="Ohne Käuferreferenz (BT-10 / Leitweg-ID) ist oft keine automatische Empfänger-Zuordnung möglich.",
                    issuer_action="Bestellnummer, Kostenstelle oder Leitweg-ID des Empfängers in BT-10 angeben.",
                    location="BT-10",
                )
            )

        line_tag = "cac:InvoiceLine" if ns_root == specs.UBL_NS_INV else "cac:CreditNoteLine"
        qty_tag = "cbc:InvoicedQuantity" if ns_root == specs.UBL_NS_INV else "cbc:CreditedQuantity"
        zero_lines: list[str] = []
        for idx, line in enumerate(root.findall(line_tag, ns), start=1):
            lid = (line.findtext("cbc:ID", namespaces=ns) or str(idx)).strip()
            qty = _parse_decimal(line.findtext(qty_tag, namespaces=ns))
            net = _parse_decimal(line.findtext("cbc:LineExtensionAmount", namespaces=ns))
            price = _parse_decimal(line.findtext("cac:Price/cbc:PriceAmount", namespaces=ns))
            if (qty is not None and qty == 0) or (net is not None and net == 0 and (price is None or price == 0)):
                zero_lines.append(lid)
        if zero_lines:
            hints.append(
                AdvisoryHint(
                    code="TEXT_ONLY_LINE_ITEM",
                    title="Rechnungsposition(en) ohne Menge/Betrag (Textposition)",
                    detail=(
                        f"Position(en) {', '.join(zero_lines[:5])} haben Menge 0 oder Betrag 0,00. "
                        "Viele ERP-Systeme erwarten echte Rechnungspositionen und stolpern über reine Text-/Überschriftspositionen."
                    ),
                    issuer_action="Reine Hinweistexte als Rechnungskommentar (BT-22) oder Positionsbeschreibung (BT-154) statt eigener 0-Euro-Position anlegen.",
                    location=f"BG-25 ({', '.join(zero_lines[:5])})",
                )
            )

    elif ns_root == specs.RSM_NS:
        ns = {"rsm": specs.RSM_NS, "ram": specs.RAM_NS}
        terms = [
            (el.text or "").strip()
            for el in root.findall(".//ram:SpecifiedTradePaymentTerms/ram:Description", ns)
            if (el.text or "").strip()
        ]
        hints.extend(_analyze_payment_terms(terms))

        due_date = (
            root.findtext(
                ".//ram:SpecifiedTradePaymentTerms/ram:DueDateDateTime/udt:DateTimeString",
                namespaces={**ns, "udt": "urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100"},
            )
            or ""
        ).strip()
        payable = _parse_decimal(
            root.findtext(".//ram:SpecifiedTradeSettlementHeaderMonetarySummation/ram:DuePayableAmount", namespaces=ns)
        )
        if payable is not None and payable > 0 and not due_date and not terms:
            hints.append(
                AdvisoryHint(
                    code="MISSING_DUE_DATE",
                    title="Fälligkeitsdatum und Zahlungsbedingungen fehlen",
                    detail="Bei positivem Zahlbetrag (BT-115) fehlen sowohl Fälligkeitsdatum (BT-9) als auch Zahlungsbedingungen (BT-20).",
                    issuer_action="Fälligkeitsdatum (BT-9) oder Zahlungsbedingungen (BT-20) in der Rechnung ergänzen.",
                    location="BT-9 / BT-20",
                )
            )

        buyer_ref = (root.findtext(".//ram:ApplicableHeaderTradeAgreement/ram:BuyerReference", namespaces=ns) or "").strip()
        if not buyer_ref:
            hints.append(
                AdvisoryHint(
                    code="MISSING_BUYER_REFERENCE",
                    title="Käuferreferenz (BT-10) ist leer",
                    detail="Ohne Käuferreferenz (BT-10 / Leitweg-ID) ist oft keine automatische Empfänger-Zuordnung möglich.",
                    issuer_action="Bestellnummer, Kostenstelle oder Leitweg-ID des Empfängers in BT-10 angeben.",
                    location="BT-10",
                )
            )

        zero_lines = []
        for idx, item in enumerate(root.findall(".//ram:IncludedSupplyChainTradeLineItem", ns), start=1):
            lid = (item.findtext("ram:AssociatedDocumentLineDocument/ram:LineID", namespaces=ns) or str(idx)).strip()
            qty = _parse_decimal(item.findtext("ram:SpecifiedLineTradeDelivery/ram:BilledQuantity", namespaces=ns))
            net = _parse_decimal(
                item.findtext("ram:SpecifiedLineTradeSettlement/ram:SpecifiedTradeSettlementLineMonetarySummation/ram:LineTotalAmount", namespaces=ns)
            )
            price = _parse_decimal(
                item.findtext("ram:SpecifiedLineTradeAgreement/ram:NetPriceProductTradePrice/ram:ChargeAmount", namespaces=ns)
            )
            if (qty is not None and qty == 0) or (net is not None and net == 0 and (price is None or price == 0)):
                zero_lines.append(lid)
        if zero_lines:
            hints.append(
                AdvisoryHint(
                    code="TEXT_ONLY_LINE_ITEM",
                    title="Rechnungsposition(en) ohne Menge/Betrag (Textposition)",
                    detail=(
                        f"Position(en) {', '.join(zero_lines[:5])} haben Menge 0 oder Betrag 0,00. "
                        "Viele ERP-Systeme erwarten echte Rechnungspositionen und stolpern über reine Text-/Überschriftspositionen."
                    ),
                    issuer_action="Reine Hinweistexte als Rechnungskommentar (BT-22) oder Positionsbeschreibung (BT-154) statt eigener 0-Euro-Position anlegen.",
                    location=f"BG-25 ({', '.join(zero_lines[:5])})",
                )
            )

    return hints


def build_issuer_feedback(
    explained: Sequence[ExplainedFinding],
    hints: Sequence[AdvisoryHint],
    business: dict | None = None,
) -> str:
    """Erzeugt eine sachliche, kopierbare Rückmelde-Vorlage für den Rechnungssteller."""
    b = business or {}
    inv_no = b.get("invoice_id") or b.get("doc_id") or "(ohne Nummer)"
    issue_date = b.get("issue_date") or "(ohne Datum)"
    supplier = b.get("supplier_name") or "Damen und Herren"

    errors = [ef for ef in explained if ef.severity in ("error", "fatal")]
    if not errors and not hints:
        return (
            f"Betreff: Eingangsbestätigung E-Rechnung {inv_no} vom {issue_date}\n\n"
            f"Guten Tag {supplier},\n\n"
            "Ihre E-Rechnung ist technisch valide und ohne Auffälligkeiten eingegangen.\n"
        )

    lines = [
        f"Betreff: Rückmeldung zu Ihrer E-Rechnung {inv_no} vom {issue_date}",
        "",
        f"Guten Tag {supplier},",
        "",
    ]
    if errors:
        lines.append("bei der automatischen Prüfung Ihrer E-Rechnung sind folgende Fehler aufgetreten:")
        for i, ef in enumerate(errors[:10], start=1):
            rule = f"[{ef.rule_id}] " if ef.rule_id else ""
            lines.append(f"{i}. {rule}{ef.summary}")
            lines.append(f"   -> Bitte in Ihrer Software anpassen: {ef.issuer_action}")
        lines.append("")

    if hints:
        lines.append("Zusätzliche Hinweise für die reibungslose Verarbeitung:")
        for i, h in enumerate(hints[:10], start=1):
            lines.append(f"{i}. {h.title}: {h.detail}")
            lines.append(f"   -> Empfehlung: {h.issuer_action}")
        lines.append("")

    if errors:
        lines.append("Bitte senden Sie uns eine korrigierte E-Rechnung zu. Vielen Dank!")
    else:
        lines.append("Die Rechnung ist formal gültig; bei künftigen Rechnungen bitten wir um Beachtung der Hinweise. Vielen Dank!")
    return "\n".join(lines)


def analyze_invoice(
    xml_bytes: bytes,
    *,
    findings: Sequence[Finding] | None = None,
    business: dict | None = None,
) -> AdvisoryReport:
    """Erstellt einen vollständigen `AdvisoryReport` (Erklärungen + Praxis-Hinweise + Rückmeldung)."""
    biz = business if business is not None else extract_business(xml_bytes)
    explained = [explain_finding(f) for f in (findings or []) if f.severity in ("error", "fatal", "warning")]
    hints = analyze_xml_hints(xml_bytes)
    feedback = build_issuer_feedback(explained, hints, business=biz)
    return AdvisoryReport(explained_findings=explained, hints=hints, issuer_feedback=feedback)
