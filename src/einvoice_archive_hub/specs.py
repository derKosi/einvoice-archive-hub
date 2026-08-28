"""Spezifikations-Routing: Erkennung des Rechnungsprofils und Zuordnung
zu XSD- und Schematron-Ressourcen (identisch zur KoSIT-Validator-Konfiguration
v2026-01-31, XRechnung 3.0.2).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

UBL_NS_INV = "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
UBL_NS_CN = "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2"
CBC_NS = "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2"
CAC_NS = "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
RSM_NS = "urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
RAM_NS = "urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100"

XR_ID = "urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0"
XR_EXT_ID = XR_ID + "#conformant#urn:xeinkauf.de:kosit:extension:xrechnung_3.0"
XR_CVD_ID = XR_ID + "#compliant#urn:xeinkauf.de:kosit:xrechnung:cvd_0.9"
EN16931_ID = "urn:cen.eu:en16931:2017"


@dataclass
class Scenario:
    """Ein Validierungsszenario analog zur KoSIT scenarios.xml."""

    name: str
    root_ns: str
    spec_ids: tuple[str, ...]
    spec_xpath: str  # XPath-Ausdruck, der die Spec-ID extrahiert (Relativ zum Root)
    xsd: str  # Pfad relativ zu third_party/koosit-validator-config/
    schematrons: list[str] = field(default_factory=list)

    def matches(self, root_tag: str, spec_id: str) -> bool:
        if root_tag_ns(root_tag) != self.root_ns:
            return False
        return spec_id in self.spec_ids


def root_tag_ns(tag: str) -> str:
    if tag.startswith("{"):
        return tag[1:].split("}", 1)[0]
    return ""


TP = Path("third_party/koosit-validator-config")

SCENARIOS: list[Scenario] = [
    Scenario(
        name="XRechnung 3.0.2 (UBL Invoice)",
        root_ns=UBL_NS_INV,
        spec_ids=(XR_ID, XR_EXT_ID, XR_CVD_ID),
        spec_xpath="/ubl-inv:Invoice/cbc:CustomizationID/text()",
        xsd=str(TP / "resources/ubl/2.1/xsd/maindoc/UBL-Invoice-2.1.xsd"),
        schematrons=[
            str(TP / "resources/ubl/2.1/xsl/EN16931-UBL-validation.xsl"),
            str(TP / "resources/xrechnung/3.0.2/xsl/XRechnung-UBL-validation.xsl"),
        ],
    ),
    Scenario(
        name="XRechnung 3.0.2 (UBL CreditNote)",
        root_ns=UBL_NS_CN,
        spec_ids=(XR_ID, XR_EXT_ID, XR_CVD_ID),
        spec_xpath="/ubl-cn:CreditNote/cbc:CustomizationID/text()",
        xsd=str(TP / "resources/ubl/2.1/xsd/maindoc/UBL-CreditNote-2.1.xsd"),
        schematrons=[
            str(TP / "resources/ubl/2.1/xsl/EN16931-UBL-validation.xsl"),
            str(TP / "resources/xrechnung/3.0.2/xsl/XRechnung-UBL-validation.xsl"),
        ],
    ),
    Scenario(
        name="XRechnung 3.0.2 (UN/CEFACT CII)",
        root_ns=RSM_NS,
        spec_ids=(XR_ID, XR_EXT_ID, XR_CVD_ID),
        spec_xpath=(
            "/rsm:CrossIndustryInvoice/rsm:ExchangedDocumentContext/"
            "ram:GuidelineSpecifiedDocumentContextParameter/ram:ID/text()"
        ),
        xsd=str(TP / "resources/cii/16b/xsd/CrossIndustryInvoice_100pD16B.xsd"),
        schematrons=[
            str(TP / "resources/cii/16b/xsl/EN16931-CII-validation.xsl"),
            str(TP / "resources/xrechnung/3.0.2/xsl/XRechnung-CII-validation.xsl"),
        ],
    ),
    Scenario(
        name="EN16931 (UBL Invoice)",
        root_ns=UBL_NS_INV,
        spec_ids=(EN16931_ID,),
        spec_xpath="/ubl-inv:Invoice/cbc:CustomizationID/text()",
        xsd=str(TP / "resources/ubl/2.1/xsd/maindoc/UBL-Invoice-2.1.xsd"),
        schematrons=[str(TP / "resources/ubl/2.1/xsl/EN16931-UBL-validation.xsl")],
    ),
    Scenario(
        name="EN16931 (UBL CreditNote)",
        root_ns=UBL_NS_CN,
        spec_ids=(EN16931_ID,),
        spec_xpath="/ubl-cn:CreditNote/cbc:CustomizationID/text()",
        xsd=str(TP / "resources/ubl/2.1/xsd/maindoc/UBL-CreditNote-2.1.xsd"),
        schematrons=[str(TP / "resources/ubl/2.1/xsl/EN16931-UBL-validation.xsl")],
    ),
    Scenario(
        name="EN16931 (UN/CEFACT CII)",
        root_ns=RSM_NS,
        spec_ids=(EN16931_ID,),
        spec_xpath=(
            "/rsm:CrossIndustryInvoice/rsm:ExchangedDocumentContext/"
            "ram:GuidelineSpecifiedDocumentContextParameter/ram:ID/text()"
        ),
        xsd=str(TP / "resources/cii/16b/xsd/CrossIndustryInvoice_100pD16B.xsd"),
        schematrons=[str(TP / "resources/cii/16b/xsl/EN16931-CII-validation.xsl")],
    ),
]

NSMAP = {
    "ubl-inv": UBL_NS_INV,
    "ubl-cn": UBL_NS_CN,
    "cbc": CBC_NS,
    "cac": CAC_NS,
    "rsm": RSM_NS,
    "ram": RAM_NS,
}
