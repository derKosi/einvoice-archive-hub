# Third-Party Notices

Dieses Repository bündelt (unverändert) Referenz-Artefakte offizieller Stellen.
Alle gebündelten Artefakte liegen in `third_party/` und behalten ihre
ursprünglichen Lizenzen:

| Artefakt | Quelle | Lizenz |
|---|---|---|
| EN16931-Schematron-XSLTs (UBL/CII) | https://github.com/ConnectingEurope/eInvoicing-EN16931 (Release v2026-01-31 bzw. KoSIT-Bundle) | EUPL-1.2 |
| UBL 2.1 / UN/CEFACT D16B XML-Schemas | im KoSIT-Validator-Konfigurations-Bundle enthalten | gemäß Quelle |
| XRechnung-Schematron-XSLTs (3.0.2) | https://github.com/itplr-kosit/validator-configuration-xrechnung (Release v2026-01-31) | Apache-2.0 |
| XRechnung-Viewer (HTML-Visualisierung) | https://github.com/itplr-kosit/xrechnung-visualization | Apache-2.0 |
| Testinstanzen (Samples) | https://github.com/itplr-kosit/xrechnung-testsuite | Apache-2.0 |

Apache-2.0-Lizenztexte: siehe LICENSE-Dateien der Ursprungsprojekte.
EUPL-1.2: https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12

Die Validierungs-XSLTs und XML-Schemas wurden exakt aus dem offiziellen
KoSIT-Release `validator-configuration-xrechnung v2026-01-31`
(XRechnung 3.0.2-kompatibel) übernommen, damit Validierungsergebnisse
kompatibel zum KoSIT-Validator sind.

Python-Abhängigkeiten: lxml (BSD), saxonche / SaxonC-HE 13 (MPL-2.0).
