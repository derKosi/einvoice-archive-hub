"""einvoice-archive-hub: XML-native E-Rechnungsarchiv (XRechnung/EN16931).

Kernidee: E-Rechnungen werden nicht nur als PDF, sondern mit ihren
strukturierten Daten (UBL / UN-CEFACT CII) GoBD-konform archiviert,
validiert (XSD + Schematron wie der KoSIT-Validator), indizierbar
abgelegt und mit einem eingebetteten offiziellen XRechnung-Viewer
angezeigt.
"""

# Single Source of Truth für die Version (statisch, kein
# importlib.metadata-Zirkelbezug) — cli.py und pyproject.toml
# halten denselben Wert.
__version__ = "0.5.0"
