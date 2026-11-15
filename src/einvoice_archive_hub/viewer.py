"""HTML-Rendering mit dem offiziellen KoSIT XRechnung-Viewer (XSLT 2.0, SaxonC).

Pipeline: UBL/CII -> XR-Zwischenformat (ubl-invoice-xr.xsl / cii-xr.xsl)
          -> HTML (xrechnung-html.xsl)
"""
from __future__ import annotations

import threading
from pathlib import Path

from saxonche import PySaxonProcessor

from . import resources

# Pfad relativ zum third_party/-Root (wird über resources.find_third_party() aufgelöst)
VIS_DIR = Path("xrechnung-visualization/src/xsl")


class HtmlRenderer:
    def __init__(self, base_dir: str | Path | None = None):
        self.base_dir = Path(base_dir) if base_dir else resources.find_third_party()
        self.vis = self.base_dir / VIS_DIR
        if not (self.vis / "xrechnung-html.xsl").exists():
            raise FileNotFoundError(
                f"XRechnung-Viewer fehlt unter {self.vis}. "
                "Bitte vendor-Skript ausführen: python scripts/vendor_resources.py "
                f"(oder {resources.ENV_VAR} setzen)."
            )
        self._lock = threading.RLock()
        self._proc: PySaxonProcessor | None = None
        self._cache: dict[str, object] = {}

    def _saxon(self) -> PySaxonProcessor:
        with self._lock:
            if self._proc is None:
                self._proc = PySaxonProcessor(license=False)
            return self._proc

    def _exe(self, name: str):
        with self._lock:
            if name not in self._cache:
                xslt = self._saxon().new_xslt30_processor()
                self._cache[name] = xslt.compile_stylesheet(stylesheet_file=str(self.vis / name))
            return self._cache[name]

    def render_html(self, xml_bytes: bytes, lang: str = "de") -> str:
        """Rendert eine UBL- oder CII-Rechnung als vollständige HTML-Seite."""
        from . import specs

        root_tag_ns = ""
        raw = xml_bytes[:65536]
        if b"<" in raw:
            try:
                from lxml import etree

                root = etree.fromstring(xml_bytes)
                tag = root.tag
                root_tag_ns = tag[1:].split("}", 1)[0] if tag.startswith("{") else ""
            except etree.XMLSyntaxError:
                pass

        xml_text = xml_bytes.decode("utf-8")
        with self._lock:
            proc = self._saxon()
            node = proc.parse_xml(xml_text=xml_text)

            # Schritt 1: nach XR-Zwischenformat
            if root_tag_ns == specs.UBL_NS_INV:
                exe1 = self._exe("ubl-invoice-xr.xsl")
            elif root_tag_ns == specs.UBL_NS_CN:
                exe1 = self._exe("ubl-creditnote-xr.xsl")
            elif root_tag_ns == specs.RSM_NS:
                exe1 = self._exe("cii-xr.xsl")
            else:
                raise ValueError(f"Nicht renderbares Format: Root-NS {root_tag_ns!r}")
            xr_xml = exe1.transform_to_string(xdm_node=node)

            # Schritt 2: XR -> HTML (Viewer)
            node2 = proc.parse_xml(xml_text=xr_xml)
            exe2 = self._exe("xrechnung-html.xsl")
            exe2.set_parameter("lang", proc.make_string_value(lang))
            html = exe2.transform_to_string(xdm_node=node2)
            return html
