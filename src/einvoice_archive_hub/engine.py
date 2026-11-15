"""Validierungs-Engine: XSD-Validierung (lxml) + Schematron (SaxonC, XSLT 2.0).

Ergebnisformat ist ein einheitliches JSON-berichtsartiges Dict mit Fehlern
und Warnungen aus allen Schematron-Läufen (SVRL-Annotationen).
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from lxml import etree
from saxonche import PySaxonProcessor

from . import resources, specs


@dataclass
class Finding:
    severity: str  # "fatal" | "error" | "warning"
    flag: str  # "xsd" | "schematron" | "routing" | "system"
    text: str
    rule_id: str | None = None
    location: str | None = None
    scenario: str | None = None


@dataclass
class ValidationResult:
    source: str
    sha256: str
    scenario: str | None
    spec_id: str | None
    valid: bool
    findings: list[Finding] = field(default_factory=list)
    duration_ms: int = 0

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


class ValidationEngine:
    """Prozessweite Engine; kompiliert XSDs und Schematron-XSLTs einmalig.

    base_dir: Wurzel des Pakets/Repos, unter der third_party/ liegt.
    """

    def __init__(self, base_dir: str | Path | None = None):
        # Zentrale Discovery (resources.find_third_party) wirft bei fehlenden
        # Ressourcen eine klare FileNotFoundError inkl. Pfadliste; bei
        # explizit übergebenem base_dir bleibt das Verhalten wie bisher.
        self.base_dir = Path(base_dir) if base_dir else resources.find_third_party().parent
        tp = self.base_dir / "third_party" / "koosit-validator-config"
        if not tp.exists():
            raise FileNotFoundError(
                f"third_party/koosit-validator-config fehlt unter {self.base_dir}. "
                "Bitte vendor-Skript ausführen: python scripts/vendor_resources.py "
                f"(oder {resources.ENV_VAR} setzen)."
            )
        self._xsd_lock = threading.Lock()
        self._xsd_cache: dict[str, etree.XMLSchema] = {}
        self._tls = threading.local()

    @property
    def _saxon(self) -> PySaxonProcessor | None:
        return getattr(self._tls, "saxon", None)

    @property
    def _xslt_cache(self) -> dict[str, object]:
        cache: dict[str, object] | None = getattr(self._tls, "xslt_cache", None)
        if cache is None:
            cache = {}
            self._tls.xslt_cache = cache
        return cache

    # ---------- XSD ----------

    def _xsd(self, rel_path: str) -> etree.XMLSchema:
        with self._xsd_lock:
            if rel_path not in self._xsd_cache:
                doc = etree.parse(str(self.base_dir / rel_path))
                self._xsd_cache[rel_path] = etree.XMLSchema(doc)
            return self._xsd_cache[rel_path]

    # ---------- Schematron ----------

    def _saxon_processor(self) -> PySaxonProcessor:
        proc: PySaxonProcessor | None = getattr(self._tls, "saxon", None)
        if proc is None:
            proc = PySaxonProcessor(license=False)
            self._tls.saxon = proc
        return proc

    def _xslt_executable(self, rel_path: str):
        cache: dict[str, object] | None = getattr(self._tls, "xslt_cache", None)
        if cache is None:
            cache = {}
            self._tls.xslt_cache = cache
        if rel_path not in cache:
            xslt = self._saxon_processor().new_xslt30_processor()
            abs_path = str(self.base_dir / rel_path)
            cache[rel_path] = xslt.compile_stylesheet(stylesheet_file=abs_path)
        return cache[rel_path]

    # ---------- Routing ----------

    @staticmethod
    def detect_scenario(xml_bytes: bytes) -> tuple[specs.Scenario | None, str | None]:
        """Erkennt Root-Element + Spec-ID und wählt das Szenario."""
        try:
            root = etree.fromstring(xml_bytes)
        except etree.XMLSyntaxError as exc:
            raise ValueError(f"Kein wohlgeformtes XML: {exc}") from exc

        tag = root.tag
        ns = specs.root_tag_ns(tag)

        spec_id: str | None = None
        try:
            if ns == specs.UBL_NS_INV:
                v = root.find(f"{{{specs.CBC_NS}}}CustomizationID")
                spec_id = (v.text or "").strip() if v is not None else None
            elif ns == specs.UBL_NS_CN:
                v = root.find(f"{{{specs.CBC_NS}}}CustomizationID")
                spec_id = (v.text or "").strip() if v is not None else None
            elif ns == specs.RSM_NS:
                v = root.find(
                    f"{{{specs.RSM_NS}}}ExchangedDocumentContext/"
                    f"{{{specs.RAM_NS}}}GuidelineSpecifiedDocumentContextParameter/"
                    f"{{{specs.RAM_NS}}}ID"
                )
                spec_id = (v.text or "").strip() if v is not None else None
        except Exception:  # noqa: BLE001
            spec_id = None

        for scenario in specs.SCENARIOS:
            if scenario.matches(tag, spec_id or ""):
                return scenario, spec_id
        return None, spec_id

    # ---------- Hauptfunktion ----------

    def validate_bytes(self, xml_bytes: bytes, source: str = "<bytes>") -> ValidationResult:
        t0 = time.monotonic()
        sha = hashlib.sha256(xml_bytes).hexdigest()
        findings: list[Finding] = []
        scenario = None
        spec_id = None

        try:
            scenario, spec_id = self.detect_scenario(xml_bytes)
        except ValueError as exc:
            findings.append(Finding("fatal", "routing", str(exc)))
            return ValidationResult(source, sha, None, None, False, findings, self._ms(t0))

        if scenario is None:
            findings.append(
                Finding(
                    "fatal",
                    "routing",
                    "Kein unterstütztes Profil erkannt (Root-NS/Spec-ID passen zu keinem Szenario).",
                )
            )
            return ValidationResult(source, sha, None, spec_id, False, findings, self._ms(t0))

        root = etree.fromstring(xml_bytes)

        # 1) XSD
        try:
            schema = self._xsd(scenario.xsd)
            if not schema.validate(root.getroottree()):
                for err in schema.error_log:
                    findings.append(
                        Finding("error", "xsd", str(err.message), location=f"line {err.line}", scenario=scenario.name)
                    )
        except etree.LxmlError as exc:
            findings.append(Finding("fatal", "xsd", f"XSD-Fehler: {exc}", scenario=scenario.name))

        # 2) Schematron(s) via SaxonC — das Dokument wird EINMAL für alle
        # Schematron-Läufe geparst (kompilierte Stylesheets und Processor
        # liegen pro Thread in threading.local() für echte Parallelität).
        try:
            node = self._saxon_processor().parse_xml(xml_text=xml_bytes.decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            node = None
            findings.append(Finding("fatal", "system", f"XML für SaxonC nicht parsbar: {exc}", scenario=scenario.name))
        for sch_rel in scenario.schematrons:
            if node is None:
                break
            try:
                exe = self._xslt_executable(sch_rel)
                svrl = exe.transform_to_string(xdm_node=node)
                findings.extend(self._parse_svrl(svrl, scenario.name))
            except Exception as exc:  # noqa: BLE001
                findings.append(
                    Finding("fatal", "system", f"Schematron-Lauf fehlgeschlagen ({sch_rel}): {exc}", scenario=scenario.name)
                )

        errors = [f for f in findings if f.severity in ("error", "fatal")]
        return ValidationResult(
            source=source,
            sha256=sha,
            scenario=scenario.name,
            spec_id=spec_id,
            valid=not errors,
            findings=findings,
            duration_ms=self._ms(t0),
        )

    def validate_file(self, path: str | Path) -> ValidationResult:
        p = Path(path)
        return self.validate_bytes(p.read_bytes(), source=str(p))

    # ---------- SVRL ----------

    @staticmethod
    def _parse_svrl(svrl_xml: str, scenario_name: str) -> list[Finding]:
        out: list[Finding] = []
        try:
            tree = etree.fromstring(svrl_xml.encode("utf-8"))
        except etree.XMLSyntaxError:
            return [Finding("fatal", "system", "SVRL nicht parsbar", scenario=scenario_name)]
        ns = {"svrl": "http://purl.oclc.org/dsdl/svrl"}
        for fired in tree.findall(".//svrl:successful-report", ns):
            rid = fired.get("id")
            loc = fired.get("location")
            text = "".join(fired.itertext()).strip()
            out.append(Finding("error", "schematron", text, rule_id=rid, location=loc, scenario=scenario_name))
        for fired in tree.findall(".//svrl:failed-assert", ns):
            rid = fired.get("id")
            flag = (fired.get("flag") or "").lower()
            # KoSIT-Konvention: flag="warning"/"information" = Soll-Regeln ("sollte"),
            # alles andere = Muss-Regel ("muss") und damit ein Fehler.
            sev = "warning" if ("warning" in flag or "information" in flag) else "error"
            loc = fired.get("location")
            text = "".join(fired.itertext()).strip()
            out.append(Finding(sev, "schematron", text, rule_id=rid, location=loc, scenario=scenario_name))
        return out

    @staticmethod
    def _ms(t0: float) -> int:
        return int((time.monotonic() - t0) * 1000)
