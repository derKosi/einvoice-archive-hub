"""Verfahrensdokumentation (GoBD) — automatisch generiert aus dem Archiv.

Statt ein Autoring-Formular zu füllen, wird die VD aus dem tatsächlichen
Systemzustand erzeugt: verwendete Referenz-Ressourcen (XSDs/Schematrons
mit Versionspfaden), Engine-Verhalten, Store-Parameter, Integritäts- und
Zeitstempel-Status, Ingest-Kanäle. Ergebnis ist jederzeit aktuell und
auditfähig (Markdown, optional in PDF-Bundles kopierbar).
"""
from __future__ import annotations

import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, resources


def _scan_third_party() -> list[dict]:
    """Listet die gebündelten Referenz-Ressourcen mit Pfad & Größe.

    Lauter Fehler: Fehlt third_party/, propagiert die FileNotFoundError
    aus resources.find_third_party() — eine Verfahrensdokumentation ohne
    belegbare Ressourcen darf nicht still als leere Liste entstehen.
    """
    items = []
    tp = resources.find_third_party()
    for base in sorted(tp.iterdir()):
        if not base.is_dir():
            continue
        for f in sorted(base.rglob("*")):
            if f.is_file() and f.suffix.lower() in (".xsl", ".xsd", ".sch", ".css", ".js"):
                items.append(
                    {
                        "path": str(f.relative_to(tp)),
                        "size": f.stat().st_size,
                        "sha256": _file_sha(f),
                    }
                )
    return items


def _file_sha(p: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_verfahrensdoku(
    store,
    engine=None,
    renderer=None,
    out_path: str | Path | None = None,
) -> str:
    """Erzeugt die Verfahrensdokumentation als Markdown.

    store:   ArchiveStore (bestimmt Zähler, Zeitraum, Zeitstempel-Quote)
    engine:  ValidationEngine (bestimmt Szenarien/Ressourcen) — optional
    renderer: HtmlRenderer (Viewer-Fähigkeit) — optional
    """
    entries = store.list_entries()
    now = datetime.now(timezone.utc)
    ok, err = store.verify_chain()

    scenarios = engine and ", ".join(s.name for s in __import__("einvoice_archive_hub.specs", fromlist=["SCENARIOS"]).SCENARIOS) or ""

    ts_entries = [e for e in entries if (e.business or {}).get("ts_time")]
    ts_quote = f"{len(ts_entries)}/{len(entries)}" if entries else "0/0"
    ts_sig_ok = [
        e for e in ts_entries if (e.business or {}).get("ts_signature_ok") is True
    ]
    sig_quote = f"{len(ts_sig_ok)}/{len(ts_entries)}" if ts_entries else "0/0"

    dates = sorted((e.business or {}).get("issue_date") or "" for e in entries if e.business)
    date_range = f"{dates[0]} bis {dates[-1]}" if dates else "—"

    lines: list[str] = [
        "# Verfahrensdokumentation E-Rechnungsarchiv",
        "",
        f"**Erzeugt:** {now.isoformat(timespec='seconds')}",
        f"**Archiv-Root:** `{store.root}`",
        f"**Software:** einvoice-archive-hub v{__version__} (Python {sys.version.split()[0]}, {platform.system()} {platform.release()})",
        "",
        "## 1. Verfahrenszweck",
        "",
        "Revisionssichere Aufnahme und Aufbewahrung elektronischer Rechnungen",
        "(XRechnung 3.0.x / EN16931, UBL und UN/CEFACT CII; ZUGFeRD-PDF-Container)",
        "gemäß GoBD: Unveränderbarkeit, Nachvollziehbarkeit, Lesbarkeit.",
        "",
        "## 2. Datenfluss",
        "",
        "1. Annahme (CLI `eah archive put`, Web-UI `POST /api/ingest`, ZUGFeRD-PDF-Ingest)",
        "2. Profil-Routing (Root-Namespace + CustomizationID/Guideline-ID)",
        "3. Validierung: XSD (lxml) → Schematron EN16931 → Schematron XRechnung (SaxonC-HE)",
        "4. Strukturdaten-Extraktion (BT-Kernfelder) in den Index",
        "5. Ablage: Original-XML als SHA-256-Blob, append-only JSONL-Index mit Hash-Chain",
        "6. Optional: RFC-3161-Zeitstempel (TSA) je Dokument; HTML-Ansicht via KoSIT-Viewer",
        "",
        "## 3. Integritätsverfahren",
        "",
        f"- Hash-Chain: **{'OK' if ok else 'FEHLER: ' + str(err)}**",
        f"- Einträge gesamt: {len(entries)}",
        "- Verfahren: SHA-256 je Blob; je Index-Eintrag Hash über kanonisches JSON inkl. prev_hash (Genesis: 64×0)",
        "- Beweisgrenze: Chain belegt Integrität ab Aufnahmezeit; Unabhängigkeit der Aufnahmezeit nur mit Zeitstempeln",
        f"- Zeitstempel-Quote: {ts_quote} (RFC 3161)",
        f"- Zeitstempel-Signaturprüfung (CMS, gegen im Token enthaltenes TSA-Zertifikat): {sig_quote} OK",
        "",
        "## 4. Verwendete Referenz-Ressourcen",
        "",
        f"Validierungsszenarien: {scenarios or '(Engine nicht angegeben)'}",
        "",
        "Gebündelte Artefakte (third_party/, SHA-256 im Anhang der Vollständigkeit halber):",
        "",
    ]

    resources = _scan_third_party()
    for r in resources:
        lines.append(f"- `{r['path']}` ({r['size']} B, sha256 {r['sha256'][:16]}…)")

    lines += [
        "",
        "## 5. Aufbewahrungsdaten",
        "",
        f"- Zeitraum der Belege: {date_range}",
        f"- Anzahl Dokumente: {len(entries)}",
        "- Archiv-Verzeichnisse: `blobs/` (Original-XML), `views/` (HTML-Ansichten), `index.jsonl`",
        "",
        "## 6. Zugriffe und Rollen",
        "",
        "- CLI/Web-Zugriff folgt dem Dateisystem-Berechtigungskonzept des Betriebs;",
        "  das Verfahren definiert keine eigenen Rollen (v0.2: Mandanten-/Rollentrennung).",
        "",
        "## 7. Ausnahmen und Bekannte Grenzen",
        "",
        "- Keine qualifizierten Zeitstempel (eIDAS) und keine TR-ESOR-Einbettung (Roadmap)",
        "- TSA-Signaturprüfung nur gegen das im Token enthaltene TSA-Zertifikat; "
        "vollständige Zertifikatskette/OCSP/CRL bleibt Roadmap (siehe timestamping.py)",
        "- Löschungen sind nicht vorgesehen (append-only); Korrekturen erfolgen über Folgebelege",
        "",
        "---",
        f"*Automatisch generiert von einvoice-archive-hub v{__version__}; dieser Bericht ist",
        "Teil der Verfahrensdokumentation gemäß GoBD (Nachvollziehbarkeit des DV-Verfahrens).*",
    ]

    text = "\n".join(lines)
    if out_path:
        Path(out_path).write_text(text, encoding="utf-8")
    return text
