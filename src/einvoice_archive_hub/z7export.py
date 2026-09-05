"""Z7/GDPdU-Export: Datenträgerüberlassung für die digitale Betriebsprüfung.

Erzeugt ein Prüfungs-Export-Verzeichnis (Z3-Zugriff, "GDPdU-angelehnt"):
- index.xml   — maschinenlesbare Datenbeschreibung (Tabellen, Felder,
                Encoding, Trennzeichen) je GDPdU-Konvention
- rechnungen.csv — alle Archiv-Einträge mit dokumentierten Feldern (UTF-8)
- belege/     — Kopien der Original-XML-Blobs (SHA-256-Namen) + SHA256SUMS
- chain-report.json — Integritätsstatus zum Exportzeitpunkt

Hinweis v0.3: Encoding ist UTF-8 (deklariert); klassisch fordern manche
Prüfwerkzeuge ISO-8859-15 — konfigurierbar in einer Folgestudie.
"""
from __future__ import annotations

import csv
import json
import shutil
from pathlib import Path
from xml.sax.saxutils import escape

INDEX_FIELDS: list[tuple[str, str, str]] = [
    ("doc_id", "Eindeutige Dokument-ID (SHA-256-Präfix, 16 Hexzeichen)", "TEXT"),
    ("sha256", "SHA-256 des Original-XML", "TEXT"),
    ("received_at", "Aufnahmezeitpunkt im Archiv (ISO 8601, UTC)", "DATETIME"),
    ("scenario", "Erkanntes Validierungsszenario (KoSIT-Profil)", "TEXT"),
    ("spec_id", "Profil-ID (CustomizationID/Guideline-ID)", "TEXT"),
    ("valid", "Validierungsergebnis (true/false)", "BOOLEAN"),
    ("invoice_number", "Rechnungsnummer (BT-1)", "TEXT"),
    ("issue_date", "Rechnungsdatum (BT-2, ISO 8601)", "DATE"),
    ("due_date", "Fälligkeitsdatum (BT-9, ISO 8601)", "DATE"),
    ("currency", "Währung (BT-5)", "TEXT"),
    ("supplier_name", "Verkäufername (BT-27)", "TEXT"),
    ("buyer_name", "Käufername (BT-44)", "TEXT"),
    ("buyer_leitweg_id", "Käuferreferenz/Leitweg-ID (BT-10), wenn vorhanden", "TEXT"),
    ("net_amount", "Nettobetrag (BT-131, Dezimalpunkt)", "DECIMAL"),
    ("tax_amount", "Steuerbetrag gesamt (BT-110, Dezimalpunkt)", "DECIMAL"),
    ("total_amount", "Bruttobetrag (BT-112, Dezimalpunkt)", "DECIMAL"),
    ("filename", "Original-Dateiname bei Aufnahme", "TEXT"),
    ("timestamp", "RFC-3161-Zeitstempel (gen_time), wenn vorhanden", "DATETIME"),
]


def _field_value(e, field: str) -> str:
    if hasattr(e, field):
        v = getattr(e, field)
        if v is None:
            return ""
        return str(v).lower() if isinstance(v, bool) else str(v)
    return str((e.business or {}).get(field, "") or "")


def export_z7(store, out_dir: str | Path | None = None) -> Path:
    """Erzeugt den Z7-Export im Archiv-Root (oder gegebenem Pfad)."""
    out = Path(out_dir) if out_dir else store.root / "z7-export"
    out.mkdir(parents=True, exist_ok=True)

    entries = store.list_entries()
    ok, err = store.verify_chain()

    # ---------- rechnungen.csv ----------
    csv_path = out / "rechnungen.csv"
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        w.writerow([f[0] for f in INDEX_FIELDS])
        for e in entries:
            w.writerow([_field_value(e, f[0]) for f in INDEX_FIELDS])

    # ---------- index.xml ----------
    def field_xml() -> str:
        parts = []
        for name, desc, dtype in INDEX_FIELDS:
            parts.append(
                "    <Field>\n"
                f"      <Name>{escape(name)}</Name>\n"
                f"      <Beschreibung>{escape(desc)}</Beschreibung>\n"
                f"      <Datentyp>{escape(dtype)}</Datentyp>\n"
                "    </Field>"
            )
        return "\n".join(parts)

    index_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<DataIndex>
  <Version>1.0</Version>
  <Datenanbieter>
    <Name>einvoice-archive-hub</Name>
    <Software>einvoice-archive-hub (GoBD-E-Rechnungsarchiv)</Software>
    <Verfahrensbeschreibung>Siehe verfahrensdokumentation.md im Archiv-Root; Export enthält unveränderte Kopien der Original-XML (SHA-256 benannt) und die dokumentierte Tabelle 'rechnungen'.</Verfahrensbeschreibung>
  </Datenanbieter>
  <DataCategory>
    <Name>rechnungen</Name>
    <Table>
      <Name>rechnungen</Name>
      <Beschreibung>E-Rechnungsindex: Metadaten und Strukturdaten aller archivierten Belege</Beschreibung>
      <Media>
        <Name>rechnungen.csv</Name>
        <Encoding>UTF-8</Encoding>
        <Trennzeichen>;</Trennzeichen>
        <Datensatztrenner>CR+LF</Datensatztrenner>
      </Media>
{field_xml()}
    </Table>
    <Table>
      <Name>belege</Name>
      <Beschreibung>Original-XML der Belege; Dateiname = sha256 + '.xml' (Verknüpfung über Feld sha256 der Tabelle rechnungen)</Beschreibung>
      <Media>
        <Name>belege/ (Verzeichnis)</Name>
        <Encoding>UTF-8 (XML-Deklaration der Belege)</Encoding>
      </Media>
    </Table>
  </DataCategory>
</DataIndex>
"""
    (out / "index.xml").write_text(index_xml, encoding="utf-8")

    # ---------- belege/ + SHA256SUMS ----------
    belege = out / "belege"
    belege.mkdir(exist_ok=True)
    for blob in sorted(store.blobs.glob("*.xml")):
        shutil.copy2(blob, belege / blob.name)
    sums = sorted(belege.glob("*.xml"))
    (out / "SHA256SUMS").write_text(
        "".join(f"{_sha_file(p)}  {p.name}\n" for p in sums), encoding="utf-8"
    )

    # ---------- chain-report ----------
    # ERS-Head (M-A): SHA-256 des jüngsten Evidence-Records als externer
    # Vergleichswert (verify --ers --expect-head); None/lesbar/unlesbar je Stand.
    from .evidencerecords import ers_record_summary

    ers = ers_record_summary(store)
    (out / "chain-report.json").write_text(
        json.dumps(
            {
                "exported_at": _now(),
                "chain_ok": ok,
                "chain_error": err,
                "entry_count": len(entries),
                "belege_count": len(sums),
                "ers_head_sha256": ers["head_sha256"],
                "ers_record_count": ers["record_count"],
                "ers_records_readable": ers["readable"],
                "ers_records_unreadable": ers["unreadable"],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    return out


def _sha_file(p: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds")
