"""ZUGFeRD 2.x / Factur-X Ingest: PDF/A-3-Container annehmen.

Extrahiert die eingebettete E-Rechnungs-XML (CII/UBL) aus dem PDF,
erkennt das Profil und liefert alles zurück, was der Archiv-Store
braucht (XML-Bytes + Metadaten + PDF-Referenz).
"""
from __future__ import annotations

import hashlib
import io
from dataclasses import dataclass, field
from pathlib import Path

from pypdf import PdfReader


@dataclass
class ZugferdExtraction:
    pdf_sha256: str
    xml_bytes: bytes | None = None
    attachments: list[dict] = field(default_factory=list)
    pdf_metadata: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)

    @property
    def has_xml(self) -> bool:
        return self.xml_bytes is not None


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_from_pdf(pdf_bytes: bytes) -> ZugferdExtraction:
    """Öffnet ein PDF und extrahiert alle Datei-Anhänge.

    Die E-Rechnungs-XML wird automatisch erkannt (Endung .xml oder
    Name 'factur-x'/'zugferd'/'xrechnung', case-insensitive). Bei
    mehreren Kandidaten gewinnt der erste Namens-Treffer.
    """
    out = ZugferdExtraction(pdf_sha256=_sha(pdf_bytes))
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"PDF nicht lesbar: {exc}")
        return out

    # PDF-Metadaten (für GoBD-Leseträger-Referenz)
    try:
        meta: dict = dict(reader.metadata or {})
        out.pdf_metadata = {k.strip("/"): str(v) for k, v in meta.items() if k and v}
    except Exception:  # noqa: BLE001
        pass

    try:
        attachments = reader.attachments  # pypdf: dict[name, list[bytes]]
    except Exception as exc:  # noqa: BLE001
        out.errors.append(f"Anhänge nicht lesbar: {exc}")
        return out

    best: tuple[int, bytes] | None = None  # (score, content)
    for name, parts in (attachments or {}).items():
        content = b"".join(p if isinstance(p, bytes) else bytes(p) for p in parts)
        lname = name.lower()
        entry = {
            "name": name,
            "size": len(content),
            "sha256": _sha(content),
        }
        out.attachments.append(entry)

        score = 0
        if lname.endswith(".xml"):
            score += 2
        if any(k in lname for k in ("factur-x", "facturx", "zugferd", "xrechnung", "cii", "ubl")):
            score += 3
        if content.lstrip()[:5] in (b"<?xml", b"<rsm:", b"<ubl:", b"<Inv", b"<Cre"):
            score += 2
        if score > 0 and (best is None or score > best[0]):
            best = (score, content)

    if best:
        out.xml_bytes = best[1]
    elif out.attachments:
        out.errors.append("Anhänge vorhanden, aber keine E-Rechnungs-XML erkannt")
    else:
        out.errors.append("Kein Dateianhang im PDF (kein ZUGFeRD/Factur-X-Container?)")
    return out


def read_pdf(path: str | Path) -> bytes:
    return Path(path).read_bytes()
