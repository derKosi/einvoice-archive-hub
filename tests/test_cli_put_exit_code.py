"""Exit-Code-Semantik von `eah archive put` (CI-Gate).

put muss Exit 1 liefern, wenn MINDESTENS EIN Beleg der Charge invalid
ist — der Beleg wird trotzdem append-only archiviert und ausgewiesen.
Exit 0 nur, wenn alle Belege valide sind. Damit ist `put` als Gate in
CI/Automation nutzbar (Fehler nicht nur über stdout lesbar).
"""
from __future__ import annotations

from pathlib import Path

from einvoice_archive_hub.cli import main as cli_main
from einvoice_archive_hub.gobd import ArchiveStore

REPO = Path(__file__).resolve().parents[1]
FIX = REPO / "data" / "kosuit-testsuite"
VALID_1 = FIX / "01.01a-INVOICE_ubl.xml"
VALID_2 = FIX / "01.15a-INVOICE_ubl.xml"

# Garantiert invalid: unbekanntes Profil → routing-fatal (wohlgeformt,
# aber nicht valide — siehe auch test_core.test_unknown_profile_rejected).
INVALID_XML = (
    b'<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2">'
    b"<CustomizationID>urn:unknown:profile</CustomizationID></Invoice>"
)


def _put(root: Path, tmp_path: Path, payloads: list[bytes], ext: str = "xml") -> int:
    files = []
    for i, data in enumerate(payloads):
        p = tmp_path / f"beleg-{i}.{ext}"
        p.write_bytes(data)
        files.append(str(p))
    return cli_main(["archive", "--root", str(root), "put", *files])


def test_cli_put_invalid_doc_exits_1_but_archives(tmp_path):
    """Invalidem Beleg → Exit 1 UND Entry trotzdem im Archiv (valid=False)."""
    root = tmp_path / "arch"

    rc = _put(root, tmp_path, [INVALID_XML])

    assert rc == 1
    entries = ArchiveStore(root).list_entries()
    assert len(entries) == 1  # append-only: invalid wird weiterhin archiviert
    assert not entries[0].valid


def test_cli_put_valid_docs_exit_0(tmp_path):
    """Nur valide Belege → Exit 0."""
    root = tmp_path / "arch"

    rc = _put(root, tmp_path, [VALID_1.read_bytes(), VALID_2.read_bytes()])

    assert rc == 0
    entries = ArchiveStore(root).list_entries()
    assert len(entries) == 2
    assert all(e.valid for e in entries)


def test_cli_put_mixed_batch_exits_1_and_archives_all(tmp_path, capsys):
    """Gemischte Charge (valid + invalid) → Exit 1, Summe der Entries stimmt,
    Summary-Zeile 'N valid, M invalid' auf stdout."""
    root = tmp_path / "arch"

    rc = _put(root, tmp_path, [VALID_1.read_bytes(), INVALID_XML])

    assert rc == 1
    entries = ArchiveStore(root).list_entries()
    assert len(entries) == 2  # beide archiviert
    assert sum(1 for e in entries if e.valid) == 1
    assert sum(1 for e in entries if not e.valid) == 1
    out = capsys.readouterr().out
    assert "2 Dokument(e) verarbeitet: 1 valid, 1 invalid." in out
