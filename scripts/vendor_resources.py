#!/usr/bin/env python3
"""Vendor-Skript: kopiert offizielle Referenz-Ressourcen in third_party/.

Voraussetzung: Referenz-Quellen neben diesem Projektverzeichnis:
  ../validator-config-bundle/  oder ../ref-validator-config-bundle/
      (KoSIT Release-Zip entpackt, v2026-01-31)
  ../ref-xrechnung-visualization/   (git clone itplr-kosit/xrechnung-visualization)
  ../ref-xrechnung-testsuite/       (git clone itplr-kosit/xrechnung-testsuite)

Alternativ: --bundle <pfad-zip> lädt das Release-Zip direkt.
Kopiert überlappend mit Überschreiben (keine Lösch-Operationen).
"""
from __future__ import annotations

import argparse
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TP = ROOT / "third_party"
PARENT = ROOT.parent


def _first_existing(*paths: Path) -> Path | None:
    for p in paths:
        if p.exists():
            return p
    return None


def ensure_visualization() -> Path | None:
    src = PARENT / "ref-xrechnung-visualization"
    if not src.exists():
        print(f"Hinweis: {src} nicht gefunden — überspringe Viewer-Vendoring.")
        return None
    dst = TP / "xrechnung-visualization"
    (dst / "src").mkdir(parents=True, exist_ok=True)
    shutil.copytree(src / "src" / "xsl", dst / "src" / "xsl", dirs_exist_ok=True)
    for f in ("LICENSE", "README.md", "CHANGELOG.md"):
        if (src / f).exists():
            shutil.copy2(src / f, dst / f)
    print(f"OK: {dst}")
    return dst


def ensure_validator_config(bundle: Path | None) -> Path | None:
    src = bundle or _first_existing(
        PARENT / "validator-config-bundle", PARENT / "ref-validator-config-bundle"
    )
    if not src or not src.exists():
        print("Hinweis: Validator-Konfiguration nicht gefunden — überspringe.")
        return None
    dst = TP / "koosit-validator-config"
    dst.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        src,
        dst,
        dirs_exist_ok=True,
        ignore=shutil.ignore_patterns(".git*", "_vendor", "docs"),
    )
    print(f"OK: {dst}")
    return dst


def copy_testdata() -> None:
    """Kopiert eine kuratierte Testdaten-Auswahl aus der KoSIT-Testsuite."""
    ts = PARENT / "ref-xrechnung-testsuite"
    if not ts.exists():
        print("Hinweis: Testsuite nicht gefunden — überspringe Testdaten.")
        return
    out = ROOT / "data" / "kosuit-testsuite"
    out.mkdir(parents=True, exist_ok=True)
    picks = [
        "src/test/business-cases/standard/01.01a-INVOICE_ubl.xml",
        "src/test/business-cases/standard/01.01a-INVOICE_uncefact.xml",
        "src/test/business-cases/standard/01.15a-INVOICE_ubl.xml",
        "src/test/technical-cases/cius/01.03_comprehensive_test_ubl.xml",
        "src/test/technical-cases/cius/01.06_minimal_test_ubl.xml",
    ]
    n = 0
    for rel in picks:
        src_file = ts / rel
        if src_file.exists():
            shutil.copy2(src_file, out / src_file.name)
            n += 1
    print(f"OK: {out} ({n} Dateien)")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", type=Path, help="Pfad zum KoSIT validator-configuration Zip")
    args = ap.parse_args()

    bundle = None
    if args.bundle and args.bundle.exists() and args.bundle.suffix == ".zip":
        extract_dir = PARENT / "ref-validator-config-bundle"
        with zipfile.ZipFile(args.bundle) as zf:
            zf.extractall(extract_dir)
        bundle = extract_dir

    ensure_validator_config(bundle)
    ensure_visualization()
    copy_testdata()
    return 0


if __name__ == "__main__":
    sys.exit(main())
