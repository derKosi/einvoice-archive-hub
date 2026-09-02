#!/usr/bin/env python3
"""Erzeugt ein Ed25519-Keypair für das Signieren von eah-Lizenzdateien.

Der PRIVATE Key verlässt niemals das Repo — er liegt (Default)
unter ~/.eah-licenses/ und wird nur von scripts/license-sign.py gelesen.
Der PUBLIC Key wird ausgegeben und gehört in
src/einvoice_archive_hub/licensing.py (PUBLIC_KEY_PEM).

Usage:
    python3 scripts/license-keygen.py                     # neu erzeugen
    python3 scripts/license-keygen.py --out /pfad/key.pem # eigener Ablageort
    python3 scripts/license-keygen.py --force             # bestehenden Key überschreiben
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

DEFAULT_KEY_PATH = Path.home() / ".eah-licenses" / "eah-license-signing.pem"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=DEFAULT_KEY_PATH, help=f"Privater Key (Default: {DEFAULT_KEY_PATH})")
    ap.add_argument("--force", action="store_true", help="Bestehenden Key überschreiben (alte Signaturen bleiben gültig, solange der Public Key im Code steht)")
    args = ap.parse_args()

    if args.out.exists() and not args.force:
        print(f"FEHLER: {args.out} existiert bereits (--force zum Überschreiben).", file=sys.stderr)
        return 2

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(priv_pem)
    args.out.chmod(0o600)

    print(f"Privater Key geschrieben: {args.out} (0600) — NIEMALS ins Repo/committen.")
    print("Public Key (in licensing.py -> PUBLIC_KEY_PEM eintragen):")
    print(pub_pem.decode(), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
