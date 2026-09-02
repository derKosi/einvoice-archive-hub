#!/usr/bin/env python3
"""Erzeugt eine signierte eah-Lizenzdatei (nur für den Lizenzgeber).

Liest den privaten Ed25519-Key (Default ~/.eah-licenses/eah-license-signing.pem,
siehe scripts/license-keygen.py) und schreibt die PEM-artig verpackte
Lizenz auf stdout oder in --out. Der Kunde installiert sie mit
`eah license install <datei>` oder legt sie als <root>/license.txt ab /
mountet sie via EAH_LICENSE.

Usage:
    python3 scripts/license-sign.py --licensee "Muster GmbH" \
        --tier standard --max-tenants 1 --expires 2027-09-01 \
        --out muster-gmbh-license.txt
    # OEM/unbegrenzt/unbefristet:
    python3 scripts/license-sign.py --licensee "Hersteller AG" \
        --tier oem --max-tenants unlimited
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
import uuid
from datetime import date
from pathlib import Path

from einvoice_archive_hub.licensing import PRODUCT, verify_license_bytes

DEFAULT_KEY_PATH = Path.home() / ".eah-licenses" / "eah-license-signing.pem"
_TIER_RE = re.compile(r"^[a-z0-9-]{2,32}$")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", type=Path, default=DEFAULT_KEY_PATH, help=f"Privater Ed25519-Key (Default: {DEFAULT_KEY_PATH})")
    ap.add_argument("--licensee", required=True, help="Kundenname (z. B. 'Muster GmbH') — erscheint im Banner/Status")
    ap.add_argument("--tier", default="standard", help="Tier-Label, z. B. standard | oem (Default: standard)")
    ap.add_argument("--max-tenants", default="1", help="Mandanten-Limit: Zahl oder 'unlimited' (Default: 1)")
    ap.add_argument("--expires", default=None, metavar="YYYY-MM-DD", help="Ablaufdatum (inkl.); weglassen = unbefristet")
    ap.add_argument("--license-id", default=None, help="Frei wählbare Lizenz-ID (Default: EAH-<uuid8>)")
    ap.add_argument("--out", type=Path, default=None, help="Zieldatei (Default: stdout)")
    args = ap.parse_args()

    if not args.key.exists():
        print(f"FEHLER: privater Key fehlt: {args.key} (erst scripts/license-keygen.py)", file=sys.stderr)
        return 2
    if not _TIER_RE.match(args.tier):
        print(f"FEHLER: --tier {args.tier!r}: erlaubt sind 2–32 Zeichen [a-z0-9-].", file=sys.stderr)
        return 2
    if args.expires:
        try:
            date.fromisoformat(args.expires)
        except ValueError:
            print(f"FEHLER: --expires {args.expires!r} ist kein ISO-Datum (YYYY-MM-DD).", file=sys.stderr)
            return 2
    if args.max_tenants.lower() in ("unlimited", "none", "null"):
        max_tenants = None
    else:
        try:
            max_tenants = int(args.max_tenants)
            if max_tenants < 1:
                raise ValueError
        except ValueError:
            print(f"FEHLER: --max-tenants {args.max_tenants!r} muss Zahl ≥ 1 oder 'unlimited' sein.", file=sys.stderr)
            return 2

    payload = {
        "product": PRODUCT,
        "license_id": args.license_id or f"EAH-{uuid.uuid4().hex[:8].upper()}",
        "licensee": args.licensee,
        "tier": args.tier,
        "issued_at": date.today().isoformat(),
        "expires_at": args.expires,
        "max_tenants": max_tenants,
    }
    payload_bytes = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        print(f"FEHLER: {args.key} ist kein Ed25519-Private-Key.", file=sys.stderr)
        return 2
    sig = key.sign(payload_bytes)

    def _b64url(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")

    license_text = (
        "-----BEGIN EAH LICENSE-----\n"
        f"{_b64url(payload_bytes)}.{_b64url(sig)}\n"
        "-----END EAH LICENSE-----\n"
    )

    # Selbst-Verifikation direkt nach dem Signieren: Was hier nicht durch
    # verify_license_bytes geht, geht auch beim Kunden nicht.
    verify_license_bytes(license_text.encode("utf-8"))

    if args.out:
        args.out.write_text(license_text, encoding="utf-8")
        print(f"Lizenz geschrieben: {args.out} ({payload['license_id']}, {args.licensee}, tier={args.tier}, max_tenants={max_tenants or 'unlimited'}, expires={args.expires or 'unbefristet'})")
    else:
        sys.stdout.write(license_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
