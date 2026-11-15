"""Kommandozeilen-Interface (aufgeteilt in cli/archive.py, cli/ops.py, cli/tenants.py)."""
from __future__ import annotations

import argparse
import sys

from .. import __version__
from .archive import _add_archive, _add_validate, _cmd_archive, _cmd_validate
from .ops import (
    _add_license,
    _add_watch,
    _add_webhooks,
    _cmd_license,
    _cmd_serve,
    _cmd_watch,
    _cmd_webhooks,
)
from .tenants import (
    _add_tenant_arg,
    _claim_new_tenant_dir,
    _resolve_root,
    _tenant_license_gate,
)

__all__ = [
    "main",
    "_claim_new_tenant_dir",
    "_tenant_license_gate",
    "_resolve_root",
]

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="eah", description="E-Rechnungs-Archiv-Hub (XRechnung/EN16931)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    v = sub.add_parser("validate", help="Nur validieren")
    _add_validate(v)
    v.set_defaults(func=_cmd_validate)

    a = sub.add_parser("archive", help="GoBD-Archiv betreiben")
    _add_archive(a)
    a.set_defaults(func=_cmd_archive)

    web = sub.add_parser("serve", help="Web-UI starten")
    web.add_argument(
        "--root", default=None, help="Archiv-Verzeichnis. Alternative: "
        "Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    _add_tenant_arg(web)
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8731)
    web.add_argument(
        "--token", default=None,
        help="Bearer-Token: aktiviert die Auth-Pflicht auf allen Endpunkten "
             "(401 ohne/falsches Token). Alternative: Umgebungsvariable "
             "EAH_TOKEN — das Flag hat Vorrang.",
    )
    web.add_argument(
        "--access-log", action="store_true",
        help="Zugriffsprotokoll access-log.jsonl im Archiv-Root schreiben "
             "(JSONL, append-only). Alternative: EAH_ACCESS_LOG=1.",
    )
    web.add_argument(
        "--multi-tenant", action="store_true",
        help="Dynamisches Multi-Tenant-Routing unter /t/<mandant>/… auf "
             "isolierte Archive unter <root>/tenants/<mandant>/ aktivieren. "
             "Alternative: EAH_MULTI_TENANT=1.",
    )
    web.add_argument(
        "--async-webhooks", action="store_true",
        help="Webhooks beim Ingest asynchron im Hintergrund versenden "
             "(HTTP-Response wartet nicht auf Zielsysteme). Alternative: EAH_ASYNC_WEBHOOKS=1.",
    )
    web.add_argument(
        "--log-format", choices=["text", "json"], default=None,
        help="Log-Ausgabeformat (text oder json). Alternative: EAH_LOG_FORMAT.",
    )
    web.set_defaults(func=_cmd_serve)

    lic = sub.add_parser("license", help="Lizenz installieren/anzeigen (On-Prem, docs/licensing.md)")
    _add_license(lic)
    lic.set_defaults(func=_cmd_license)

    w = sub.add_parser("watch", help="IMAP-Postfach pollen: XML/PDF-Anhänge automatisch archivieren (ROADMAP v0.3)")
    _add_watch(w)
    w.set_defaults(func=_cmd_watch)

    wh = sub.add_parser(
        "webhooks",
        help="Webhook-Zustellung: verlorene Events aus dem Journal nachsenden",
    )
    _add_webhooks(wh)
    wh.set_defaults(func=_cmd_webhooks)

    args = ap.parse_args(argv)
    return args.func(args)




if __name__ == "__main__":
    sys.exit(main())
