"""Betriebs-Subkommandos (`serve`, `watch`, `webhooks`, `license`)."""
from __future__ import annotations

import os
from pathlib import Path

from .tenants import (
    _add_tenant_arg,
    _env_flag,
    _env_float,
    _env_int,
    _resolve_root,
    _tenant_license_gate,
)


def _license_root(args) -> Path:
    """Lizenz-Ablageort ist der Basis-Root (kein Mandanten-Pfad, bewusst ohne --tenant)."""
    return Path(args.root or os.environ.get("EAH_ROOT") or Path.cwd())


def _add_license(p):
    p.add_argument(
        "--root", default=None, help="Archiv-Basisverzeichnis für die Lizenz-Ablage. "
        "Alternative: Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    sub = p.add_subparsers(dest="op", required=True)

    inst = sub.add_parser("install", help="Lizenzdatei prüfen und als <root>/license.txt ablegen")
    inst.add_argument("file", help="Signierte Lizenzdatei (-----BEGIN EAH LICENSE-----…)")
    inst.add_argument("--force", action="store_true", help="Bestehende Lizenz überschreiben")

    sub.add_parser("status", help="Aktive Lizenz anzeigen (EAH_LICENSE → <root>/license.txt)")

    show = sub.add_parser("show", help="Lizenzdatei nur prüfen/anzeigen, ohne sie zu installieren")
    show.add_argument("file", help="Signierte Lizenzdatei")


def _add_watch(p):
    p.add_argument(
        "--root", default=None, help="Archiv-Verzeichnis. Alternative: "
        "Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    _add_tenant_arg(p)
    p.add_argument(
        "--imap-host", default=None,
        help="IMAP-Server-Hostname. Alternative: EAH_IMAP_HOST — das Flag hat Vorrang.",
    )
    p.add_argument(
        "--imap-port", type=int, default=None,
        help="IMAP-Port (Default: 993 mit TLS, 143 ohne). Alternative: EAH_IMAP_PORT.",
    )
    p.add_argument(
        "--imap-user", default=None,
        help="IMAP-Login. Alternative: EAH_IMAP_USER — das Flag hat Vorrang.",
    )
    p.add_argument(
        "--imap-folder", default=None, help="Postfach-Ordner (Default: INBOX). Alternative: EAH_IMAP_FOLDER.",
    )
    p.add_argument(
        "--imap-interval", type=int, default=None,
        help="Poll-Intervall in Sekunden (Default: 300, Minimum 10). Alternative: EAH_IMAP_INTERVAL.",
    )
    p.add_argument(
        "--imap-socket-timeout", type=float, default=None, metavar="SEKUNDEN",
        help="Socket-Timeout für IMAP-Verbindung/Operationen (Default: 60). "
             "Timeouts sind normale Poll-Fehler (fail-open). Alternative: EAH_IMAP_SOCKET_TIMEOUT.",
    )
    p.add_argument(
        "--imap-max-attachment-mb", type=float, default=None, metavar="MB",
        help="Maximale Anhangsgröße in MB (Default: 25, wie das API-Body-Limit); "
             "größere Anhänge werden übersprungen (Log-Zeile), die Mail gilt als bearbeitet. "
             "Alternative: EAH_IMAP_MAX_ATTACHMENT_MB.",
    )
    p.add_argument(
        "--imap-no-tls", action="store_true",
        help="TLS deaktivieren (z. B. lokaler Dovecot im Netz) — Port-Default wird 143. "
             "Alternative: EAH_IMAP_NO_TLS=1.",
    )
    p.add_argument(
        "--imap-password-file", default=None, metavar="PFAD",
        help="IMAP-Passwort aus Datei (erste nicht-leere Zeile). Bewusst kein "
             "--imap-password: Passwörter erscheinen in Prozesslisten (ps). "
             "Alternative: EAH_IMAP_PASSWORD — die Datei hat Vorrang.",
    )
    p.add_argument(
        "--imap-uid-state", action="store_true",
        help="Fortschritt über UIDVALIDITY/UIDNEXT in imap-state.json statt "
             "nur \\Seen-Flag (schützt vor Überspringen bei vorzeitig gelesenen Mails). "
             "Alternative: EAH_IMAP_UID_STATE=1.",
    )
    p.add_argument(
        "--imap-idle", action="store_true",
        help="IMAP IDLE (Push bei neuen Mails) statt blindem Polling-Sleep "
             "(Fallback auf Polling falls der Server kein IDLE unterstützt). "
             "Alternative: EAH_IMAP_IDLE=1.",
    )
    p.add_argument(
        "--once", action="store_true",
        help="Genau ein Durchlauf, dann Ende (cron-/systemd-tauglich); "
             "Exit 1 wenn während des Laufs Fehler auftraten (Alert-Signal).",
    )
    p.add_argument(
        "--log-format", choices=["text", "json"], default=None,
        help="Log-Ausgabeformat (text oder json). Alternative: EAH_LOG_FORMAT.",
    )




def _cmd_watch(args) -> int:
    from ..imapwatch import DEFAULT_MAX_ATTACHMENT_MB, DEFAULT_SOCKET_TIMEOUT_S, MailConfig, watch

    host = args.imap_host or os.environ.get("EAH_IMAP_HOST")
    user = args.imap_user or os.environ.get("EAH_IMAP_USER")
    password = (os.environ.get("EAH_IMAP_PASSWORD") or "").strip()
    if args.imap_password_file:
        try:
            lines = [ln.strip() for ln in Path(args.imap_password_file).read_text(encoding="utf-8").splitlines()]
        except OSError as exc:
            print(f"FEHLER: Passwort-Datei nicht lesbar: {exc}")
            return 2
        password = next((ln for ln in lines if ln), "")

    if not (host and user and password):
        missing = [
            flag for flag, val in (
                ("--imap-host (EAH_IMAP_HOST)", host),
                ("--imap-user (EAH_IMAP_USER)", user),
                ("Passwort (--imap-password-file / EAH_IMAP_PASSWORD)", password),
            ) if not val
        ]
        print("FEHLER: IMAP-Zugang unvollständig — fehlt: " + "; ".join(missing))
        return 2

    if getattr(args, "log_format", None):
        os.environ["EAH_LOG_FORMAT"] = args.log_format

    no_tls = args.imap_no_tls or _env_flag("EAH_IMAP_NO_TLS")
    socket_timeout = (
        args.imap_socket_timeout if args.imap_socket_timeout is not None
        else _env_float("EAH_IMAP_SOCKET_TIMEOUT")
    )
    if socket_timeout is None:
        socket_timeout = DEFAULT_SOCKET_TIMEOUT_S
    max_attachment_mb = (
        args.imap_max_attachment_mb if args.imap_max_attachment_mb is not None
        else _env_float("EAH_IMAP_MAX_ATTACHMENT_MB")
    )
    if max_attachment_mb is None:
        max_attachment_mb = DEFAULT_MAX_ATTACHMENT_MB
    if socket_timeout <= 0:
        print(
            f"FEHLER: --imap-socket-timeout/EAH_IMAP_SOCKET_TIMEOUT muss positiv sein "
            f"(erhalten: {socket_timeout})."
        )
        return 2
    if max_attachment_mb <= 0:
        print(
            f"FEHLER: --imap-max-attachment-mb/EAH_IMAP_MAX_ATTACHMENT_MB muss positiv sein "
            f"(erhalten: {max_attachment_mb})."
        )
        return 2
    uid_state = bool(args.imap_uid_state or os.environ.get("EAH_IMAP_UID_STATE", "").strip() == "1")
    use_idle = bool(args.imap_idle or os.environ.get("EAH_IMAP_IDLE", "").strip() == "1")
    cfg = MailConfig(
        host=host,
        user=user,
        password=password,
        port=args.imap_port or _env_int("EAH_IMAP_PORT") or (143 if no_tls else 993),
        folder=args.imap_folder or os.environ.get("EAH_IMAP_FOLDER") or "INBOX",
        use_tls=not no_tls,
        interval=args.imap_interval or _env_int("EAH_IMAP_INTERVAL") or 300,
        socket_timeout=socket_timeout,
        max_attachment_mb=max_attachment_mb,
        use_uid_state=uid_state,
        use_idle=use_idle,
    )

    root, rc = _resolve_root(args)
    if rc:
        return rc
    gate_rc = _tenant_license_gate(args)
    if gate_rc:
        return gate_rc
    try:
        return watch(cfg, str(root), once=args.once)
    except KeyboardInterrupt:
        print("\nIMAP-Watcher beendet.")
        return 0


def _add_webhooks(p):
    """eah webhooks: Journal-basierte Nachzustellung (kein verlorenes Event).

    Layout wie license/archive (op-Subparser), damit künftige Operationen
    (z. B. ein Test-Versand) ohne Formatbruch ergänzt werden können.
    """
    p.add_argument(
        "--root", default=None, help="Archiv-Verzeichnis. Alternative: "
        "Umgebungsvariable EAH_ROOT — das Flag hat Vorrang.",
    )
    _add_tenant_arg(p)
    sub = p.add_subparsers(dest="op", required=True)

    rp = sub.add_parser(
        "replay",
        help="Pending-Einträge aus webhook-delivery-log.jsonl erneut versenden "
             "(Payload aus dem Archiv rekonstruiert, frisch signiert; Journal "
             "bleibt append-only). Exit 1, wenn ein bearbeiteter Eintrag "
             "weiterhin pending ist.",
    )
    rp.add_argument(
        "--limit", type=int, default=50, metavar="N",
        help="Maximale Anzahl pending-Einträge je Lauf (Default 50); übrige "
             "Einträge bleiben für den nächsten Lauf offen. --all hebt das Limit auf.",
    )
    rp.add_argument(
        "--target", default=None, metavar="URL",
        help="Nur pending-Einträge für dieses Ziel bearbeiten (Default: alle Ziele).",
    )
    rp.add_argument(
        "--all", action="store_true",
        help="Alle pending-Einträge bearbeiten (ohne Limit; --limit wird ignoriert).",
    )


def _cmd_webhooks(args) -> int:
    root, rc = _resolve_root(args)
    if rc:
        return rc
    gate_rc = _tenant_license_gate(args)
    if gate_rc:
        return gate_rc
    if args.op == "replay":
        return _webhooks_replay(args, root)
    print(f"FEHLER: unbekannte webhooks-Operation {args.op!r}")
    return 2


def _webhooks_replay(args, root: Path) -> int:
    """Replay: liest pending-Einträge und versendet sie frisch signiert.

    Die Payload wird ausschließlich aus dem Archiv-Entry rekonstruiert
    (doc_sha → Entry; das Journal enthält bewusst keine Payloads). Erfolg
    hängt resolved-Einträge ans append-only Journal, Fehlversuche neue
    pending-Einträge. Exit 0 = jeder bearbeitete Eintrag resolved (auch
    "nichts pending"; durch Limit/Filter übrige Einträge bleiben für den
    nächsten Lauf offen und berühren den Exit-Code nicht) — Exit 1 =
    mindestens ein bearbeiteter Eintrag bleibt pending (Ziel tot, Ziel
    nicht mehr konfiguriert, Entry fehlt): Cron-/Alert-Signal.
    """
    if not args.all and args.limit < 1:
        print("FEHLER: --limit muss ≥ 1 sein (oder --all verwenden).")
        return 2

    from ..webhooks import (
        DELIVERY_LOG_NAME,
        attempt_counts,
        load_targets,
        next_attempt_number,
        pending_deliveries,
        replay_one,
    )

    open_items = pending_deliveries(root)
    if not open_items:
        print(f"Keine pending-Webhooks im Journal ({DELIVERY_LOG_NAME}).")
        return 0
    scope = open_items
    if args.target is not None:
        scope = [p for p in scope if p.get("target") == args.target]
    if not args.all:
        scope = scope[: args.limit]

    from ..gobd import ArchiveStore

    entries = {e.sha256: e for e in ArchiveStore(root).list_entries()}
    by_url = {t["url"]: t for t in load_targets(root)}
    counts = attempt_counts(root)

    resolved = 0
    failed = 0
    for p in scope:
        target_url = p.get("target")
        doc_sha = p.get("doc_sha")
        key = p.get("event_key")
        if not (isinstance(target_url, str) and isinstance(doc_sha, str) and isinstance(key, str)):
            print(f"replay [FEHLER] {target_url}  doc {doc_sha}  inkonsistenter Journal-Eintrag — bleibt pending")
            failed += 1
            continue
        entry = entries.get(doc_sha)
        cfg = by_url.get(target_url)
        if entry is None:
            print(f"replay [FEHLER] {target_url}  doc {doc_sha}  Entry nicht im Archiv-Index — bleibt pending")
            failed += 1
            continue
        if cfg is None:
            print(f"replay [FEHLER] {target_url}  doc {doc_sha}  Ziel nicht (mehr) in webhooks.json konfiguriert — bleibt pending")
            failed += 1
            continue
        res = replay_one(root, p, cfg, entry, attempt=next_attempt_number(counts, key))
        mark = "OK" if res["resolved"] else "FEHLER"
        print(f"replay [{mark:6}] {res['url']}  doc {(doc_sha or '?')[:12]}…  {res['detail']}")
        if res["resolved"]:
            resolved += 1
        else:
            failed += 1
    print(
        f"{len(scope)} pending bearbeitet: {resolved} resolved, {failed} fehlgeschlagen; "
        f"{len(open_items) - resolved} pending offen."
    )
    return 1 if failed else 0


def _cmd_license(args) -> int:
    from ..licensing import (
        LICENSE_FILENAME,
        count_tenants,
        find_license,
        load_license_file,
    )

    root = _license_root(args)

    if args.op == "install":
        try:
            lic = load_license_file(args.file)
        except ValueError as exc:
            print(f"FEHLER: Lizenz UNGÜLTIG — {exc}")
            return 1
        target = root / LICENSE_FILENAME
        if target.exists() and not args.force:
            print(f"FEHLER: {target} existiert bereits (--force zum Überschreiben).")
            return 2
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(Path(args.file).read_text(encoding="utf-8"), encoding="utf-8")
        abl = f"gültig bis {lic.expires_at}" if lic.expires_at else "unbefristet"
        limit = lic.max_tenants if lic.max_tenants is not None else "unbegrenzt"
        print(f"Lizenz installiert: {target}")
        print(f"  {lic.license_id} · {lic.licensee} · tier={lic.tier} · {abl} · Mandanten: {limit}")
        return 0

    if args.op == "status":
        active, quelle = find_license(root)
        print(f"Quelle: {quelle}")
        if active is None:
            tenants = count_tenants(root)
            print(f"Evaluationsmodus: Mandanten aktiv {tenants}, Limit 1, volle Funktion.")
            return 0
        abl = f"gültig bis {active.expires_at}" if active.expires_at else "unbefristet"
        zustand = "ABGELAUFEN (Betrieb läuft weiter, neues Mandanten-Limit wie Evaluationsmodus)" if active.expired else "OK"
        limit_now = active.effective_max_tenants
        print(f"Lizenz: {active.license_id} · {active.licensee} · tier={active.tier} · {abl} · Status: {zustand}")
        print(f"Mandanten: aktiv {count_tenants(root)}, Limit {limit_now if limit_now is not None else 'unbegrenzt'}")
        if active.expired:
            print("Erneuerung: neue Lizenzdatei mit 'eah license install --force …' einspielen.")
        return 0

    # show
    try:
        lic = load_license_file(args.file)
    except ValueError as exc:
        print(f"FEHLER: Lizenz UNGÜLTIG — {exc}")
        return 1
    abl = f"gültig bis {lic.expires_at}" if lic.expires_at else "unbefristet"
    limit = lic.max_tenants if lic.max_tenants is not None else "unbegrenzt"
    print(f"{lic.license_id} · {lic.licensee} · tier={lic.tier} · ausgestellt {lic.issued_at} · {abl} · Mandanten: {limit} · Status: {lic.status.upper()}")
    return 0


def _cmd_serve(args) -> int:
    from ..webui import run_server

    if getattr(args, "log_format", None):
        os.environ["EAH_LOG_FORMAT"] = args.log_format

    # Flag hat Vorrang vor Umgebungsvariable; ohne beide verhält sich der
    # Server exakt wie bisher (keine Auth-Pflicht, kein Access-Log).
    token = args.token or os.environ.get("EAH_TOKEN") or None
    access_log = bool(args.access_log) or _env_flag("EAH_ACCESS_LOG")
    multi_tenant = bool(args.multi_tenant) or _env_flag("EAH_MULTI_TENANT")
    async_webhooks = bool(args.async_webhooks) or _env_flag("EAH_ASYNC_WEBHOOKS")

    root, rc = _resolve_root(args)
    if rc:
        return rc
    kwargs: dict[str, object] = {"token": token, "access_log": access_log}
    if multi_tenant:
        kwargs["multi_tenant"] = True
    if async_webhooks:
        kwargs["async_webhooks"] = True
    run_server(str(root), args.host, args.port, **kwargs)  # type: ignore[arg-type]
    return 0


