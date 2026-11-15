"""Minimaler Webserver (stdlib only): Archiv-UI + Dokumenten-Viewer.

Endpoints:
  GET  /                     -> Übersicht mit Filtern (?q=&valid=&from=&to=)
  GET  /doc/<doc_id>         -> Archivierter Viewer (HTML) eines Dokuments
  GET  /entry/<doc_id>       -> Detailseite eines Eintrags (Metadaten, Findings)
  GET  /blob/<sha256>.xml    -> Original-XML
  GET  /api/entries          -> JSON-Liste (mit denselben Filtern)
  POST /api/ingest           -> XML- oder PDF-Body hochladen (speichert im Archiv)
  POST /api/validate         -> Validate-only (Report ohne Archivierung)
  GET  /healthz              -> Liveness-Probe: {"status":"ok"} (ohne Auth)

Härtung (opt-in, Defaults unverändert):
  Bearer-Auth (--token / EAH_TOKEN) → alle Endpunkte verlangen
  `Authorization: Bearer …`, sonst 401 — einzige Ausnahme: GET /healthz
  (Liveness-Probe für Container-Healthchecks, keine Metadaten, keine
  Archivinfos); Request-Bodies sind auf
  MAX_BODY_BYTES (25 MB) begrenzt (413); opt-in Access-Log
  (--access-log / EAH_ACCESS_LOG=1) schreibt access-log.jsonl in den
  Archiv-Root.
"""
from __future__ import annotations

import hmac
import html
import json
import os
import re
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from .engine import ValidationEngine
from .gobd import ArchiveStore
from .indexer import extract_business
from .licensing import License

# Hartes Request-Body-Limit (DoS-Schutz): 25 MB — prüft früh den
# Content-Length-Header und kappen zusätzlich das tatsächliche Lesen.
MAX_BODY_BYTES = 25 * 1024 * 1024
ACCESS_LOG_NAME = "access-log.jsonl"
_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _esc(v) -> str:
    return html.escape(str(v) if v is not None else "")


def _filename_from_disposition(disp: str | None) -> str | None:
    """Extrahiert den Dateinamen aus einem Content-Disposition-Header.

    Unterstützt filename="…", filename=… und RFC-5987 filename*=UTF-8''…;
    None, wenn kein Name angegeben ist — der Fallback (Stem des
    Eintrags-Dateinamens + .pdf) übernimmt dann store().
    """
    if not disp:
        return None
    m = re.search(r"filename\*\s*=\s*(?:utf-8)''([^;]+)", disp, re.IGNORECASE)
    if m:
        return unquote(m.group(1).strip().strip('"')) or None
    m = re.search(r'filename\s*=\s*"([^"]*)"', disp, re.IGNORECASE)
    if m:
        return m.group(1) or None
    m = re.search(r"filename\s*=\s*([^;\s]+)", disp, re.IGNORECASE)
    if m:
        return m.group(1) or None
    return None


def _fmt_amount(v) -> str:
    try:
        return f"{float(v):,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
    except (TypeError, ValueError):
        return _esc(v)


def build_server(
    root: str,
    host: str = "127.0.0.1",
    port: int = 8731,
    token: str | None = None,
    access_log: bool = False,
    max_body_bytes: int = MAX_BODY_BYTES,
    license_info: License | None = None,
    multi_tenant: bool = False,
    async_webhooks: bool = False,
) -> ThreadingHTTPServer:
    """Baut den ThreadingHTTPServer (bind inklusive), startet aber noch nichts.

    Für Tests/Embedding nützlich: mit port=0 bekommt man einen freien
    Port (srv.server_address[1]) und kann serve_forever() selbst in
    einem Thread starten — ohne sleep-basiertes Warten auf Fixed-Ports.

    license_info: None → Lizenzstatus wird hier aus EAH_LICENSE bzw.
    <root>/license.txt aufgelöst (fail-open, siehe licensing.py).
    multi_tenant: True → dynamisches Routing unter /t/<tenant>/... auf
    isolierte Archive unter <root>/tenants/<tenant>/ (inkl. Lizenz-Gate
    bei Mandanten-Neuanlage).
    """
    from .gobd import _exclusive_file_lock
    from .licensing import check_new_tenant_claimed, find_license

    resolved_license = license_info or find_license(root)[0]
    license_status = resolved_license.status if resolved_license else "none"
    license_badge = _license_badge(resolved_license)

    base_root = Path(root)
    store = None if multi_tenant else ArchiveStore(root)
    tenant_stores: dict[str, ArchiveStore] = {}
    stores_lock = threading.Lock()

    def _resolve_tenant_store(
        tenant: str, *, create: bool = False
    ) -> tuple[ArchiveStore | None, int, str | None]:
        if not _TENANT_RE.match(tenant) or ".." in tenant:
            return None, 400, f"Ungültiger Mandanten-Name {tenant!r}"
        tenants_dir = base_root / "tenants"
        tenant_dir = tenants_dir / tenant
        if not tenant_dir.is_dir():
            if not create:
                return None, 404, f"Mandant {tenant!r} nicht gefunden"
            tenants_dir.mkdir(parents=True, exist_ok=True)
            with _exclusive_file_lock(tenants_dir / ".gate.lock"):
                if not tenant_dir.is_dir():
                    try:
                        os.mkdir(tenant_dir)
                    except FileExistsError:
                        pass
                    else:
                        deny = check_new_tenant_claimed(base_root, resolved_license)
                        if deny:
                            try:
                                os.rmdir(tenant_dir)
                            except OSError:
                                pass
                            return None, 403, deny
        with stores_lock:
            s = tenant_stores.get(tenant)
            if s is None:
                s = ArchiveStore(tenant_dir)
                tenant_stores[tenant] = s
            return s, 200, None

    def _list_tenants() -> list[str]:
        tenants_dir = base_root / "tenants"
        if not tenants_dir.is_dir():
            return []
        return sorted(
            p.name for p in tenants_dir.iterdir()
            if p.is_dir() and not p.name.startswith(".") and _TENANT_RE.match(p.name)
        )

    engine = ValidationEngine()
    try:
        from .viewer import HtmlRenderer

        renderer = HtmlRenderer()
    except FileNotFoundError:
        renderer = None

    log_path = (base_root if multi_tenant else store.root) / ACCESS_LOG_NAME  # type: ignore[union-attr]
    log_lock = threading.Lock()
    metrics_lock = threading.Lock()
    http_requests: dict[tuple[str, int], int] = {}
    webhook_pool: ThreadPoolExecutor | None = (
        ThreadPoolExecutor(max_workers=4, thread_name_prefix="eah-wh")
        if async_webhooks else None
    )

    def _write_access_log(method: str, path: str, status: int,
                          bytes_out: int, remote: str, authed: bool) -> None:
        """Append-only JSONL im Archiv-Root; Fehler sind best-effort."""
        if not access_log:
            return
        # Liveness-Probes vollständig ausnehmen (Container-Healthchecks
        # pollen im Sekundentakt und würden das Log fluten): strikt
        # GET auf exakt /healthz (geparster Pfad — derselbe Match wie im
        # Handler, daher gilt GET /healthz?query ebenfalls als Probe).
        # Abweichungen — POST /healthz, /healthz/ mit Trailing-Slash —
        # und jeder andere Pfad bleiben protokolliert.
        if method == "GET" and urlparse(path).path == "/healthz":
            return
        try:
            rec = {
                "ts": datetime.now(timezone.utc)
                    .isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                "method": method,
                "path": path,
                "status": status,
                "bytes_out": bytes_out,
                "remote": remote,
                "auth": authed,
            }
            line = json.dumps(rec, ensure_ascii=False) + "\n"
            with log_lock, log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:  # noqa: BLE001 — Log darf den Server nie crashen
            pass

    class Handler(BaseHTTPRequestHandler):
        timeout = 60  # begrenzt hängende Verbindungen (inkl. kapptem Body-Lesen)

        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8",
                  extra_headers: dict | None = None):
            with metrics_lock:
                key = (self.command or "UNKNOWN", code)
                http_requests[key] = http_requests.get(key, 0) + 1
            # Access-Log VOR dem Response-Senden: Sobald der Client die
            # Antwort liest, ist der Eintrag sicher geflusht.
            _write_access_log(
                self.command, self.path, code, len(body),
                self.client_address[0], getattr(self, "_authed", False),
            )
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self) -> bool:
            """True, wenn kein Token konfiguriert ist oder der Bearer passt."""
            if not token:
                return True
            auth = self.headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                supplied = auth[len("Bearer "):].strip()
                if supplied and hmac.compare_digest(supplied, token):
                    return True
            return False

        def _send_unauthorized(self):
            self._authed = False
            self._send(
                401,
                json.dumps({"error": "Authentifizierung erforderlich: Authorization: Bearer <token>"}).encode("utf-8"),
                "application/json",
                extra_headers={"WWW-Authenticate": "Bearer"},
            )

        def _read_body(self) -> bytes | None:
            """Request-Body einlesen, hart auf max_body_bytes begrenzt.

            Content-Length > Limit → None (413), ohne den Body zu lesen.
            Fehlender/manipulierter Header → Lesen bei Limit+1 gekappt.
            None bedeutet immer: Limit überschritten (→ 413).
            """
            try:
                length = int(self.headers.get("Content-Length") or -1)
            except ValueError:
                length = -1
            try:
                if length > max_body_bytes:
                    return None
                if length > 0:
                    return self.rfile.read(length)
                if length == 0:
                    return b""
                # Kein/ungültiger Content-Length-Header: gekappt lesen
                # (Body endet bei HTTP/1.0 am Connection-Ende).
                body = self.rfile.read(max_body_bytes + 1)
            except OSError:  # inkl. socket.timeout — Verbindung weg
                return b""
            return None if len(body) > max_body_bytes else body

        def _filters(self, qs) -> dict:
            return {
                "q": (qs.get("q") or [""])[0].strip(),
                "valid": (qs.get("valid") or [""])[0],
                "date_from": (qs.get("from") or [""])[0].strip(),
                "date_to": (qs.get("to") or [""])[0].strip(),
            }

        def _apply_filters(self, entries, f: dict):
            out = entries
            if f["q"]:
                q = f["q"].lower()
                out = [
                    e for e in out
                    if q in json.dumps(e.business or {}, ensure_ascii=False).lower()
                    or q in (e.filename or "").lower()
                ]
            if f["valid"] == "1":
                out = [e for e in out if e.valid]
            elif f["valid"] == "0":
                out = [e for e in out if not e.valid]
            if f["date_from"]:
                out = [e for e in out if ((e.business or {}).get("issue_date") or "") >= f["date_from"]]
            if f["date_to"]:
                out = [e for e in out if ((e.business or {}).get("issue_date") or "") <= f["date_to"]]
            return out

        def do_GET(self):  # noqa: N802
            u = urlparse(self.path)

            # Einzige Auth-Ausnahme: Liveness-Probe (z. B. Docker
            # HEALTHCHECK). Mit aktiviertem Token bekäme der Healthcheck
            # sonst 401 und der Container würde fälschlich als unhealthy
            # gelten. Antwortet bewusst ohne Archiv-/Metadaten-Auskunft;
            # strikter Pfad-Match — /healthz/ und alles andere bleiben
            # vollständig hinter dem Auth-Gate.
            if u.path == "/healthz":
                self._authed = bool(token) and self._authorized()
                payload: dict[str, object] = {"status": "ok", "license": license_status}
                if multi_tenant:
                    payload["multi_tenant"] = True
                self._send(
                    200,
                    json.dumps(payload).encode("utf-8"),
                    "application/json",
                )
                return

            if not self._authorized():
                self._send_unauthorized()
                return
            self._authed = bool(token)

            req_path = u.path
            prefix = ""
            active_store = store
            if multi_tenant:
                if req_path in ("", "/"):
                    tenants = _list_tenants()
                    items = "".join(
                        f"<li><a href=\"/t/{_esc(t)}/\">{_esc(t)}</a></li>" for t in tenants
                    ) or "<li><em>Noch keine Mandanten angelegt.</em></li>"
                    html_page = (
                        "<!doctype html><html lang='de'><meta charset='utf-8'>"
                        "<title>Mandanten-Übersicht — E-Rechnungsarchiv</title>"
                        "<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem}</style>"
                        f"<h1>Mandanten ({len(tenants)})</h1>{license_badge}<ul>{items}</ul></html>"
                    )
                    self._send(200, html_page.encode("utf-8"))
                    return
                if req_path == "/api/tenants":
                    self._send(
                        200,
                        json.dumps({"tenants": _list_tenants()}, ensure_ascii=False).encode("utf-8"),
                        "application/json",
                    )
                    return
                if req_path.startswith("/t/"):
                    rest = req_path[3:]
                    tenant, _, sub = rest.partition("/")
                    active_store, err_code, err_msg = _resolve_tenant_store(tenant, create=False)
                    if active_store is None:
                        self._send(err_code, _error_page(err_msg or "Fehler"))
                        return
                    prefix = f"/t/{tenant}"
                    req_path = "/" + sub if sub else "/"
                else:
                    self._send(404, _error_page("Nicht gefunden (Multi-Tenant: /t/<mandant>/…)"))
                    return

            assert active_store is not None
            parts = req_path.strip("/").split("/")
            qs = parse_qs(u.query)

            if req_path == "/metrics":
                from .webhooks import pending_deliveries

                entries = active_store.list_entries()
                valid_count = sum(1 for e in entries if e.valid)
                invalid_count = len(entries) - valid_count
                pending_wh = len(pending_deliveries(str(active_store.root)))
                with metrics_lock:
                    req_snapshot = sorted(http_requests.items())
                lines = [
                    "# HELP eah_archive_entries_total Number of archived invoices in the store.",
                    "# TYPE eah_archive_entries_total gauge",
                    f'eah_archive_entries_total{{valid="true"}} {valid_count}',
                    f'eah_archive_entries_total{{valid="false"}} {invalid_count}',
                    "# HELP eah_webhooks_pending_total Number of pending webhook deliveries.",
                    "# TYPE eah_webhooks_pending_total gauge",
                    f"eah_webhooks_pending_total {pending_wh}",
                    "# HELP eah_http_requests_total Total HTTP responses sent by method and status.",
                    "# TYPE eah_http_requests_total counter",
                ]
                for (method, status), count in req_snapshot:
                    lines.append(f'eah_http_requests_total{{method="{method}",status="{status}"}} {count}')
                body = ("\n".join(lines) + "\n").encode("utf-8")
                self._send(200, body, "text/plain; version=0.0.4; charset=utf-8")
                return

            if req_path in ("", "/"):
                f = self._filters(qs)
                all_entries = active_store.list_entries()
                entries = self._apply_filters(all_entries, f)
                total = len(all_entries)

                if not total:
                    body_rows = (
                        "<tr><td colspan='7' class='empty'>Noch keine Dokumente im Archiv. "
                        "Über das Formular oben oder <code>POST /api/ingest</code> hochladen — "
                        "oder CLI: <code>eah archive put …</code></td></tr>"
                    )
                elif not entries:
                    body_rows = "<tr><td colspan='7' class='empty'>Keine Treffer für diese Filter.</td></tr>"
                else:
                    rows = []
                    for e in entries:
                        b = e.business or {}
                        view = b.get("view")
                        link = f'<a href="{_esc(prefix)}/doc/{_esc(e.doc_id)}">ansehen</a>' if view else "—"
                        detail = f'<a href="{_esc(prefix)}/entry/{_esc(e.doc_id)}">Details</a>'
                        rows.append(
                            f"<tr><td><code>{_esc(e.doc_id)}</code></td>"
                            f"<td>{_esc(b.get('issue_date'))}</td>"
                            f"<td>{_esc(b.get('supplier_name'))}</td>"
                            f"<td>{_esc(b.get('buyer_name'))}</td>"
                            f"<td class='num'>{_fmt_amount(b.get('total_amount'))} {_esc(b.get('currency'))}</td>"
                            f"<td>{'<span class=ok>OK</span>' if e.valid else '<span class=bad>FEHLER</span>'}</td>"
                            f"<td>{link} · {detail}</td></tr>"
                        )
                    body_rows = "\n".join(rows)

                page = (
                    _PAGE
                    .replace("{{rows}}", body_rows)
                    .replace("{{count}}", str(len(entries)))
                    .replace("{{total}}", str(total))
                    .replace("{{q}}", _esc(f["q"]))
                    .replace("{{v1}}", "selected" if f["valid"] == "1" else "")
                    .replace("{{v0}}", "selected" if f["valid"] == "0" else "")
                    .replace("{{from}}", _esc(f["date_from"]))
                    .replace("{{to}}", _esc(f["date_to"]))
                    .replace("{{license_badge}}", license_badge)
                )
                self._send(200, page.encode("utf-8"))
                return

            if parts[0] == "entry" and len(parts) == 2:
                entry = next((e for e in active_store.list_entries() if e.doc_id == parts[1]), None)
                if not entry:
                    self._send(404, _error_page("Eintrag nicht gefunden"), )
                    return
                b = entry.business or {}
                biz_rows = "".join(
                    f"<tr><th>{_esc(k)}</th><td>{_esc(v)}</td></tr>"
                    for k, v in sorted(b.items())
                )
                meta = (
                    f"<tr><th>sha256</th><td><code>{_esc(entry.sha256)}</code></td></tr>"
                    f"<tr><th>entry_hash</th><td><code>{_esc(entry.entry_hash)}</code></td></tr>"
                    f"<tr><th>szenario</th><td>{_esc(entry.scenario)}</td></tr>"
                    f"<tr><th>spez-id</th><td><code>{_esc(entry.spec_id)}</code></td></tr>"
                    f"<tr><th>aufgenommen</th><td>{_esc(entry.received_at)}</td></tr>"
                    f"<tr><th>validierung</th><td>{'<span class=ok>OK</span>' if entry.valid else '<span class=bad>FEHLER</span>'} ({entry.finding_count} Findings)</td></tr>"
                )
                blob = active_store.get_blob(entry.sha256)
                blob_link = f"<p><a href=\"{_esc(prefix)}/blob/{entry.sha256}.xml\">Original-XML herunterladen</a></p>" if blob else ""
                advisor_block = ""
                if blob is not None:
                    from .advisor import analyze_invoice

                    findings = None if entry.valid else engine.validate_bytes(blob, source=entry.doc_id).findings
                    adv = analyze_invoice(blob, findings=findings, business=b)
                    parts_html: list[str] = []
                    if adv.explained_findings:
                        items = "".join(
                            f"<li><strong>{_esc(ef.rule_id or ef.severity)}</strong>: {_esc(ef.summary)}"
                            f"<br><small>Empfehlung: {_esc(ef.issuer_action)}</small></li>"
                            for ef in adv.explained_findings
                        )
                        parts_html.append(f"<h3>Verständliche Fehler-Erklärungen</h3><ul>{items}</ul>")
                    if adv.hints:
                        items = "".join(
                            f"<li><strong>{_esc(h.title)}</strong> ({_esc(h.location or h.code)}): "
                            f"{_esc(h.detail)}<br><small>Empfehlung: {_esc(h.issuer_action)}</small></li>"
                            for h in adv.hints
                        )
                        parts_html.append(f"<h3>Praxis-Hinweise (ohne Einfluss auf KoSIT-Status)</h3><ul>{items}</ul>")
                    parts_html.append(
                        "<h3>Rückmelde-Vorlage für Rechnungssteller</h3>"
                        "<textarea readonly rows='9' style='width:100%;font-family:monospace;font-size:.82rem;padding:.6rem'>"
                        f"{_esc(adv.issuer_feedback)}</textarea>"
                    )
                    advisor_block = "<section style='margin-top:1.5rem;background:#fff;padding:1rem;border-radius:8px'>" + "".join(parts_html) + "</section>"
                page = (
                    _ENTRY_PAGE
                    .replace("{{rows}}", meta + biz_rows)
                    .replace("{{doc_id}}", _esc(entry.doc_id))
                    .replace("{{blob_link}}", blob_link)
                    .replace("{{advisor_block}}", advisor_block)
                    .replace("{{home_href}}", _esc(f"{prefix}/" if prefix else "/"))
                )
                self._send(200, page.encode("utf-8"))
                return

            if parts[0] == "doc" and len(parts) == 2:
                for e in active_store.list_entries():
                    if e.doc_id == parts[1] and (e.business or {}).get("view"):
                        p = active_store.root / e.business["view"]
                        if p.exists():
                            self._send(200, p.read_bytes())
                            return
                self._send(404, _error_page("Kein Viewer für dieses Dokument vorhanden"))
                return

            if parts[0] == "blob" and len(parts) == 2:
                sha = parts[1].removesuffix(".xml")
                blob = active_store.get_blob(sha)
                if blob:
                    self._send(200, blob, "application/xml; charset=utf-8")
                    return
                self._send(404, b"not found")
                return

            if req_path == "/api/entries":
                f = self._filters(qs)
                data = [
                    {
                        "doc_id": e.doc_id,
                        "sha256": e.sha256,
                        "valid": e.valid,
                        "scenario": e.scenario,
                        "business": e.business,
                        "entry_hash": e.entry_hash,
                    }
                    for e in self._apply_filters(active_store.list_entries(), f)
                ]
                self._send(200, json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"), "application/json")
                return

            self._send(404, _error_page("Nicht gefunden"))

        def do_POST(self):  # noqa: N802
            if not self._authorized():
                self._send_unauthorized()
                return
            self._authed = bool(token)

            u = urlparse(self.path)
            body = self._read_body()
            if body is None:
                self._send(
                    413,
                    json.dumps(
                        {"error": f"Request-Body zu groß (Limit: {max_body_bytes} Bytes)"},
                        ensure_ascii=False,
                    ).encode("utf-8"),
                    "application/json",
                )
                return

            post_path = u.path
            post_prefix = ""
            post_tenant: str | None = None
            if multi_tenant and post_path.startswith("/t/"):
                rest = post_path[3:]
                post_tenant, _, sub = rest.partition("/")
                post_prefix = f"/t/{post_tenant}"
                post_path = "/" + sub if sub else "/"

            if post_path == "/api/validate":
                """Validate-only: prüft ohne zu archivieren (Sende-Preview, CI-Gate)."""
                if not body:
                    self._send(400, json.dumps({"error": "leerer Body"}).encode(), "application/json")
                    return
                if body[:5] == b"%PDF-":
                    from .zugferd import extract_from_pdf

                    zx = extract_from_pdf(body)
                    if not zx.has_xml or zx.xml_bytes is None:
                        self._send(422, json.dumps({"error": "Kein E-Rechnungs-XML im PDF", "details": zx.errors}, ensure_ascii=False).encode(), "application/json")
                        return
                    body = zx.xml_bytes
                try:
                    res = engine.validate_bytes(body, source="api-validate")
                except Exception as exc:  # noqa: BLE001
                    self._send(422, json.dumps({"error": f"Validierung fehlgeschlagen: {exc}"}, ensure_ascii=False).encode(), "application/json")
                    return
                self._send(
                    200,
                    json.dumps(
                        {
                            "valid": res.valid,
                            "scenario": res.scenario,
                            "spec_id": res.spec_id,
                            "duration_ms": res.duration_ms,
                            "findings": [
                                {"severity": f.severity, "flag": f.flag, "rule": f.rule_id,
                                 "text": f.text, "location": f.location, "scenario": f.scenario}
                                for f in res.findings
                            ],
                            "business": extract_business(body),
                        },
                        ensure_ascii=False, indent=2,
                    ).encode("utf-8"),
                    "application/json",
                )
                return

            if post_path != "/api/ingest":
                self._send(404, b"not found")
                return
            if multi_tenant:
                if not post_tenant:
                    self._send(404, json.dumps({"error": "Multi-Tenant: /t/<mandant>/api/ingest verwenden"}).encode(), "application/json")
                    return
                active_store, err_code, err_msg = _resolve_tenant_store(post_tenant, create=True)
                if active_store is None:
                    self._send(err_code, json.dumps({"error": err_msg}, ensure_ascii=False).encode("utf-8"), "application/json")
                    return
            else:
                active_store = store
            assert active_store is not None
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if not body:
                self._send(400, json.dumps({"error": "leerer Body"}).encode(), "application/json")
                return

            pdf_bytes = None
            pdf_filename = None
            if ctype == "application/pdf" or body[:5] == b"%PDF-":
                from .zugferd import extract_from_pdf

                zx = extract_from_pdf(body)
                if not zx.has_xml or zx.xml_bytes is None:
                    self._send(
                        422,
                        json.dumps({"error": "Kein E-Rechnungs-XML im PDF", "details": zx.errors}, ensure_ascii=False).encode(),
                        "application/json",
                    )
                    return
                # PDF-Retention: Original-PDF-Bytes gehen mit in den Store
                # (SHA-256-Blob blobs/<sha>.pdf, Metadaten-Konvention
                # pdf_sha256/pdf_blob/pdf_filename — siehe ArchiveStore.store).
                pdf_bytes = body
                pdf_filename = _filename_from_disposition(
                    self.headers.get("Content-Disposition")
                )
                body = zx.xml_bytes

            try:
                res = engine.validate_bytes(body, source="upload")
            except Exception as exc:  # noqa: BLE001
                self._send(422, json.dumps({"error": f"Validierung fehlgeschlagen: {exc}"}, ensure_ascii=False).encode(), "application/json")
                return

            biz = extract_business(body)
            # Content-Disposition-Dateiname auch für reines XML übernehmen
            # (Fallback wie bisher: "upload.xml").
            xml_filename = (
                _filename_from_disposition(self.headers.get("Content-Disposition"))
                or "upload.xml"
            )
            known_shas = {e.sha256 for e in active_store.list_entries()}
            entry = active_store.store(
                body, res, business=biz, filename=xml_filename,
                render_view=renderer is not None, engine=renderer,
                pdf_bytes=pdf_bytes, pdf_filename=pdf_filename,
            )
            # Webhooks NACH dem Index-Append (fail-open): Fehler ändern den
            # Ingest-Status nicht, werden aber im Response-Feld "webhooks"
            # ausgewiesen und auf stderr geloggt — niemals still. Idempotente
            # Re-Uploads lösen kein "invoice.archived" aus (wie CLI put).
            from .webhooks import dispatch as dispatch_webhooks

            wh_results: list[dict] = []
            webhooks_queued = False
            if entry.sha256 not in known_shas:
                wh_root = str(active_store.root)
                wh_base = f"http://{host}:{port}{post_prefix}"
                if webhook_pool is not None:
                    def _bg_dispatch(r: str = wh_root, e=entry, b: str = wh_base) -> None:
                        from .logutil import emit_log

                        try:
                            for wh in dispatch_webhooks(r, e, base_url=b):
                                if wh["status"] != "ok":
                                    emit_log(
                                        "webhook",
                                        f"FEHLER {wh['url']}: {wh['detail']}",
                                        level="error",
                                        stream=sys.stderr,
                                        url=wh["url"],
                                    )
                        except Exception as exc:  # noqa: BLE001 — fail-open
                            emit_log("webhook", f"FEHLER (async): {exc}", level="error", stream=sys.stderr)

                    webhook_pool.submit(_bg_dispatch)
                    webhooks_queued = True
                else:
                    from .logutil import emit_log

                    wh_results = dispatch_webhooks(wh_root, entry, base_url=wh_base)
                    for wh in wh_results:
                        if wh["status"] != "ok":
                            emit_log(
                                "webhook",
                                f"FEHLER {wh['url']}: {wh['detail']}",
                                level="error",
                                stream=sys.stderr,
                                url=wh["url"],
                            )
            resp_payload: dict[str, object] = {
                "doc_id": entry.doc_id,
                "valid": entry.valid,
                "scenario": entry.scenario,
                "findings": len(res.findings),
                "business": entry.business,
                "view_url": f"{post_prefix}/doc/{entry.doc_id}" if (entry.business or {}).get("view") else None,
                "webhooks": wh_results or None,
            }
            if webhooks_queued:
                resp_payload["webhooks_queued"] = True
            self._send(
                200,
                json.dumps(resp_payload, ensure_ascii=False, indent=2).encode("utf-8"),
                "application/json",
            )

        def log_message(self, fmt, *a):  # ruhig halten
            pass

    srv = ThreadingHTTPServer((host, port), Handler)
    srv.daemon_threads = True
    return srv


def run_server(
    root: str,
    host: str = "127.0.0.1",
    port: int = 8731,
    token: str | None = None,
    access_log: bool = False,
    max_body_bytes: int = MAX_BODY_BYTES,
    multi_tenant: bool = False,
    async_webhooks: bool = False,
):
    """Startet die Web-UI (blockierend).

    token:      gesetzt → Bearer-Auth Pflicht auf ALLEN Endpunkten mit
                einer Ausnahme: GET /healthz (Liveness-Probe) bleibt
                auth-frei (401 + WWW-Authenticate: Bearer bei fehlendem/
                falschem Token auf allen anderen Endpunkten).
    access_log: True → append-only JSONL access-log.jsonl im Archiv-Root
                (ts, method, path, status, bytes_out, remote, auth).
    max_body_bytes: Request-Body-Limit (Default MAX_BODY_BYTES = 25 MB),
                Überschreitung → 413.
    Lizenz:    aus EAH_LICENSE bzw. <root>/license.txt (fail-open —
                Status nur sichtbar, nie blockierend; licensing.py).
    """
    from .licensing import find_license

    license_, license_line = find_license(root)
    server = build_server(
        root, host, port,
        token=token, access_log=access_log, max_body_bytes=max_body_bytes,
        license_info=license_, multi_tenant=multi_tenant,
        async_webhooks=async_webhooks,
    )
    auth_note = "mit Bearer-Auth" if token else "ohne Auth"
    print(f"einvoice-archive-hub Web-UI: http://{host}:{port}  (Archiv: {root}, {auth_note})")
    print(f"[LIZENZ] {license_line}")
    if license_ is None or license_.expired:
        print("[LIZENZ] Hinweis: Betrieb läuft uneingeschränkt weiter (GoBD-Verfügbarkeit); "
              "Mandanten-Limit wie Evaluationsmodus. Siehe docs/licensing.md.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def _license_badge(license_) -> str:
    """Fußzeilen-Badge der Übersichtsseite (licensee wird HTML-escaped)."""
    if license_ is None:
        return ' · Evaluationsmodus — keine Lizenz aktiv (<code>eah license install …</code>)'
    state = "ABGELAUFEN" if license_.expired else license_.tier
    gueltig = f", gültig bis {license_.expires_at}" if license_.expires_at else ", unbefristet"
    return f' · Lizenz: {_esc(license_.licensee)} ({_esc(state)}{_esc(gueltig)})'


def _error_page(msg: str) -> bytes:
    return (
        "<!doctype html><html lang=de><meta charset=utf-8><title>Fehler</title>"
        "<style>body{font-family:sans-serif;margin:3rem}a{color:#0a5}</style>"
        f"<h1>Fehler</h1><p>{_esc(msg)}</p><p><a href='/'>Zurück zur Übersicht</a></p></html>"
    ).encode()


_PAGE = """<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>E-Rechnungsarchiv</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1c1c1e}
 header{background:#101828;color:#fff;padding:1.2rem 2rem}
 header h1{margin:0;font-size:1.3rem} header small{color:#98a2b3;margin-left:.5rem}
 main{padding:1.5rem 2rem;max-width:1200px;margin:0 auto}
 form.filters{display:flex;gap:.6rem;flex-wrap:wrap;margin-bottom:1rem}
 form.filters input,form.filters select{padding:.45rem .6rem;border:1px solid #d0d5dd;border-radius:6px;font-size:.9rem}
 form.filters button{padding:.45rem 1rem;background:#101828;color:#fff;border:0;border-radius:6px;cursor:pointer}
 form.upload{background:#fff;border:1px dashed #d0d5dd;border-radius:8px;padding:1rem;margin-bottom:1.2rem;display:flex;gap:.6rem;align-items:center;flex-wrap:wrap}
 form.upload input[type=file]{font-size:.9rem}
 table{border-collapse:collapse;width:100%;background:#fff;border-radius:8px;overflow:hidden}
 th,td{padding:.5rem .7rem;border-bottom:1px solid #e4e7ec;text-align:left;font-size:.88rem}
 th{background:#f2f4f7;font-size:.8rem;text-transform:uppercase;letter-spacing:.02em;color:#475467}
 td.num{text-align:right;font-variant-numeric:tabular-nums}
 .ok{color:#0a7d32;font-weight:600}.bad{color:#c0392b;font-weight:600}
 code{font-size:.78rem;color:#475467}
 .empty{color:#667085;text-align:center;padding:2rem !important}
 a{color:#0a5c8c}
 small.meta{color:#98a2b3}
 @media(max-width:720px){main{padding:1rem}th,td{padding:.4rem;font-size:.8rem}.hide-sm{display:none}}
</style></head>
<body>
<header><h1>E-Rechnungsarchiv <small>{{count}} von {{total}} Dokumenten · XML-nativ · GoBD-Hash-Chain</small></h1></header>
<main>
<form class="upload" method="post" action="/api/ingest" enctype="application/x-www-form-urlencoded">
  <strong>Hochladen:</strong>
  <input type="file" id="fileInput" accept=".xml,.pdf">
  <button type="button" onclick="doUpload()">Validieren &amp; archivieren</button>
  <span id="uploadStatus" class="meta"></span>
</form>
<form class="filters" method="get" action="/">
  <input name="q" placeholder="Suche (Lieferant, Käufer, Nummer…)" value="{{q}}" size="28">
  <select name="valid">
    <option value="">alle Status</option>
    <option value="1" {{v1}}>nur OK</option>
    <option value="0" {{v0}}>nur Fehler</option>
  </select>
  <input name="from" type="date" value="{{from}}">
  <input name="to" type="date" value="{{to}}">
  <button type="submit">Filtern</button>
</form>
<table>
<tr><th>ID</th><th>Datum</th><th>Lieferant</th><th>Käufer</th><th>Betrag</th><th>Status</th><th>Ansicht</th></tr>
{{rows}}
</table>
<p><small class="meta">API: <code>GET /api/entries?q=&amp;valid=1</code> · <code>POST /api/ingest</code> (XML oder ZUGFeRD-PDF als Body){{license_badge}}</small></p>
</main>
<script>
async function doUpload(){
  const fi=document.getElementById('fileInput');
  if(!fi.files.length){document.getElementById('uploadStatus').textContent='Bitte Datei wählen.';return}
  const st=document.getElementById('uploadStatus');
  st.textContent='Validiere…';
  try{
    const r=await fetch('/api/ingest',{method:'POST',body:fi.files[0]});
    const j=await r.json();
    if(!r.ok){st.textContent='Fehler: '+(j.error||r.status);return}
    st.textContent=(j.valid?'✓ gültig':'✗ Fehler')+' — '+j.doc_id;
    if(j.view_url) st.innerHTML+=' · <a href="'+j.view_url+'">ansehen</a>';
    setTimeout(()=>location.reload(),1500);
  }catch(e){st.textContent='Netzwerkfehler: '+e}
}
</script>
</body></html>"""

_ENTRY_PAGE = """<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Eintrag {{doc_id}} — E-Rechnungsarchiv</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#f6f7f9;color:#1c1c1e}
 header{background:#101828;color:#fff;padding:1.2rem 2rem}header h1{margin:0;font-size:1.15rem}
 main{padding:1.5rem 2rem;max-width:1000px;margin:0 auto}
 table{border-collapse:collapse;width:100%;background:#fff;border-radius:8px;overflow:hidden}
 th,td{padding:.5rem .7rem;border-bottom:1px solid #e4e7ec;text-align:left;font-size:.88rem;vertical-align:top}
 th{width:220px;background:#f2f4f7;color:#475467;font-size:.8rem}
 code{font-size:.75rem;word-break:break-all}
 .ok{color:#0a7d32;font-weight:600}.bad{color:#c0392b;font-weight:600}
 a{color:#0a5c8c}
</style></head>
<body>
<header><h1>Eintrag {{doc_id}}</h1></header>
<main>
{{blob_link}}
<table>{{rows}}</table>
{{advisor_block}}
<p><a href="{{home_href}}">← Übersicht</a></p>
</main></body></html>"""
