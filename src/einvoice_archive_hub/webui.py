"""Minimaler Webserver (stdlib only): Archiv-UI + Dokumenten-Viewer.

Endpoints:
  GET /                     -> Übersicht (HTML)
  GET /doc/<doc_id>         -> Archivierter Viewer (HTML) eines Dokuments
  GET /blob/<sha256>.xml    -> Original-XML
  GET /api/entries          -> JSON-Liste
  POST /api/ingest          -> XML-Body hochladen (speichert im Archiv)
"""
from __future__ import annotations

import html
import json
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from .engine import ValidationEngine
from .gobd import ArchiveStore
from .indexer import extract_business


def _esc(v) -> str:
    return html.escape(str(v) if v is not None else "")


def run_server(root: str, host: str = "127.0.0.1", port: int = 8731):
    store = ArchiveStore(root)
    engine = ValidationEngine()
    try:
        from .viewer import HtmlRenderer

        renderer = HtmlRenderer()
    except FileNotFoundError:
        renderer = None

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, body: bytes, ctype: str = "text/html; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            u = urlparse(self.path)
            parts = u.path.strip("/").split("/")

            if u.path == "/" or u.path == "":
                entries = store.list_entries()
                rows = []
                for e in entries:
                    b = e.business or {}
                    view = b.get("view")
                    link = f'<a href="/doc/{e.doc_id}">ansehen</a>' if view else "-"
                    rows.append(
                        f"<tr><td><code>{_esc(e.doc_id)}</code></td>"
                        f"<td>{_esc(b.get('issue_date'))}</td>"
                        f"<td>{_esc(b.get('supplier_name'))}</td>"
                        f"<td>{_esc(b.get('buyer_name'))}</td>"
                        f"<td class='num'>{_esc(b.get('total_amount'))} {_esc(b.get('currency'))}</td>"
                        f"<td>{'<span class=ok>OK</span>' if e.valid else '<span class=bad>FEHLER</span>'}</td>"
                        f"<td>{link}</td></tr>"
                    )
                page = _PAGE.replace("{{rows}}", "\n".join(rows)).replace("{{count}}", str(len(entries)))
                self._send(200, page.encode("utf-8"))
                return

            if parts[0] == "doc" and len(parts) == 2:
                for e in store.list_entries():
                    if e.doc_id == parts[1] and e.business.get("view"):
                        p = store.root / e.business["view"]
                        if p.exists():
                            self._send(200, p.read_bytes())
                            return
                self._send(404, b"<h1>404</h1>")
                return

            if parts[0] == "blob" and len(parts) == 2:
                sha = parts[1].removesuffix(".xml")
                blob = store.get_blob(sha)
                if blob:
                    self._send(200, blob, "application/xml; charset=utf-8")
                    return
                self._send(404, b"not found")
                return

            if u.path == "/api/entries":
                data = [
                    {
                        "doc_id": e.doc_id,
                        "sha256": e.sha256,
                        "valid": e.valid,
                        "business": e.business,
                        "entry_hash": e.entry_hash,
                    }
                    for e in store.list_entries()
                ]
                self._send(200, json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"), "application/json")
                return

            self._send(404, b"not found")

        def do_POST(self):  # noqa: N802
            u = urlparse(self.path)
            if u.path != "/api/ingest":
                self._send(404, b"not found")
                return
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            if not body:
                self._send(400, json.dumps({"error": "leerer Body"}).encode(), "application/json")
                return
            res = engine.validate_bytes(body, source="upload")
            biz = extract_business(body)
            entry = store.store(
                body, res, business=biz, filename="upload.xml",
                render_view=renderer is not None, engine=renderer,
            )
            self._send(
                200,
                json.dumps(
                    {"doc_id": entry.doc_id, "valid": entry.valid, "scenario": entry.scenario,
                     "findings": len(res.findings), "business": biz},
                    ensure_ascii=False, indent=2,
                ).encode("utf-8"),
                "application/json",
            )

        def log_message(self, fmt, *a):  # ruhig halten
            pass

    server = HTTPServer((host, port), Handler)
    print(f"einvoice-archive-hub Web-UI: http://{host}:{port}  (Archiv: {root})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


_PAGE = """<!doctype html>
<html lang="de"><head><meta charset="utf-8">
<title>E-Rechnungsarchiv</title>
<style>
 body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:2rem;background:#fafafa;color:#222}
 h1{font-size:1.4rem} table{border-collapse:collapse;width:100%;background:#fff}
 th,td{padding:.45rem .6rem;border-bottom:1px solid #e3e3e3;text-align:left;font-size:.9rem}
 th{background:#f0f0f0} td.num{text-align:right} .ok{color:#0a7d32;font-weight:600} .bad{color:#c0392b;font-weight:600}
 code{font-size:.8rem;color:#555} small{color:#888}
</style></head>
<body>
<h1>E-Rechnungsarchiv <small>{{count}} Dokumente · XML-native · GoBD-Hash-Chain</small></h1>
<table>
<tr><th>ID</th><th>Datum</th><th>Lieferant</th><th>Käufer</th><th>Betrag</th><th>Status</th><th>View</th></tr>
{{rows}}
</table>
</body></html>"""
