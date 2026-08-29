"""Minimaler Webserver (stdlib only): Archiv-UI + Dokumenten-Viewer.

Endpoints:
  GET  /                     -> Übersicht mit Filtern (?q=&valid=&from=&to=)
  GET  /doc/<doc_id>         -> Archivierter Viewer (HTML) eines Dokuments
  GET  /entry/<doc_id>       -> Detailseite eines Eintrags (Metadaten, Findings)
  GET  /blob/<sha256>.xml    -> Original-XML
  GET  /api/entries          -> JSON-Liste (mit denselben Filtern)
  POST /api/ingest           -> XML- oder PDF-Body hochladen (speichert im Archiv)
"""
from __future__ import annotations

import html
import json
import re
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from .engine import ValidationEngine
from .gobd import ArchiveStore
from .indexer import extract_business


def _esc(v) -> str:
    return html.escape(str(v) if v is not None else "")


def _fmt_amount(v) -> str:
    try:
        return f"{float(v):,.2f}".replace(",", "X").replace(".", ",").replace("X", ".")
    except (TypeError, ValueError):
        return _esc(v)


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
            parts = u.path.strip("/").split("/")
            qs = parse_qs(u.query)

            if u.path in ("", "/"):
                f = self._filters(qs)
                entries = self._apply_filters(store.list_entries(), f)
                total = len(store.list_entries())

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
                        link = f'<a href="/doc/{_esc(e.doc_id)}">ansehen</a>' if view else "—"
                        detail = f'<a href="/entry/{_esc(e.doc_id)}">Details</a>'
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
                )
                self._send(200, page.encode("utf-8"))
                return

            if parts[0] == "entry" and len(parts) == 2:
                entry = next((e for e in store.list_entries() if e.doc_id == parts[1]), None)
                if not entry:
                    self._send(404, _error_page("Eintrag nicht gefunden"), )
                    return
                b = entry.business or {}
                rows = "".join(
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
                blob_link = f"<p><a href=\"/blob/{entry.sha256}.xml\">Original-XML herunterladen</a></p>" if store.get_blob(entry.sha256) else ""
                page = _ENTRY_PAGE.replace("{{rows}}", meta + rows).replace("{{doc_id}}", _esc(entry.doc_id)).replace("{{blob_link}}", blob_link)
                self._send(200, page.encode("utf-8"))
                return

            if parts[0] == "doc" and len(parts) == 2:
                for e in store.list_entries():
                    if e.doc_id == parts[1] and (e.business or {}).get("view"):
                        p = store.root / e.business["view"]
                        if p.exists():
                            self._send(200, p.read_bytes())
                            return
                self._send(404, _error_page("Kein Viewer für dieses Dokument vorhanden"))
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
                    for e in self._apply_filters(store.list_entries(), f)
                ]
                self._send(200, json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"), "application/json")
                return

            self._send(404, _error_page("Nicht gefunden"))

        def do_POST(self):  # noqa: N802
            u = urlparse(self.path)
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""

            if u.path == "/api/validate":
                """Validate-only: prüft ohne zu archivieren (Sende-Preview, CI-Gate)."""
                if not body:
                    self._send(400, json.dumps({"error": "leerer Body"}).encode(), "application/json")
                    return
                if body[:5] == b"%PDF-":
                    from .zugferd import extract_from_pdf

                    zx = extract_from_pdf(body)
                    if not zx.has_xml:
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

            if u.path != "/api/ingest":
                self._send(404, b"not found")
                return
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
            if not body:
                self._send(400, json.dumps({"error": "leerer Body"}).encode(), "application/json")
                return

            pdf_meta = None
            if ctype == "application/pdf" or body[:5] == b"%PDF-":
                from .zugferd import extract_from_pdf

                zx = extract_from_pdf(body)
                if not zx.has_xml:
                    self._send(
                        422,
                        json.dumps({"error": "Kein E-Rechnungs-XML im PDF", "details": zx.errors}, ensure_ascii=False).encode(),
                        "application/json",
                    )
                    return
                pdf_meta = {"pdf_sha256": zx.pdf_sha256}
                body = zx.xml_bytes

            try:
                res = engine.validate_bytes(body, source="upload")
            except Exception as exc:  # noqa: BLE001
                self._send(422, json.dumps({"error": f"Validierung fehlgeschlagen: {exc}"}, ensure_ascii=False).encode(), "application/json")
                return

            biz = extract_business(body)
            if pdf_meta:
                biz.update(pdf_meta)
            entry = store.store(
                body, res, business=biz, filename="upload.xml",
                render_view=renderer is not None, engine=renderer,
            )
            self._send(
                200,
                json.dumps(
                    {
                        "doc_id": entry.doc_id,
                        "valid": entry.valid,
                        "scenario": entry.scenario,
                        "findings": len(res.findings),
                        "business": biz,
                        "view_url": f"/doc/{entry.doc_id}" if (entry.business or {}).get("view") else None,
                    },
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


def _error_page(msg: str) -> bytes:
    return (
        "<!doctype html><html lang=de><meta charset=utf-8><title>Fehler</title>"
        "<style>body{font-family:sans-serif;margin:3rem}a{color:#0a5}</style>"
        f"<h1>Fehler</h1><p>{_esc(msg)}</p><p><a href='/'>Zurück zur Übersicht</a></p></html>"
    ).encode("utf-8")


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
<p><small class="meta">API: <code>GET /api/entries?q=&amp;valid=1</code> · <code>POST /api/ingest</code> (XML oder ZUGFeRD-PDF als Body)</small></p>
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
<p><a href="/">← Übersicht</a></p>
</main></body></html>"""
