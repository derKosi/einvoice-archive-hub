"""Web-UI-Smoke-Tests gegen ephemeralen Server (port=0 + Ready-Polling).

Abgedeckt: Übersicht 200, q-Filter greift, /doc 200 mit HTML, unbekannter
Pfad 404, HTML-Escaping von bösartigen Feldwerten (XSS-Schutz).
"""
from __future__ import annotations

import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from einvoice_archive_hub.gobd import ArchiveStore
from einvoice_archive_hub.webui import build_server

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"


class _FakeValidation:
    """Duck-typed ValidationResult-Stub — Smoke-Tests ohne Validierungs-Overhead."""

    scenario = "Smoke-Szenario"
    spec_id = None
    valid = True
    findings = []


def _wait_ready(port: int, timeout: float = 10.0) -> None:
    """Pollt die Übersicht bis 200 (statt fixem Sleep)."""
    deadline = time.monotonic() + timeout
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:  # noqa: BLE001 — Server ist evtl. noch nicht gebunden
            last_exc = exc
            time.sleep(0.05)
    raise TimeoutError(f"Webserver auf Port {port} nicht bereit: {last_exc}")


@pytest.fixture()
def server(tmp_path):
    """Ephemeraler Webserver (port=0) mit vorbelegtem Archiv."""
    from einvoice_archive_hub.viewer import HtmlRenderer

    root = tmp_path / "arch"
    store = ArchiveStore(root)

    # Rechnung 1: unauffällige Metadaten
    xml1 = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()
    store.store(
        xml1, _FakeValidation(),
        business={"supplier_name": "Alpha AG", "buyer_name": "Kunde KG",
                  "issue_date": "2025-03-01", "total_amount": 119.0, "currency": "EUR"},
        filename="alpha.xml", render_view=False,
    )

    # Rechnung 2: bösartiger Feldwert im Lieferanten-Namen (XSS-Vektor)
    xml2 = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    store.store(
        xml2, _FakeValidation(),
        business={"supplier_name": '<script>alert("xss")</script>',
                  "buyer_name": "<img src=x onerror=alert(1)>",
                  "issue_date": "2025-04-01", "total_amount": 42.5, "currency": "EUR"},
        filename="evil.xml", render_view=False,
    )

    # Rechnung 3: mit gerenderter KoSIT-Viewer-HTML (für /doc); eigenes
    # XML-Dokument, damit Idempotenz-Check (gleicher SHA) sie nicht mit
    # einem der anderen Einträge verschmilzt.
    xml3 = (DATA / "01.03_comprehensive_test_ubl.xml").read_bytes()
    store.store(
        xml3, _FakeValidation(), business={"supplier_name": "Viewer AG"},
        filename="view.xml", render_view=True, engine=HtmlRenderer(),
    )

    srv = build_server(str(root), "127.0.0.1", 0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    _wait_ready(srv.server_address[1])
    yield srv, srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _get(port: int, path: str):
    """GET-Request; liefert (status, body) inkl. HTTP-Fehlern."""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def test_overview_returns_200(server):
    _, port = server
    status, body = _get(port, "/")
    assert status == 200
    assert b"E-Rechnungsarchiv" in body
    assert b"Alpha AG" in body


def test_filter_q_narrows_results(server):
    _, port = server
    status, body = _get(port, "/?q=Alpha")
    assert status == 200
    assert b"Alpha AG" in body
    # Treffer-Filterung: die anderen Einträge sind nicht in der Tabelle
    assert b"Viewer AG" not in body
    assert b"&lt;script&gt;" not in body

    # /api/entries mit demselben Filter: genau 1 Treffer
    status, body = _get(port, "/api/entries?q=Alpha")
    assert status == 200
    assert body.count(b'"doc_id"') == 1

    # Suchbegriff ohne Treffer: leerer Zustand, nicht 0 Treffer von 0
    status, body = _get(port, "/?q=zzz-nicht-existiert")
    assert status == 200
    assert "Keine Treffer" in body.decode("utf-8")


def test_doc_page_serves_rendered_html(server):
    _, port = server
    import hashlib

    xml3 = (DATA / "01.03_comprehensive_test_ubl.xml").read_bytes()
    doc_id = hashlib.sha256(xml3).hexdigest()[:16]
    status, body = _get(port, f"/doc/{doc_id}")
    assert status == 200
    assert b"<html" in body.lower()
    assert b"xrechnung" in body.lower()


def test_unknown_path_returns_404(server):
    _, port = server
    status, body = _get(port, "/pfad/der/nicht/existiert")
    assert status == 404
    status2, _ = _get(port, "/doc/gibts-nicht")
    assert status2 == 404


def test_malicious_supplier_value_is_escaped(server):
    """XSS: <script> im Lieferanten-Feld landet escaped im HTML."""
    _, port = server
    status, body = _get(port, "/")
    assert status == 200
    assert b"<script>alert" not in body
    assert b"<img src=x onerror" not in body
    assert b"&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in body
    assert b"&lt;img src=x onerror=alert(1)&gt;" in body
