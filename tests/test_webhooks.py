"""Tests für die Webhooks (ROADMAP v0.3: Webhooks für Fachsoftware).

Getestet wird gegen einen lokalen HTTP-Testserver (stdlib) — kein
Fremdservice. Abgedeckt: Erfolgsfall inkl. HMAC-Signatur (verifizierbar),
Ausfall/Timeout (Ingest bleibt ok, Fehler sichtbar), Konfiguration je
Mandanten-Root, Idempotenz (Re-Upload löst keinen Webhook aus).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from einvoice_archive_hub.cli import main
from einvoice_archive_hub.webhooks import build_payload, load_targets

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"
VALID_XML = DATA / "01.01a-INVOICE_ubl.xml"


class _HookServer:
    """Minimaler Empfangs-Server: hält Requests im Speicher, antwortet 200."""

    def __init__(self, status: int = 200):
        self.requests: list[dict] = []
        self.status = status
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                outer.requests.append(
                    {"headers": {k.lower(): v for k, v in self.headers.items()},
                     "body": body}
                )
                self.send_response(outer.status)
                self.end_headers()

            def log_message(self, fmt, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture()
def hook_server():
    s = _HookServer()
    yield s
    s.stop()


def _write_config(root: Path, targets: list[dict]) -> None:
    (root / "webhooks.json").write_text(
        json.dumps({"targets": targets}, ensure_ascii=False), encoding="utf-8"
    )


def _put(root: Path, extra_env: dict | None = None, monkeypatch=None) -> int:
    argv = ["archive", "--root", str(root), "put", str(VALID_XML)]
    if extra_env and monkeypatch:
        for k, v in extra_env.items():
            monkeypatch.setenv(k, v)
    return main(argv)


# ---------- Unit: load_targets / build_payload ----------


def test_load_targets_tolerant(tmp_path):
    # fehlende Datei
    assert load_targets(tmp_path) == []
    # kaputtes JSON
    (tmp_path / "webhooks.json").write_text("{kaputt", encoding="utf-8")
    assert load_targets(tmp_path) == []
    # Ziel ohne URL / mit file://-Schema wird übersprungen
    _write_config(tmp_path, [
        {"secret": "s"}, {"url": "file:///etc/passwd"},
        {"url": "http://ok.example/h", "secret": "sec"},
    ])
    targets = load_targets(tmp_path)
    assert len(targets) == 1 and targets[0]["url"] == "http://ok.example/h"


def test_build_payload_contains_core_fields(tmp_path):
    from einvoice_archive_hub.engine import ValidationEngine
    from einvoice_archive_hub.gobd import ArchiveStore
    from einvoice_archive_hub.indexer import extract_business

    store = ArchiveStore(tmp_path / "arch")
    res = ValidationEngine().validate_bytes(VALID_XML.read_bytes(), source="t")
    entry = store.store(VALID_XML.read_bytes(), res,
                        business=extract_business(VALID_XML.read_bytes()))
    payload = json.loads(build_payload(entry))
    assert payload["event"] == "invoice.archived"
    assert payload["doc_id"] == entry.doc_id
    assert payload["sha256"] == entry.sha256
    assert payload["entry_hash"] == entry.entry_hash
    assert payload["valid"] is True
    assert "business" in payload and payload["business"]


# ---------- CLI-Integration ----------


def test_put_webhook_success_and_hmac(tmp_path, hook_server, capsys):
    secret = "streng-geheim"
    root = tmp_path / "arch"
    root.mkdir()
    _write_config(root, [{"url": hook_server.url(), "secret": secret}])

    rc = _put(root)
    assert rc == 0
    assert len(hook_server.requests) == 1
    req = hook_server.requests[0]
    body = req["body"]
    assert json.loads(body)["event"] == "invoice.archived"

    ts = req["headers"].get("x-eah-timestamp")
    sig = req["headers"].get("x-eah-signature")
    assert ts and sig and sig.startswith("sha256=")
    expected = hmac.new(secret.encode(), f"{ts}.".encode() + body,
                        hashlib.sha256).hexdigest()
    assert sig == "sha256=" + expected
    assert req["headers"].get("x-eah-doc-id")

    out = capsys.readouterr().out
    assert "webhook [OK    ]" in out


def test_put_webhook_failure_is_fail_open(tmp_path, capsys):
    """Nicht erreichbares Ziel: Ingest trotzdem ok (Exit 0), Fehler sichtbar."""
    root = tmp_path / "arch"
    root.mkdir()
    _write_config(root, [{"url": "http://127.0.0.1:1/unreachable", "timeout": 1}])

    rc = _put(root)
    assert rc == 0  # fail-open: Exit-Code nur über Validierung
    out = capsys.readouterr().out
    assert "webhook [FEHLER]" in out
    # Entry trotzdem im Archiv
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main(["archive", "--root", str(root), "list"])
    assert "01.01a" in buf.getvalue() or "Eintrag" in buf.getvalue()


def test_put_webhook_http_500_reported(tmp_path, capsys):
    s = _HookServer(status=500)
    try:
        root = tmp_path / "arch"
        root.mkdir()
        _write_config(root, [{"url": s.url()}])
        rc = _put(root)
        assert rc == 0
        assert "webhook [FEHLER]" in capsys.readouterr().out
        assert len(s.requests) == 1
    finally:
        s.stop()


def test_put_without_config_no_webhook_output(tmp_path, hook_server, capsys):
    """Keine webhooks.json → kein Versand-Aufwand, keine Webhook-Ausgabe."""
    rc = _put(tmp_path / "arch")
    assert rc == 0
    assert len(hook_server.requests) == 0
    assert "webhook" not in capsys.readouterr().out


def test_put_idempotent_reupload_no_webhook(tmp_path, hook_server):
    """Zweiter identischer put (Dedup) löst keinen weiteren Webhook aus."""
    root = tmp_path / "arch"
    root.mkdir()
    _write_config(root, [{"url": hook_server.url()}])
    assert _put(root) == 0
    assert _put(root) == 0
    assert len(hook_server.requests) == 1


def test_webhook_config_per_tenant(tmp_path, hook_server, monkeypatch):
    """webhooks.json wird aus dem effektiven (Mandanten-)Root gelesen."""
    from licensing_testkit import install_unlimited_license

    base = tmp_path / "arch"
    tenant_root = base / "tenants" / "m1"
    tenant_root.mkdir(parents=True)
    # Zwei Mandanten → unbegrenzte Testlizenz (Limit gehört nicht in diesen Test)
    install_unlimited_license(base, monkeypatch)
    # Config nur im Mandanten-Root
    _write_config(tenant_root, [{"url": hook_server.url()}])

    rc = main(["archive", "--root", str(base), "--tenant", "m1",
               "put", str(VALID_XML)])
    assert rc == 0
    assert len(hook_server.requests) == 1
    # Anderer Mandant ohne Config → kein Versand
    before = len(hook_server.requests)
    rc = main(["archive", "--root", str(base), "--tenant", "m2",
               "put", str(DATA / "01.02a-INVOICE_ubl.xml")
               if (DATA / "01.02a-INVOICE_ubl.xml").exists() else str(VALID_XML)])
    assert rc == 0
    assert len(hook_server.requests) == before
