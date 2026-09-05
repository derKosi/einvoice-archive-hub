"""Tests Abschnitt 2: API-Härtung — Bearer-Auth, Body-Limit (413), Access-Log.

Robuster Serverstart für NEUE Tests: build_server() mit port=0 (ephemeral)
+ serve_forever() im Thread — kein sleep-basierter Wart auf Fixed-Ports
(die bestehenden sleep-Starts werden erst in Abschnitt 3 umgebaut).
"""
from __future__ import annotations

import json
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from einvoice_archive_hub.webui import MAX_BODY_BYTES, build_server

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"

TOKEN = "test-token-1234"


@pytest.fixture()
def server_factory(tmp_path):
    """Erzeugt Server-Instanzen auf freien Ports; räumt sauber auf."""
    servers = []

    def _make(**kwargs):
        root = tmp_path / f"arch-{len(servers)}"
        srv = build_server(str(root), "127.0.0.1", 0, **kwargs)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        servers.append(srv)
        return srv, srv.server_address[1], root

    yield _make
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _request(port: int, path: str, method: str = "GET",
             data: bytes | None = None, headers: dict | None = None):
    """HTTP-Request; liefert (status, headers, body) inkl. HTTP-Fehlern."""
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", data=data,
        headers=headers or {}, method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


# ---------- a) Optionale Bearer-Auth ----------

def test_auth_401_without_token(server_factory):
    """Auth aktiv, kein Authorization-Header → 401 + WWW-Authenticate + JSON."""
    _, port, root = server_factory(token=TOKEN, access_log=True)

    status, headers, body = _request(port, "/")
    assert status == 401
    assert headers.get("WWW-Authenticate") == "Bearer"
    err = json.loads(body)
    assert "error" in err

    status, _, body = _request(port, "/api/entries")
    assert status == 401
    assert "error" in json.loads(body)

    # 401 landet ebenfalls im Access-Log (auth=false)
    lines = (root / "access-log.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert all(json.loads(line)["status"] == 401 for line in lines)
    assert all(json.loads(line)["auth"] is False for line in lines)


def test_auth_401_with_wrong_token(server_factory):
    """Falsches Token → 401, gleiche Fehlersemantik."""
    _, port, _ = server_factory(token=TOKEN)

    status, headers, body = _request(
        port, "/api/entries", headers={"Authorization": "Bearer falsch"}
    )
    assert status == 401
    assert headers.get("WWW-Authenticate") == "Bearer"
    assert "error" in json.loads(body)


def test_healthz_auth_free_but_everything_else_gated(server_factory):
    """Auth aktiv: /healthz ohne Token 200 (Liveness-Probe, z. B. Docker
    HEALTHCHECK) — alle anderen Pfade bleiben ohne Token weiterhin 401,
    auch /healthz/ (strikter Pfad-Match) und POST /healthz."""
    _, port, _ = server_factory(token=TOKEN)

    status, headers, body = _request(port, "/healthz")
    assert status == 200
    assert headers.get("Content-Type") == "application/json"
    doc = json.loads(body)
    assert doc["status"] == "ok"
    # Lizenzstatus ohne PII (kein Licensee, kein Pfad); ohne Lizenzdatei: "none"
    assert doc == {"status": "ok", "license": "none"}

    # Strikter Pfad-Match: /healthz/ fällt NICHT unter die Ausnahme
    status, _, _ = _request(port, "/healthz/")
    assert status == 401

    # Bestehende Endpunkte bleiben ohne Token gesperrt
    for path in ("/", "/api/entries", "/entry/x", "/doc/x", "/blob/x.xml"):
        status, _, _ = _request(port, path)
        assert status == 401, path

    # POST ist von der Ausnahme nicht betroffen
    status, _, _ = _request(port, "/healthz", "POST", b"")
    assert status == 401

    # Ohne Auth-Konfiguration funktioniert /healthz unverändert (200)
    _, port2, _ = server_factory()
    status, _, body = _request(port2, "/healthz")
    assert status == 200
    assert json.loads(body)["status"] == "ok"


def test_auth_valid_token_grants_all_endpoints(server_factory):
    """Gültiges Token → 200 auf /, /api/entries, /entry, /doc, /blob + POSTs."""
    _, port, _ = server_factory(token=TOKEN)
    auth = {"Authorization": f"Bearer {TOKEN}"}

    xml = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()

    # POST /api/ingest
    status, _, body = _request(port, "/api/ingest", "POST", xml, auth)
    assert status == 200
    doc_id = json.loads(body)["doc_id"]

    # POST /api/validate
    status, _, body = _request(port, "/api/validate", "POST", xml, auth)
    assert status == 200
    assert json.loads(body)["valid"] is True

    # GET / (HTML-Übersicht)
    status, _, body = _request(port, "/", headers=auth)
    assert status == 200
    assert b"E-Rechnungsarchiv" in body

    # GET /api/entries
    status, _, body = _request(port, "/api/entries", headers=auth)
    assert status == 200
    entries = json.loads(body)
    assert len(entries) == 1
    sha256 = entries[0]["sha256"]

    # GET /entry/<doc_id> (HTML-Detailseite)
    status, _, _ = _request(port, f"/entry/{doc_id}", headers=auth)
    assert status == 200

    # GET /doc/<doc_id> (archivierter Viewer)
    status, _, _ = _request(port, f"/doc/{doc_id}", headers=auth)
    assert status == 200

    # GET /blob/<sha256>.xml (Original-XML)
    status, _, body = _request(port, f"/blob/{sha256}.xml", headers=auth)
    assert status == 200
    assert body.startswith(b"<?xml")


def test_no_token_configured_means_no_auth(server_factory):
    """Ohne Token-Konfiguration kein 401 — Verhalten wie bisher."""
    _, port, _ = server_factory()
    status, _, body = _request(port, "/api/entries")
    assert status == 200
    assert json.loads(body) == []


# ---------- b) Body-Limit ----------

def test_body_limit_constant_is_25_mb():
    assert MAX_BODY_BYTES == 25 * 1024 * 1024


def test_body_limit_413_via_content_length(server_factory):
    """Content-Length > Limit → 413 mit JSON-Fehler, ohne Body zu lesen."""
    _, port, _ = server_factory(max_body_bytes=1024)

    status, headers, body = _request(
        port, "/api/ingest", "POST", b"x" * 2048,
        {"Content-Type": "application/xml"},
    )
    assert status == 413
    assert "error" in json.loads(body)


def test_body_limit_413_capped_read_without_content_length(server_factory):
    """Fehlender Content-Length-Header: Lesen wird gekappt → 413."""
    _, port, _ = server_factory(max_body_bytes=1024)

    with socket.create_connection(("127.0.0.1", port), timeout=30) as s:
        # Request OHNE Content-Length, aber mit 2 KB Body
        s.sendall(
            b"POST /api/ingest HTTP/1.0\r\nHost: t\r\n"
            b"Content-Type: application/xml\r\n\r\n" + b"A" * 2048
        )
        chunks = []
        while True:
            part = s.recv(65536)
            if not part:
                break
            chunks.append(part)
    raw = b"".join(chunks)

    assert raw.startswith(b"HTTP/1.0 413")
    assert b'"error"' in raw


# ---------- c) Access-Log ----------

def test_access_log_written_to_store_root(server_factory):
    """access-log.jsonl im Archiv-Root; JSONL-Felder korrekt; append-only."""
    _, port, root = server_factory(access_log=True)

    status, _, _ = _request(port, "/")
    assert status == 200

    xml = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()
    status, _, _ = _request(
        port, "/api/ingest", "POST", xml, {"Content-Type": "application/xml"}
    )
    assert status == 200

    log_file = root / "access-log.jsonl"
    assert log_file.exists()  # im Archiv-Root, nicht im cwd

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2

    get_line = json.loads(lines[0])
    assert set(get_line) == {"ts", "method", "path", "status", "bytes_out", "remote", "auth"}
    assert get_line["method"] == "GET"
    assert get_line["path"] == "/"
    assert get_line["status"] == 200
    assert get_line["bytes_out"] > 0
    assert get_line["remote"] == "127.0.0.1"
    assert get_line["auth"] is False
    assert get_line["ts"].endswith("Z")  # ISO-8601 UTC

    post_line = json.loads(lines[1])
    assert post_line["method"] == "POST"
    assert post_line["path"] == "/api/ingest"
    assert post_line["status"] == 200
    assert post_line["bytes_out"] > 0

    # Append-only: weiterer Request hängt an, bestehende Zeilen bleiben
    _request(port, "/api/entries")
    lines2 = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines2) == 3
    assert lines2[:2] == lines


def test_access_log_excludes_healthz_probes(server_factory):
    """GET /healthz (Liveness-Probe) erzeugt KEINE Log-Zeile — Healthchecks
    pollen im Sekundentakt und würden das Log fluten. Alle Abweichungen
    (POST /healthz, GET /healthz/) und normale Requests bleiben geloggt."""
    _, port, root = server_factory(access_log=True)

    # Probe: 200, aber keine Zeile
    status, _, _ = _request(port, "/healthz")
    assert status == 200
    assert not (root / "access-log.jsonl").exists()

    # Verb-Abweichung: POST /healthz (ohne Token/Endpoint → 404) bleibt geloggt
    status, _, _ = _request(port, "/healthz", "POST", b"")
    assert status == 404

    # Trailing-Slash: GET /healthz/ ist keine Probe (404) und bleibt geloggt
    status, _, _ = _request(port, "/healthz/")
    assert status == 404

    # Normaler Request bleibt geloggt
    status, _, _ = _request(port, "/")
    assert status == 200

    lines = (root / "access-log.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    recs = [json.loads(line) for line in lines]
    assert [(r["method"], r["path"]) for r in recs] == [
        ("POST", "/healthz"),
        ("GET", "/healthz/"),
        ("GET", "/"),
    ]


# ---------- d) CLI-Verkabelung: --token / --access-log / Env ----------

def test_serve_cli_flags_and_env_precedence(monkeypatch, tmp_path):
    """Flag hat Vorrang vor EAH_TOKEN; EAH_ACCESS_LOG=1 aktiviert das Log."""
    from einvoice_archive_hub.cli import main as cli_main

    captured = {}

    def fake_run_server(root, host, port, token=None, access_log=False,
                        max_body_bytes=None):
        captured.update(token=token, access_log=access_log)

    monkeypatch.setattr("einvoice_archive_hub.webui.run_server", fake_run_server)
    monkeypatch.delenv("EAH_TOKEN", raising=False)
    monkeypatch.delenv("EAH_ACCESS_LOG", raising=False)

    argv = ["serve", "--root", str(tmp_path)]

    # Defaults: beides aus
    cli_main(argv)
    assert captured == {"token": None, "access_log": False}

    # Env aktiviert
    monkeypatch.setenv("EAH_TOKEN", "env-token")
    cli_main(argv)
    assert captured["token"] == "env-token"

    # Flag hat Vorrang
    cli_main(argv + ["--token", "flag-token"])
    assert captured["token"] == "flag-token"

    # Access-Log per Flag
    monkeypatch.delenv("EAH_TOKEN")
    cli_main(argv + ["--access-log"])
    assert captured["access_log"] is True

    # Access-Log per Env
    monkeypatch.setenv("EAH_ACCESS_LOG", "1")
    cli_main(argv)
    assert captured["access_log"] is True
