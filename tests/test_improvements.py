"""Tests für ThreadingHTTPServer + SaxonC-Locking, Windows-Lock-Fallback und IMAP-UID-State."""
from __future__ import annotations

import concurrent.futures
import email.message
import json
import threading
import types
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from einvoice_archive_hub import gobd, imapwatch
from einvoice_archive_hub.engine import ValidationEngine
from einvoice_archive_hub.webui import build_server

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"


def test_validation_engine_thread_safe():
    engine = ValidationEngine()
    xml_bytes = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: engine.validate_bytes(xml_bytes, source="thread"), range(8)))

    assert len(results) == 8
    assert all(r.valid for r in results)


def test_webui_uses_threading_http_server_and_serves_concurrent_requests(tmp_path):
    root = tmp_path / "arch"
    srv = build_server(str(root), "127.0.0.1", 0)
    assert isinstance(srv, ThreadingHTTPServer)
    assert srv.daemon_threads is True

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    try:
        def _hit(path: str) -> int:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as resp:
                return resp.status

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            statuses = list(pool.map(_hit, ["/healthz", "/", "/api/entries"] * 4))
        assert statuses == [200] * 12
    finally:
        srv.shutdown()
        srv.server_close()


def test_exclusive_file_lock_msvcrt_fallback(tmp_path, monkeypatch):
    calls: list[tuple[str, int, int]] = []

    fake_msvcrt = types.SimpleNamespace(
        LK_NBLCK=1,
        LK_UNLCK=2,
        locking=lambda fd, mode, nbytes: calls.append(("lock" if mode == 1 else "unlock", mode, nbytes)),
    )
    monkeypatch.setattr(gobd, "fcntl", None)
    monkeypatch.setattr(gobd, "msvcrt", fake_msvcrt)

    lock_file = tmp_path / "index.lock"
    with gobd._exclusive_file_lock(lock_file, timeout=1.0):
        assert calls == [("lock", 1, 1)]
    assert calls == [("lock", 1, 1), ("unlock", 2, 1)]


def test_exclusive_file_lock_msvcrt_timeout(tmp_path, monkeypatch):
    def _always_locked(fd, mode, nbytes):
        raise PermissionError("locked")

    fake_msvcrt = types.SimpleNamespace(LK_NBLCK=1, LK_UNLCK=2, locking=_always_locked)
    monkeypatch.setattr(gobd, "fcntl", None)
    monkeypatch.setattr(gobd, "msvcrt", fake_msvcrt)

    with pytest.raises(TimeoutError):
        with gobd._exclusive_file_lock(tmp_path / "index.lock", timeout=0.05):
            pass


def test_exclusive_file_lock_requires_posix_or_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(gobd, "fcntl", None)
    monkeypatch.setattr(gobd, "msvcrt", None)

    with pytest.raises(RuntimeError):
        with gobd._exclusive_file_lock(tmp_path / "index.lock", timeout=0.1):
            pass


class _FakeUidMailClient:
    """Stub-MailClient für UIDVALIDITY/UIDNEXT-Tests ohne echten IMAP-Server."""

    def __init__(self, uidvalidity: int, messages: dict[bytes, bytes]):
        self._uv = uidvalidity
        self._messages = messages
        self.since_calls: list[int] = []
        self.fetched: list[bytes] = []

    def select(self) -> None:
        pass

    def uid_validity(self) -> int | None:
        return self._uv

    def uids_since(self, last_uid: int) -> list[bytes]:
        self.since_calls.append(last_uid)
        return sorted((u for u in self._messages if int(u) > last_uid), key=int)

    def fetch(self, uid: bytes) -> email.message.Message | None:
        self.fetched.append(uid)
        raw = self._messages.get(uid)
        if raw is None:
            return None
        msg = email.message.EmailMessage()
        msg["Subject"] = f"Invoice {uid.decode()}"
        msg.set_content("Rechnung anbei")
        msg.add_attachment(raw, maintype="application", subtype="xml", filename=f"inv-{uid.decode()}.xml")
        return msg

    def mark_seen(self, uid: bytes) -> None:
        pass


def test_imap_uid_state_tracks_progress_and_resets_on_uidvalidity_change(tmp_path):
    xml1 = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    xml2 = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()
    xml3 = (DATA / "01.03_comprehensive_test_ubl.xml").read_bytes()

    cfg = imapwatch.MailConfig(
        host="imap.example.org",
        user="archiv@example.org",
        password="secret",
        mark_seen=False,
        use_uid_state=True,
    )

    # Runde 1: UIDs 10, 12 vorhanden
    c1 = _FakeUidMailClient(uidvalidity=1001, messages={b"10": xml1, b"12": xml2})
    s1 = imapwatch.poll_once(cfg, tmp_path, client=c1)
    assert s1.ok and s1.mails == 2 and s1.archived == 2
    assert c1.since_calls == [0]

    state_file = tmp_path / imapwatch.IMAP_STATE_NAME
    state = json.loads(state_file.read_text(encoding="utf-8"))
    key = imapwatch._mailbox_key(cfg)
    assert state[key] == {"uidvalidity": 1001, "last_uid": 12}

    # Runde 2: gleiche UIDVALIDITY, neue UID 15 → nur UID 15 wird abgeholt
    c2 = _FakeUidMailClient(uidvalidity=1001, messages={b"10": xml1, b"12": xml2, b"15": xml3})
    s2 = imapwatch.poll_once(cfg, tmp_path, client=c2)
    assert s2.ok and s2.mails == 1 and s2.archived == 1
    assert c2.since_calls == [12]
    assert c2.fetched == [b"15"]

    # Runde 3: UIDVALIDITY geändert (1001 -> 2002) → Reset auf last_uid=0
    c3 = _FakeUidMailClient(uidvalidity=2002, messages={b"1": xml1})
    s3 = imapwatch.poll_once(cfg, tmp_path, client=c3)
    assert s3.ok and s3.mails == 1 and s3.archived == 1
    assert c3.since_calls == [0]


def test_mail_client_uids_since_filters_rfc3501_last_uid_quirk():
    class _StubImap:
        def uid(self, cmd, *args):
            assert cmd == "SEARCH"
            # Simuliert IMAP RFC 3501: bei UID 13:* und max_uid=12 liefert der Server "12"
            return "OK", [b"10 12"]

    mc = imapwatch.MailClient(imapwatch.MailConfig(host="h", user="u", password="p"))
    mc._c = _StubImap()  # type: ignore[assignment]
    assert mc.uids_since(12) == []
    assert mc.uids_since(10) == [b"12"]


class _DummyVal:
    def __init__(self, valid: bool = True):
        self.scenario = "Test-Szenario"
        self.spec_id = None
        self.valid = valid
        self.findings: list = []


def test_sqlite_cache_populates_queries_and_refreshes_on_append(tmp_path):
    store = gobd.ArchiveStore(tmp_path / "arch")
    xml1 = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    xml2 = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()
    xml3 = (DATA / "01.03_comprehensive_test_ubl.xml").read_bytes()

    store.store(
        xml1, _DummyVal(True),
        business={"buyer_name": "Muster_GmbH 100%", "supplier_name": "Alpha AG",
                  "issue_date": "2025-02-01", "total_amount": 100.0, "currency": "EUR"},
        filename="a.xml", render_view=False,
    )
    store.store(
        xml2, _DummyVal(False),
        business={"buyer_name": "Beta KG", "supplier_name": "Gamma GmbH",
                  "issue_date": "2025-05-15", "total_amount": 250.5, "currency": "USD"},
        filename="b.xml", render_view=False,
    )

    entries = store.list_entries()
    assert len(entries) == 2
    assert store.cache_path.exists()

    # LIKE-Sonderzeichen (_ und %) werden exakt als Literale gematcht
    assert len(store.query(buyer="_GmbH 100%")) == 1
    assert len(store.query(buyer="MusterXGmbH")) == 0
    assert len(store.query(valid=True, currency="eur", min_total=100.0)) == 1
    assert len(store.query(date_from="2025-03-01", date_to="2025-06-01")) == 1

    # Neuer Append invalidiert den Cache automatisch
    store.store(
        xml3, _DummyVal(True),
        business={"buyer_name": "Delta AG", "supplier_name": "Alpha AG",
                  "issue_date": "2025-07-01", "total_amount": 500.0, "currency": "EUR"},
        filename="c.xml", render_view=False,
    )
    assert len(store.list_entries()) == 3
    assert len(store.query(supplier="Alpha")) == 2

    # Korrupter Cache fällt transparent auf index.jsonl zurück
    store.cache_path.write_bytes(b"not a sqlite db")
    assert len(store.list_entries()) == 3
    assert len(store.query(valid=False)) == 1


def test_cli_lazy_imports_avoid_saxonche_on_import():
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-c", "import sys; import einvoice_archive_hub.cli; assert 'saxonche' not in sys.modules"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_store_uses_sqlite_cache_without_full_index_scan(tmp_path, monkeypatch):
    store = gobd.ArchiveStore(tmp_path / "arch")
    xml1 = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    xml2 = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()
    xml3 = (DATA / "01.03_comprehensive_test_ubl.xml").read_bytes()

    e1 = store.store(xml1, _DummyVal(True), filename="1.xml", render_view=False)
    # Cache einmal aufbauen
    assert len(store.list_entries()) == 1
    assert store.cache_path.exists()

    # Ab jetzt darf store() _load_entries() nicht mehr aufrufen
    def _forbid_full_scan():
        raise AssertionError("_load_entries() sollte bei warmem SQLite-Cache nicht laufen")

    monkeypatch.setattr(store, "_load_entries", _forbid_full_scan)

    # Idempotenz-Treffer über Cache
    e1_dup = store.store(xml1, _DummyVal(True), filename="1-dup.xml", render_view=False)
    assert e1_dup.doc_id == e1.doc_id

    # Neue Einträge nutzen prev_hash aus Cache und hängen an Cache an
    e2 = store.store(xml2, _DummyVal(True), filename="2.xml", render_view=False)
    e3 = store.store(xml3, _DummyVal(False), filename="3.xml", render_view=False)
    assert e2.prev_hash == e1.entry_hash
    assert e3.prev_hash == e2.entry_hash

    monkeypatch.undo()
    ok, err = store.verify_chain(deep=True)
    assert ok, err
    assert len(store.list_entries()) == 3


def test_html_renderer_thread_local_concurrent():
    from einvoice_archive_hub.viewer import HtmlRenderer

    renderer = HtmlRenderer()
    xml_bytes = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        pages = list(pool.map(lambda _: renderer.render_html(xml_bytes), range(6)))

    assert len(pages) == 6
    assert all("<html" in p.lower() for p in pages)


def test_webui_metrics_endpoint_and_auth(tmp_path):
    import urllib.error

    root = tmp_path / "arch"
    store = gobd.ArchiveStore(root)
    store.store((DATA / "01.01a-INVOICE_ubl.xml").read_bytes(), _DummyVal(True), filename="ok.xml", render_view=False)
    store.store((DATA / "01.15a-INVOICE_ubl.xml").read_bytes(), _DummyVal(False), filename="bad.xml", render_view=False)

    srv = build_server(str(root), "127.0.0.1", 0, token="secret-tok")
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    try:
        # Ohne Token → 401
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5)
        assert exc.value.code == 401

        # Mit Token → 200 Prometheus-Text
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/metrics",
            headers={"Authorization": "Bearer secret-tok"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            text = resp.read().decode("utf-8")
        assert 'eah_archive_entries_total{valid="true"} 1' in text
        assert 'eah_archive_entries_total{valid="false"} 1' in text
        assert "eah_webhooks_pending_total 0" in text
        assert 'eah_http_requests_total{method="GET",status="401"} 1' in text
    finally:
        srv.shutdown()
        srv.server_close()


def test_webui_multi_tenant_routing_isolation_and_license_gate(tmp_path):
    import urllib.error

    root = tmp_path / "arch"
    srv = build_server(str(root), "127.0.0.1", 0, multi_tenant=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    port = srv.server_address[1]
    xml1 = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    xml2 = (DATA / "01.15a-INVOICE_ubl.xml").read_bytes()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            hz = json.loads(resp.read().decode("utf-8"))
        assert hz["multi_tenant"] is True

        # Unbekannter Mandant beim Lesen → 404 (kein stilles Anlegen)
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/t/missing/api/entries", timeout=5)
        assert exc.value.code == 404
        assert not (root / "tenants" / "missing").exists()

        # Pfad-Traversal → 400
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/t/..evil/api/entries", timeout=5)
        assert exc.value.code == 400

        # Mandant alpha anlegen via POST /t/alpha/api/ingest
        req1 = urllib.request.Request(
            f"http://127.0.0.1:{port}/t/alpha/api/ingest",
            data=xml1,
            headers={"Content-Type": "application/xml"},
            method="POST",
        )
        with urllib.request.urlopen(req1, timeout=10) as resp:
            res1 = json.loads(resp.read().decode("utf-8"))
        assert res1["valid"] is True
        assert res1["view_url"] == f"/t/alpha/doc/{res1['doc_id']}"
        assert (root / "tenants" / "alpha" / "index.jsonl").exists()

        # Mandant beta scheitert im Evaluationsmodus (1 Mandant) mit 403 + Rollback
        req2 = urllib.request.Request(
            f"http://127.0.0.1:{port}/t/beta/api/ingest",
            data=xml2,
            headers={"Content-Type": "application/xml"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req2, timeout=10)
        assert exc.value.code == 403
        assert not (root / "tenants" / "beta").exists()

        # Bestandsmandant alpha bleibt weiter beschreibbar (nicht-brickend)
        req3 = urllib.request.Request(
            f"http://127.0.0.1:{port}/t/alpha/api/ingest",
            data=xml2,
            headers={"Content-Type": "application/xml"},
            method="POST",
        )
        with urllib.request.urlopen(req3, timeout=10) as resp:
            assert resp.status == 200

        # /api/tenants und /t/alpha/api/entries prüfen
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/tenants", timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8")) == {"tenants": ["alpha"]}
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/t/alpha/api/entries", timeout=5) as resp:
            assert len(json.loads(resp.read().decode("utf-8"))) == 2
    finally:
        srv.shutdown()
        srv.server_close()


def test_imap_idle_support_and_wait(monkeypatch):
    class _FakeImap:
        capabilities = (b"IMAP4rev1", b"IDLE")

        def __init__(self):
            self.sent: list[bytes] = []
            self._lines = [b"+ idling\r\n", b"* 2 EXISTS\r\n", b"A001 OK IDLE terminated\r\n"]

        def _new_tag(self):
            return b"A001"

        def send(self, data: bytes):
            self.sent.append(data)

        def readline(self) -> bytes:
            return self._lines.pop(0) if self._lines else b""

        def socket(self):
            return object()

    mc = imapwatch.MailClient(imapwatch.MailConfig(host="h", user="u", password="p", use_idle=True))
    fake = _FakeImap()
    mc._c = fake  # type: ignore[assignment]
    assert mc.supports_idle() is True

    # Push-Fall: select meldet lesbares Socket
    monkeypatch.setattr(imapwatch.select, "select", lambda r, w, x, t: (r, [], []))
    assert mc.idle_wait(timeout=30.0) is True
    assert fake.sent == [b"A001 IDLE\r\n", b"DONE\r\n"]

    # Timeout-Fall: select meldet leere Liste
    fake._lines = [b"+ idling\r\n", b"A001 OK IDLE terminated\r\n"]
    fake.sent.clear()
    monkeypatch.setattr(imapwatch.select, "select", lambda r, w, x, t: ([], [], []))
    assert mc.idle_wait(timeout=30.0) is False
    assert fake.sent == [b"A001 IDLE\r\n", b"DONE\r\n"]


def test_ers_head_external_anchor_file_and_webhook(tmp_path):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from einvoice_archive_hub.evidencerecords import anchor_ers_head, read_latest_anchor_head

    received: list[dict] = []

    class _HookHandler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            received.append(json.loads(self.rfile.read(n).decode("utf-8")))
            self.send_response(200)
            self.end_headers()

        def log_message(self, fmt, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _HookHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    anchor_file = tmp_path / "ers-anchors.jsonl"
    head1 = "a" * 64
    head2 = "b" * 64
    try:
        r1 = anchor_ers_head(head1, anchor_file=anchor_file, anchor_webhook=f"http://127.0.0.1:{srv.server_address[1]}/anchor")
        assert r1["file"]["status"] == "ok"
        assert r1["webhook"]["status"] == "ok"
        assert len(received) == 1 and received[0]["ers_head"] == head1

        # Korrupte Zeile + zweiter Anker
        with anchor_file.open("a", encoding="utf-8") as fh:
            fh.write("{broken json\n")
        anchor_ers_head(head2, anchor_file=anchor_file)
        assert read_latest_anchor_head(anchor_file) == head2

        # Ungültiges Schema fail-open
        r_bad = anchor_ers_head(head2, anchor_webhook="ftp://invalid.local/hook")
        assert r_bad["webhook"]["status"] == "error"
    finally:
        srv.shutdown()
        srv.server_close()


def test_webui_async_webhooks_returns_before_target_finishes(tmp_path):
    from http.server import BaseHTTPRequestHandler, HTTPServer

    gate = threading.Event()
    delivered = threading.Event()

    class _SlowHook(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            _ = self.rfile.read(n)
            gate.wait(timeout=5.0)
            self.send_response(200)
            self.end_headers()
            delivered.set()

        def log_message(self, fmt, *a):
            pass

    hook_srv = HTTPServer(("127.0.0.1", 0), _SlowHook)
    threading.Thread(target=hook_srv.serve_forever, daemon=True).start()

    root = tmp_path / "arch"
    root.mkdir(parents=True)
    (root / "webhooks.json").write_text(
        json.dumps({"targets": [{"url": f"http://127.0.0.1:{hook_srv.server_address[1]}/hook", "timeout": 5}]}),
        encoding="utf-8",
    )

    srv = build_server(str(root), "127.0.0.1", 0, async_webhooks=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    xml1 = (DATA / "01.01a-INVOICE_ubl.xml").read_bytes()
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{srv.server_address[1]}/api/ingest",
            data=xml1,
            headers={"Content-Type": "application/xml"},
            method="POST",
        )
        # Muss sofort zurückkehren, obwohl gate noch nicht gesetzt ist
        with urllib.request.urlopen(req, timeout=15) as resp:
            res = json.loads(resp.read().decode("utf-8"))
        assert res["webhooks_queued"] is True
        assert not delivered.is_set()

        gate.set()
        assert delivered.wait(timeout=5.0)
    finally:
        gate.set()
        srv.shutdown()
        srv.server_close()
        hook_srv.shutdown()
        hook_srv.server_close()


def test_structured_json_logging_and_text_fallback(monkeypatch, capsys):
    from einvoice_archive_hub.logutil import emit_log, is_json_logging

    monkeypatch.delenv("EAH_LOG_FORMAT", raising=False)
    assert is_json_logging() is False
    emit_log("watch", "hallo welt")
    assert capsys.readouterr().out.strip() == "[watch] hallo welt"

    monkeypatch.setenv("EAH_LOG_FORMAT", "json")
    assert is_json_logging() is True
    imapwatch._log("poll fertig", level="info", mails=3)
    rec = json.loads(capsys.readouterr().out.strip())
    assert rec["component"] == "watch"
    assert rec["level"] == "info"
    assert rec["msg"] == "poll fertig"
    assert rec["mails"] == 3
    assert rec["ts"].endswith("Z")

