"""Tests für die Webhooks (ROADMAP v0.3: Webhooks für Fachsoftware).

Getestet wird gegen einen lokalen HTTP-Testserver (stdlib) — kein
Fremdservice. Abgedeckt: Erfolgsfall inkl. HMAC-Signatur (verifizierbar),
Ausfall/Timeout (Ingest bleibt ok, Fehler sichtbar), Konfiguration je
Mandanten-Root, Idempotenz (Re-Upload löst keinen Webhook aus) sowie der
parallele Versand (hängendes Ziel blockiert den Batch nicht bis
Summe-der-Timeouts).

Zuverlässigkeit (Journal + Replay, at-least-once): toter Empfänger →
pending-Eintrag im append-only ``webhook-delivery-log.jsonl`` (Ingest
weiterhin fail-open), ``eah webhooks replay`` versendet nach Erholung frisch
signiert und hängt resolved-Einträge an, opportunistischer Auto-Retry je
dispatch mit Deckel 10, tolerantes Lesen halber Journal-Zeilen,
--target-Filter.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from einvoice_archive_hub.cli import main
from einvoice_archive_hub.webhooks import (
    DELIVERY_LOG_NAME,
    attempt_counts,
    build_payload,
    dispatch,
    journal_path,
    load_targets,
    pending_deliveries,
    read_journal,
)

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"
VALID_XML = DATA / "01.01a-INVOICE_ubl.xml"

# Erlaubte Journal-Felder — KEINE Payloads im Journal (nur Metadaten).
_JOURNAL_KEYS = frozenset(
    {"kind", "ts", "target", "doc_sha", "event_key", "status", "attempt", "detail", "mode"}
)


class _HookServer:
    """Minimaler Empfangs-Server: hält Requests im Speicher, antwortet 200.

    ``delay`` > 0 lässt den Handler vor der Antwort schlafen — je Instanz
    ein eigener Port, damit sich langsame Ziele im Test nicht gegenseitig
    serialisieren (HTTPServer ist single-threaded).
    """

    def __init__(self, status: int = 200, delay: float = 0.0):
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
                if outer.delay:
                    time.sleep(outer.delay)
                self.send_response(outer.status)
                self.end_headers()

            def log_message(self, fmt, *a):
                pass

        self.delay = delay
        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


class _HangingListener:
    """TCP-Listener ohne Antwort: Verbindungen landen im Kernel-Backlog,
    es wird nie gelesen/geschrieben — urlopen bleibt bis zum Timeout hängen.
    (Kein Handler-Thread, daher problemlos zu entsorgen.)"""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook"

    def stop(self):
        self.sock.close()


class _FakeEntry:
    """Duck-typed Entry-Stub für direkte dispatch()-Aufrufe (wie test_datev_export)."""

    business = {}
    doc_id = "deadbeefdeadbeef"
    sha256 = "de" * 32
    entry_hash = "ca" * 32
    received_at = "2026-09-06T00:00:00Z"
    filename = "test.xml"
    valid = True
    scenario = "Test-Szenario"
    spec_id = None
    finding_count = 0


@pytest.fixture()
def hook_server():
    s = _HookServer()
    yield s
    s.stop()


def _write_config(root: Path, targets: list[dict]) -> None:
    (root / "webhooks.json").write_text(
        json.dumps({"targets": targets}, ensure_ascii=False), encoding="utf-8"
    )


def _put(root: Path, extra_env: dict | None = None, monkeypatch=None,
         file: Path | None = None) -> int:
    argv = ["archive", "--root", str(root), "put", str(file or VALID_XML)]
    if extra_env and monkeypatch:
        for k, v in extra_env.items():
            monkeypatch.setenv(k, v)
    return main(argv)


def _variant(tmp_path: Path, n: int) -> Path:
    """Dokument-Variante mit eigenem SHA-256 (Kommentar ändert Bytes, nicht
    die Validität) — für Tests mit vielen Distinct-Entries (Auto-Retry-Deckel)."""
    out = tmp_path / f"variant-{n:03d}.xml"
    out.write_text(
        VALID_XML.read_text(encoding="utf-8").replace("?>", f"?>\n<!-- variante {n} -->", 1),
        encoding="utf-8",
    )
    return out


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


# ---------- Unit: dispatch() — paralleler Batch ----------


def test_dispatch_parallel_hanging_target_does_not_block_batch(tmp_path):
    """3 Ziele, eines hängt bis zum Timeout: Der Batch endet nach ~max(Latenzen),
    NICHT nach der Summe (seriell wäre 1.0 + 0.6 + 0.6 s), und beide anderen
    Ziele wurden gefeuert."""
    fast1, fast2 = _HookServer(delay=0.6), _HookServer(delay=0.6)
    hanging = _HangingListener()
    try:
        root = tmp_path / "arch"
        root.mkdir()
        _write_config(root, [
            {"url": hanging.url(), "timeout": 1},
            {"url": fast1.url()},
            {"url": fast2.url()},
        ])
        started = time.monotonic()
        results = dispatch(root, _FakeEntry())
        elapsed = time.monotonic() - started

        assert [r["url"] for r in results] == [hanging.url(), fast1.url(), fast2.url()]
        assert results[0]["status"] == "failed"  # Timeout beim Hänger
        assert results[1]["status"] == "ok" and results[2]["status"] == "ok"
        # Parallel: ~1 s (Hänger-Timeout dominiert); seriell wären ~2.2 s.
        assert elapsed < 1.8, f"Batch dauerte {elapsed:.2f}s — wirkt seriell"
        # Beide schnellen Ziele tatsächlich gefeuert
        assert len(fast1.requests) == 1 and len(fast2.requests) == 1
    finally:
        fast1.stop()
        fast2.stop()
        hanging.stop()


def test_dispatch_mixed_results_counted_per_target(tmp_path):
    """Gemischte Ergebnisse (ok / HTTP 500 / nicht erreichbar): je Ziel ein
    korrekter Status im Ergebnis — Zählung und Detail bleiben zuverlässig."""
    ok_srv = _HookServer(status=200)
    err_srv = _HookServer(status=500)
    try:
        root = tmp_path / "arch"
        root.mkdir()
        unreachable = "http://127.0.0.1:1/unreachable"
        _write_config(root, [
            {"url": err_srv.url()},
            {"url": unreachable, "timeout": 1},
            {"url": ok_srv.url()},
        ])
        results = dispatch(root, _FakeEntry())
        by_url = {r["url"]: r for r in results}
        assert len(results) == 3
        assert by_url[ok_srv.url()]["status"] == "ok"
        assert by_url[ok_srv.url()]["detail"] == "HTTP 200"
        assert by_url[err_srv.url()]["status"] == "failed"
        assert by_url[err_srv.url()]["detail"] == "HTTP 500"
        assert by_url[unreachable]["status"] == "failed"
        assert by_url[unreachable]["detail"]  # sichtbarer Fehlergrund
        # Ergebnis-Reihenfolge folgt der Ziel-Reihenfolge (deterministisch)
        assert [r["url"] for r in results] == [err_srv.url(), unreachable, ok_srv.url()]
    finally:
        ok_srv.stop()
        err_srv.stop()


def test_put_webhook_mixed_results_reported_per_target(tmp_path, hook_server, capsys):
    """CLI-Integration gemischt: eine OK-Zeile und eine FEHLER-Zeile — die
    Erfolgs-Buchhaltung zählt je Ziel, nicht je Batch."""
    err_srv = _HookServer(status=500)
    try:
        root = tmp_path / "arch"
        root.mkdir()
        _write_config(root, [{"url": hook_server.url()}, {"url": err_srv.url()}])
        rc = _put(root)
        assert rc == 0  # fail-open: Exit-Code nur über Validierung
        out = capsys.readouterr().out
        assert out.count("webhook [OK    ]") == 1
        assert out.count("webhook [FEHLER]") == 1
        assert len(hook_server.requests) == 1
        assert len(err_srv.requests) == 1
    finally:
        err_srv.stop()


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


# ---------- Zuverlässigkeit: Journal + Replay (at-least-once) ----------


def test_put_dead_server_writes_pending_journal(tmp_path, capsys):
    """(a) Toter Server: attempt(error)- + pending-Eintrag im Journal,
    Ingest weiterhin fail-open (Exit 0, Fehler sichtbar). Keine Payloads."""
    root = tmp_path / "arch"
    root.mkdir()
    dead = "http://127.0.0.1:1/unreachable"
    _write_config(root, [{"url": dead, "timeout": 1}])

    rc = _put(root)
    assert rc == 0  # fail-open unverändert: Exit-Code nur über Validierung
    assert "webhook [FEHLER]" in capsys.readouterr().out

    recs = read_journal(root)
    assert recs, "Journal wurde geschrieben"
    assert all(set(r) <= _JOURNAL_KEYS for r in recs)  # KEINE Payloads im Journal
    attempts = [r for r in recs if r["kind"] == "attempt"]
    pend = [r for r in recs if r["kind"] == "pending"]
    assert len(attempts) == 1 and len(pend) == 1
    a = attempts[0]
    assert a["status"] == "error" and a["attempt"] == 1 and a["detail"]
    assert a["target"] == dead and a["ts"]
    p = pend[0]
    assert p["doc_sha"] == a["doc_sha"]
    assert p["event_key"] == f"{p['doc_sha']}|{dead}"  # deterministisch
    # Entry trotzdem im Archiv (fail-open), pending abgeleitet lesbar
    assert pending_deliveries(root)[0]["event_key"] == p["event_key"]
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main(["archive", "--root", str(root), "list"])
    assert "Eintrag" in buf.getvalue() or "01.01a" in buf.getvalue()


def test_replay_resolves_after_recovery(tmp_path, capsys):
    """(b) Server erholt: replay resolved, Journal erhält attempt(ok, #2)
    + resolved, pending-Liste leer, Exit 0."""
    s = _HookServer(status=500)
    try:
        root = tmp_path / "arch"
        root.mkdir()
        _write_config(root, [{"url": s.url(), "secret": "x"}])
        assert _put(root) == 0
        before = pending_deliveries(root)
        assert len(before) == 1 and before[0]["target"] == s.url()

        s.status = 200
        rc = main(["webhooks", "--root", str(root), "replay"])
        assert rc == 0
        assert len(s.requests) == 2  # Ursprungsversuch (500) + Replay

        recs = read_journal(root)
        attempts = [r for r in recs if r["kind"] == "attempt"]
        assert [a["attempt"] for a in attempts] == [1, 2]
        assert attempts[0]["status"] == "error"
        assert attempts[1]["status"] == "ok"
        assert attempts[1]["target"] == s.url()
        resolved = [r for r in recs if r["kind"] == "resolved"]
        assert len(resolved) == 1
        assert resolved[0]["mode"] == "replay"
        assert resolved[0]["event_key"] == before[0]["event_key"]
        assert pending_deliveries(root) == []
        assert "replay [OK    ]" in capsys.readouterr().out
    finally:
        s.stop()


def test_replay_dead_server_stays_pending_exit_1(tmp_path, capsys):
    """(c) replay gegen toten Server: bleibt pending, Exit 1, kein resolved."""
    root = tmp_path / "arch"
    root.mkdir()
    dead = "http://127.0.0.1:1/unreachable"
    _write_config(root, [{"url": dead, "timeout": 1}])
    assert _put(root) == 0
    key = pending_deliveries(root)[0]["event_key"]

    rc = main(["webhooks", "--root", str(root), "replay"])
    assert rc == 1
    assert "replay [FEHLER" in capsys.readouterr().out
    assert attempt_counts(root)[key] == 2  # Ursprungsversuch + Replay-Versuch
    recs = read_journal(root)
    assert not [r for r in recs if r["kind"] == "resolved"]
    pend = pending_deliveries(root)
    assert len(pend) == 1 and pend[0]["event_key"] == key


def test_auto_retry_cap_ten_visible_at_stub(tmp_path, capsys):
    """(d) Auto-Retry-Deckel: 12 pending, 13. Ingest nach Erholung versendet
    GENAU die 10 ältesten mit (am Stub zählbar) + das neue Event; die
    11./12. bleiben pending."""
    s = _HookServer(status=500)
    try:
        root = tmp_path / "arch"
        root.mkdir()
        _write_config(root, [{"url": s.url()}])
        for n in range(1, 13):
            assert _put(root, file=_variant(tmp_path, n)) == 0
        pending_before = pending_deliveries(root)
        assert len(pending_before) == 12
        oldest10 = [p["doc_sha"] for p in pending_before[:10]]
        newest2 = {p["doc_sha"] for p in pending_before[10:]}

        s.status = 200
        n_before = len(s.requests)
        assert _put(root, file=_variant(tmp_path, 13)) == 0
        # Genau 11 neue Requests: 10 Auto-Retries (ohne Deckel wären es 12
        # Retries + 1 Event = 13) + das neue Event. Während der 12 toten
        # Erstversuche läuft je put ebenfalls bis zu 10 Retry-Versuche gegen
        # den toten Stub (opportunistisch, fail-open) — deshalb relativ zählen.
        assert len(s.requests) - n_before == 11
        new_bodies = [json.loads(r["body"]) for r in s.requests[n_before:]]
        retry_shas = {b["sha256"] for b in new_bodies}
        doc13 = retry_shas - set(oldest10)
        assert len(doc13) == 1
        assert retry_shas == set(oldest10) | doc13  # genau die 10 ältesten …
        assert not (newest2 & retry_shas)           # … Deckel: 11./12. nicht
        pend_after = pending_deliveries(root)
        assert len(pend_after) == 2
        assert {p["doc_sha"] for p in pend_after} == newest2
        # Retries sichtbar (fail-open, niemals still) — hier: alle resolved
        assert "webhook retry [OK" in capsys.readouterr().err
    finally:
        s.stop()


def test_journal_tolerates_half_line(tmp_path):
    """(e) Halbe/kaputte Journal-Zeile wird beim Lesen übersprungen —
    gültige Einträge bleiben nutzbar (Muster: _append_push_log/_load_push_log)."""
    root = tmp_path / "arch"
    root.mkdir()
    sha = "ab" * 32
    good = {"kind": "pending", "ts": "2026-09-06T00:00:00+00:00", "target": "http://x/h",
            "doc_sha": sha, "event_key": f"{sha}|http://x/h", "detail": "HTTP 500"}
    (root / DELIVERY_LOG_NAME).write_text(
        json.dumps(good, sort_keys=True) + "\n" + '{"kind":"pending","ts":"2026-09-06T00:',
        encoding="utf-8",
    )
    assert journal_path(root).is_file()
    recs = read_journal(root)
    assert len(recs) == 1 and recs[0]["event_key"] == good["event_key"]
    pend = pending_deliveries(root)
    assert len(pend) == 1 and pend[0]["doc_sha"] == sha
    assert attempt_counts(root) == {}  # attempt-Zählung toleriert ebenfalls


def test_replay_signature_fresh_and_valid(tmp_path):
    """(f) Replay sendet frisch signiert: neuer UNIX-Zeitstempel, HMAC-Schema
    unverändert gültig am Empfänger, Body deterministisch identisch."""
    s = _HookServer(status=500)
    try:
        secret = "replay-hmac-secret"
        root = tmp_path / "arch"
        root.mkdir()
        _write_config(root, [{"url": s.url(), "secret": secret}])
        assert _put(root) == 0
        first = s.requests[0]

        time.sleep(1.1)  # Zeitstempel sind UNIX-Sekunden → strikt neuer ts
        s.status = 200
        assert main(["webhooks", "--root", str(root), "replay"]) == 0
        second = s.requests[1]

        ts1 = first["headers"]["x-eah-timestamp"]
        ts2 = second["headers"]["x-eah-timestamp"]
        assert int(ts2) > int(ts1)  # frisch signiert, nicht der alte Zeitstempel
        sig = second["headers"]["x-eah-signature"]
        expected = hmac.new(secret.encode(), f"{ts2}.".encode() + second["body"],
                            hashlib.sha256).hexdigest()
        assert sig == "sha256=" + expected
        assert second["headers"]["x-eah-event"] == "invoice.archived"
        assert second["headers"]["x-eah-doc-id"] == first["headers"]["x-eah-doc-id"]
        assert second["body"] == first["body"]  # Rekonstruktion aus dem Archiv-Entry
    finally:
        s.stop()


def test_replay_target_filter(tmp_path):
    """(g) --target bearbeitet nur das gewählte Ziel (andere pending bleiben,
    Exit 0 solange der bearbeitete Teil resolved); danach --all: tot → Exit 1."""
    s = _HookServer(status=500)
    try:
        root = tmp_path / "arch"
        root.mkdir()
        dead = "http://127.0.0.1:1/unreachable"
        _write_config(root, [{"url": s.url(), "secret": "x"}, {"url": dead, "timeout": 1}])
        assert _put(root) == 0
        assert len(pending_deliveries(root)) == 2

        s.status = 200
        rc = main(["webhooks", "--root", str(root), "replay", "--target", s.url()])
        assert rc == 0  # bearbeiteter Scope (nur Ziel A) vollständig resolved
        assert len(s.requests) == 2  # Erstversuch (500) + Replay, nur Ziel A
        keys = {r["event_key"] for r in read_journal(root) if r["kind"] == "resolved"}
        assert len(keys) == 1 and keys.pop().endswith(s.url())
        pend = pending_deliveries(root)
        assert len(pend) == 1 and pend[0]["target"] == dead  # B unangetastet

        rc = main(["webhooks", "--root", str(root), "replay", "--all"])
        assert rc == 1  # toters Ziel B bleibt pending → Alert-Signal
        assert len(s.requests) == 2  # Ziel A nicht erneut berührt
        assert pending_deliveries(root)[0]["target"] == dead
        b_attempts = [r for r in read_journal(root)
                      if r["kind"] == "attempt" and r["target"] == dead]
        assert len(b_attempts) == 2 and b_attempts[1]["status"] == "error"
    finally:
        s.stop()
