"""Tests für die DATEV-Weiterleitung (ROADMAP v0.3: export-datev).

Offline-Strategie wie test_tsa_chain/test_webhooks: Der Netz-Seam
(``datevexport._http_request``) wird gezielt ersetzt bzw. gegen einen
lokalen stdlib-HTTPServer (Port 0) gefahren — kein Fremdservice, keine
echten Zugangsdaten. Abgedeckt: Bundle (valid-only, Struktur, Manifest,
PDF, Mandant, fehlende Blobs), Multipart-Wire-Format, Push inkl.
Idempotenz (duplicate/skip), dry-run ohne Netz, Preflight/Exit-Codes,
das base_url-Gate (https-Freigabe, kaputte URLs), das Redirect-Gate
(https→http-Downgrade wird niemals still gefolgt) und die Garantie, dass
nie Token im Push-Log landen.
"""
from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import ssl
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
)
from cryptography.x509.oid import NameOID

import einvoice_archive_hub.datevexport as datevexport
from einvoice_archive_hub.cli import main
from einvoice_archive_hub.datevexport import (
    MANIFEST_FIELDS,
    BaseUrlError,
    DatevConfig,
    base_url_preflight,
    build_metadata,
    build_multipart,
    export_datev,
    load_config,
    preflight,
    push_entries,
)
from einvoice_archive_hub.gobd import ArchiveStore
from einvoice_archive_hub.indexer import extract_business

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"
VALID_XML = DATA / "01.01a-INVOICE_ubl.xml"
# Synthetischer Fremd-Beleg (unbekanntes Profil → exakt so archiviert wie
# invalide Realbelege); der Entry wird via _FakeValidation(valid=False) invalid.
INVALID_BYTES = b'<?xml version="1.0" encoding="UTF-8"?>\n<Invoice xmlns="urn:fremd:x"/>\n'

CLIENT_ID = "455148-1"
TOKEN = "TOPSECRET-BEARER-TOKEN"


class _FakeValidation:
    """Duck-typed ValidationResult-Stub (wie in test_core.py)."""

    def __init__(self, valid: bool = True):
        self.scenario = "Test-Szenario"
        self.spec_id = None
        self.valid = valid
        self.findings = []


def _store(tmp_path: Path, *, with_pdf: bool = False, with_invalid: bool = False) -> ArchiveStore:
    """Archiv mit einem validen Beleg (+ optional ZUGFeRD-artigem PDF / invalidem Beleg)."""
    store = ArchiveStore(tmp_path / "arch")
    d = VALID_XML.read_bytes()
    pdf = b"%PDF-1.7\n%fake-zugferd\n" if with_pdf else None
    store.store(
        d, _FakeValidation(), business=extract_business(d), filename="rechnung.xml",
        render_view=False, pdf_bytes=pdf, pdf_filename="rechnung.pdf",
    )
    if with_invalid:
        store.store(INVALID_BYTES, _FakeValidation(valid=False), business=extract_business(INVALID_BYTES), render_view=False)
    return store


def _push_cfg(base_url: str) -> DatevConfig:
    return DatevConfig(
        client_id=CLIENT_ID, default_document_type="Rechnungseingang", base_url=base_url,
    )


class _PushServer:
    """Scriptbarer DATEV-Empfänger: zeichnet Requests auf, antwortet aus Liste.

    Unerwartete Methoden/Pfade lösen AssertionError aus (Canary-Muster wie
    _stub_http in test_tsa_chain.py) — Tests sollen scheitern, wenn das Modul
    andere Endpunkte berührt als beabsichtigt.
    """

    def __init__(self, responses: list[tuple[int, bytes]]):
        self.requests: list[dict] = []
        self.responses = list(responses)
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                assert self.path.endswith(f"/clients/{CLIENT_ID}/documents"), (
                    f"Netz-Verbot verletzt: unerwarteter Pfad {self.path}"
                )
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length)
                outer.requests.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                status, payload = outer.responses.pop(0)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):  # noqa: N802
                raise AssertionError(f"Netz-Verbot verletzt: unerwarteter GET {self.path}")

            def log_message(self, fmt, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/platform/v2"

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


# ---------- Bundle-Export ----------


def test_bundle_valid_only(tmp_path):
    store = _store(tmp_path, with_invalid=True)
    out = export_datev(store, tmp_path / "dv")
    expected = sorted(f"{e.sha256}.xml" for e in store.query(valid=True))
    assert sorted(p.name for p in (out / "belege").glob("*")) == expected
    report = json.loads((out / "chain-report.json").read_text(encoding="utf-8"))
    assert report["valid_count"] == 1
    assert report["entry_count"] == 2


def test_bundle_structure_and_sums(tmp_path):
    store = _store(tmp_path, with_pdf=True)
    out = export_datev(store, tmp_path / "dv", include_pdf=True)
    for name in ("manifest.csv", "SHA256SUMS", "chain-report.json"):
        assert (out / name).exists(), f"{name} fehlt im Bundle"
    for line in (out / "SHA256SUMS").read_text(encoding="utf-8").strip().splitlines():
        sha, name = line.split("  ")
        assert sha == hashlib.sha256((out / "belege" / name).read_bytes()).hexdigest()
    report = json.loads((out / "chain-report.json").read_text(encoding="utf-8"))
    assert report["chain_ok"] is True
    assert report["pdf_count"] == 1
    assert report["missing_blobs"] == []


def test_bundle_manifest_columns(tmp_path):
    import csv as _csv

    store = _store(tmp_path)
    out = export_datev(store, tmp_path / "dv")  # ohne cfg → document_type leer
    out_cfg = export_datev(store, tmp_path / "dv2", cfg=_push_cfg("https://example.invalid"))
    with (out / "manifest.csv").open(encoding="utf-8") as fh:
        rows = list(_csv.reader(fh, delimiter=";"))
    assert rows[0] == [name for name, _ in MANIFEST_FIELDS]
    assert len(rows) == 2  # header + 1 valider Eintrag
    with (out_cfg / "manifest.csv").open(encoding="utf-8") as fh:
        rows_cfg = list(_csv.reader(fh, delimiter=";"))
    idx = rows_cfg[0].index("document_type")
    assert rows_cfg[1][idx] == "Rechnungseingang"
    assert rows[1][idx] == ""
    assert rows_cfg[1][rows_cfg[0].index("xml_file")] == f"belege/{store.query(valid=True)[0].sha256}.xml"


def test_bundle_include_pdf(tmp_path):
    store = _store(tmp_path, with_pdf=True)
    entry = store.query(valid=True)[0]
    out = export_datev(store, tmp_path / "dv")
    assert [p.suffix for p in (out / "belege").iterdir()] == [".xml"]
    out2 = export_datev(store, tmp_path / "dv2", include_pdf=True)
    names = {p.name for p in (out2 / "belege").iterdir()}
    assert names == {f"{entry.sha256}.xml", f"{entry.business['pdf_sha256']}.pdf"}
    import csv as _csv

    with (out2 / "manifest.csv").open(encoding="utf-8") as fh:
        rows = list(_csv.reader(fh, delimiter=";"))
    assert rows[1][rows[0].index("pdf_file")] == f"belege/{entry.business['pdf_sha256']}.pdf"


def test_bundle_tenant_root(tmp_path, capsys):
    """export-datev mit --tenant schreibt in den Mandanten-Root, nicht in den Basis-Root."""
    base = tmp_path / "base"
    tenant_arch = ArchiveStore(base / "tenants" / "kanzlei")
    d = VALID_XML.read_bytes()
    tenant_arch.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
    rc = main(["archive", "--root", str(base), "--tenant", "kanzlei", "export-datev"])
    assert rc == 0
    assert (base / "tenants" / "kanzlei" / "datev-export" / "manifest.csv").exists()
    assert not (base / "datev-export").exists()
    assert "DATEV-Export" in capsys.readouterr().out


def test_bundle_missing_blob_reported(tmp_path):
    """Fehlender Blob ist ein sichtbares Loch im chain-report, kein Crash —
    und die Hash-Kette bleibt unangetastet (business wird nie beschrieben)."""
    store = _store(tmp_path)
    entry = store.query(valid=True)[0]
    (store.blobs / f"{entry.sha256}.xml").unlink()
    out = export_datev(store, tmp_path / "dv")
    report = json.loads((out / "chain-report.json").read_text(encoding="utf-8"))
    assert report["missing_blobs"] == [{"doc_id": entry.doc_id, "kind": "xml", "expected": f"blobs/{entry.sha256}.xml"}]
    ok, err = store.verify_chain()
    assert ok, err


# ---------- Multipart / Metadaten (rein) ----------


def test_build_multipart_wire_format():
    metadata = {"document_type": "Rechnungseingang", "note": "RE-001"}
    content_type, body = build_multipart(
        filename="abc123.xml", content_type="application/xml", file_bytes=b"<xml/>", metadata=metadata
    )
    assert content_type.startswith("multipart/form-data; boundary=")
    boundary = content_type.split("boundary=")[1]
    assert b'name="file"; filename="abc123.xml"' in body
    assert b'Content-Type: application/xml\r\n\r\n<xml/>\r\n' in body
    assert b'name="metadata"' in body
    meta_part = body.split(b'name="metadata"\r\nContent-Type: application/json\r\n\r\n', 1)[1]
    meta_part = meta_part.rsplit(f"\r\n--{boundary}".encode(), 1)[0]
    parsed = json.loads(meta_part.decode("utf-8"))
    assert parsed == metadata
    # Determinismus: sortierte Keys, immer gleiche Bytes bei gleichem Input
    assert meta_part == json.dumps(metadata, ensure_ascii=False, sort_keys=True).encode("utf-8")
    assert body.endswith(f"--{boundary}--\r\n".encode())


def test_build_metadata_hierarchy():
    """Unvollständige category/folder/register-Hierarchie wird verworfen, nicht invalid."""
    entry = type("E", (), {"business": {"doc_type": "Invoice", "invoice_number": "RE-1", "supplier_name": "Lieferant", "issue_date": "2026-01-15"}})()
    base = DatevConfig(default_document_type="Rechnungseingang", note_prefix="EAH")
    meta = build_metadata(entry, base, upload_name="x.xml")
    assert meta["document_type"] == "Rechnungseingang"
    assert "EAH — RE-1 — Lieferant — 2026-01-15" == meta["note"]
    partial = DatevConfig(default_document_type="X", folder="Nur-Ordner-ohne-Category")
    assert "folder" not in build_metadata(entry, partial, upload_name="x.xml")
    full = DatevConfig(default_document_type="X", category="ERP", folder="2026", register="01")
    meta_full = build_metadata(entry, full, upload_name="x.xml")
    assert meta_full == {"category": "ERP", "folder": "2026", "register": "01", "document_type": "X",
                         "note": "RE-1 — Lieferant — 2026-01-15"}
    # Explizites Mapping schlägt den Default
    mapped = DatevConfig(document_types={"Invoice": "Rechnungseingang"}, default_document_type="Fallback")
    assert build_metadata(entry, mapped, upload_name="x.xml")["document_type"] == "Rechnungseingang"


# ---------- Push ----------


def test_push_happy_path(tmp_path):
    srv = _PushServer([(201, b'{"file": [{"name": "ok"}]}')])
    try:
        store = _store(tmp_path, with_invalid=True)
        log = tmp_path / "datev-push-log.jsonl"
        report = push_entries(store, _push_cfg(srv.base_url), TOKEN, log_path=log, allow_insecure=True)
        assert report.exit_code == 0
        assert [i.status for i in report.items] == ["pushed"]
        req = srv.requests[0]
        assert req["headers"]["authorization"] == f"Bearer {TOKEN}"
        assert b'name="file"' in req["body"] and b'name="metadata"' in req["body"]
        assert b"<" in req["body"]  # XML-Bytes im file-Teil
        rec = json.loads(log.read_text(encoding="utf-8").strip())
        assert rec["status"] == "pushed" and rec["kind"] == "xml"
        assert rec["sha256"] == store.query(valid=True)[0].sha256
    finally:
        srv.stop()


def test_push_duplicate_is_not_error(tmp_path):
    srv = _PushServer([(409, b'{"error": "DCO01253 restapi.DuplicateFileFault"}')])
    try:
        store = _store(tmp_path)
        log = tmp_path / "datev-push-log.jsonl"
        report = push_entries(store, _push_cfg(srv.base_url), TOKEN, log_path=log, allow_insecure=True)
        assert report.exit_code == 0
        assert [i.status for i in report.items] == ["duplicate"]
        rec = json.loads(log.read_text(encoding="utf-8").strip())
        assert rec["status"] == "duplicate"
        # Der duplicate-Eintrag zählt als "erledigt" — der nächste Lauf skippt.
        report2 = push_entries(store, _push_cfg(srv.base_url), TOKEN, log_path=log, allow_insecure=True)
        assert [i.status for i in report2.items] == ["skipped"] and report2.exit_code == 0
        assert len(srv.requests) == 1
    finally:
        srv.stop()


def test_push_http_error_is_error_and_exit_1(tmp_path):
    srv = _PushServer([(500, b'{"error": "kaputt"}'), (201, b"{}")])
    try:
        store = ArchiveStore(tmp_path / "arch")
        for name in ("01.01a-INVOICE_ubl.xml", "01.01a-INVOICE_uncefact.xml"):
            d = (DATA / name).read_bytes()
            store.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
        log = tmp_path / "datev-push-log.jsonl"
        report = push_entries(store, _push_cfg(srv.base_url), TOKEN, log_path=log, allow_insecure=True)
        statuses = [i.status for i in report.items]
        assert statuses == ["error", "pushed"]  # Lauf läuft über den Fehler hinweg
        assert report.exit_code == 1
        assert "HTTP 500" in report.items[0].detail
        assert len(json.loads("[" + ",".join(log.read_text(encoding="utf-8").splitlines()) + "]")) == 2
    finally:
        srv.stop()


def test_push_skip_via_log(tmp_path, monkeypatch):
    """Bereits Übertragenes wird ohne jeglichen Netzkontakt übersprungen."""
    store = _store(tmp_path)
    log = tmp_path / "datev-push-log.jsonl"
    entry = store.query(valid=True)[0]
    log.write_text(
        json.dumps({"ts": "2026-01-01T00:00:00+00:00", "doc_id": entry.doc_id, "sha256": entry.sha256,
                    "kind": "xml", "status": "pushed", "detail": ""}) + "\n",
        encoding="utf-8",
    )

    def _canary(*a, **kw):
        raise AssertionError("Netz-Verbot verletzt: skip darf keinen HTTP-Aufruf machen")

    monkeypatch.setattr("einvoice_archive_hub.datevexport._http_request", _canary)
    report = push_entries(store, _push_cfg("http://127.0.0.1:1"), TOKEN, log_path=log, allow_insecure=True)
    assert [i.status for i in report.items] == ["skipped"] and report.exit_code == 0
    # Ein Skip schreibt keine Log-Zeile (kein Versuch): Log bleibt unverändert.
    assert len(log.read_text(encoding="utf-8").strip().splitlines()) == 1


def test_push_all_forces_repush(tmp_path):
    """--all übersteuert das Push-Log — die Datei wird erneut übertragen."""
    srv = _PushServer([(201, b"{}")])
    try:
        store = _store(tmp_path)
        log = tmp_path / "datev-push-log.jsonl"
        entry = store.query(valid=True)[0]
        log.write_text(
            json.dumps({"sha256": entry.sha256, "status": "pushed"}) + "\n", encoding="utf-8"
        )
        report = push_entries(store, _push_cfg(srv.base_url), TOKEN, force_all=True, log_path=log, allow_insecure=True)
        assert [i.status for i in report.items] == ["pushed"]
        assert len(srv.requests) == 1
        assert len(log.read_text(encoding="utf-8").strip().splitlines()) == 2
    finally:
        srv.stop()


def test_push_dry_run_no_network_no_log(tmp_path, monkeypatch):
    def _canary(*a, **kw):
        raise AssertionError("Netz-Verbot verletzt: dry_run darf kein HTTP machen")

    monkeypatch.setattr("einvoice_archive_hub.datevexport._http_request", _canary)
    store = _store(tmp_path, with_pdf=True)
    log = tmp_path / "datev-push-log.jsonl"
    report = push_entries(
        store, _push_cfg("http://127.0.0.1:1"), TOKEN, include_pdf=True, dry_run=True, log_path=log,
        allow_insecure=True,
    )
    assert [i.status for i in report.items] == ["would-push", "would-push"]
    assert report.exit_code == 0
    assert not log.exists()
    # Bereits übertragene Dateien erscheinen als would-skip (Planbild des echten Laufs)
    entry = store.query(valid=True)[0]
    log.write_text(json.dumps({"sha256": entry.sha256, "status": "pushed"}) + "\n", encoding="utf-8")
    report2 = push_entries(store, _push_cfg("http://127.0.0.1:1"), TOKEN, dry_run=True, log_path=log, allow_insecure=True)
    assert [i.status for i in report2.items] == ["would-skip"]


def test_push_missing_blob_and_size_are_errors(tmp_path, monkeypatch):
    store = _store(tmp_path)
    entry = store.query(valid=True)[0]
    (store.blobs / f"{entry.sha256}.xml").unlink()

    def _canary(*a, **kw):
        raise AssertionError("Netz-Verbot verletzt: fehlender Blob darf kein HTTP machen")

    monkeypatch.setattr("einvoice_archive_hub.datevexport._http_request", _canary)
    report = push_entries(store, _push_cfg("http://127.0.0.1:1"), TOKEN, log_path=tmp_path / "log.jsonl", allow_insecure=True)
    assert report.exit_code == 1
    assert "Blob fehlt" in report.items[0].detail


def test_push_preflight_and_token_exit_2(tmp_path, monkeypatch, capsys):
    """Config-Lücken und fehlender Token → Exit 2, VOR jedem Netzaufruf."""
    base = tmp_path / "base"
    arch = ArchiveStore(base / "tenants" / "k")
    d = VALID_XML.read_bytes()
    arch.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
    monkeypatch.delenv("EAH_DATEV_TOKEN", raising=False)

    def _canary(*a, **kw):
        raise AssertionError("Netz-Verbot verletzt: Exit 2 muss vor dem Netz passieren")

    monkeypatch.setattr("einvoice_archive_hub.datevexport._http_request", _canary)

    # (a) fehlender Token (Config vollständig)
    (base / "tenants" / "k" / "datev.json").write_text(
        json.dumps({"client_id": CLIENT_ID, "default_document_type": "Rechnungseingang"}), encoding="utf-8"
    )
    rc = main(["archive", "--root", str(base), "--tenant", "k", "export-datev", "--push"])
    assert rc == 2 and "kein DATEV-Token" in capsys.readouterr().out

    # (b) inkomplette Belegtyp-Zuordnung (Token via Env vorhanden)
    monkeypatch.setenv("EAH_DATEV_TOKEN", TOKEN)
    (base / "tenants" / "k" / "datev.json").write_text(json.dumps({"client_id": CLIENT_ID}), encoding="utf-8")
    rc = main(["archive", "--root", str(base), "--tenant", "k", "export-datev", "--push"])
    assert rc == 2 and "document_type" in capsys.readouterr().out

    # (c) --document-type ersetzt die Zuordnung → Push-Pfad wird erst frei
    (base / "tenants" / "k" / "datev.json").write_text("{}", encoding="utf-8")
    rc = main([
        "archive", "--root", str(base), "--tenant", "k", "export-datev",
        "--client-id", CLIENT_ID, "--document-type", "Rechnungseingang",
    ])
    assert rc == 0  # ohne --push endet der Lauf nach dem Bundle
    assert "keine validen Belege" not in capsys.readouterr().out


def test_push_log_never_contains_token(tmp_path):
    srv = _PushServer([(201, b"{}")])
    try:
        store = _store(tmp_path)
        log = tmp_path / "datev-push-log.jsonl"
        report = push_entries(store, _push_cfg(srv.base_url), TOKEN, log_path=log, allow_insecure=True)
        assert report.exit_code == 0
        content = log.read_text(encoding="utf-8")
        assert TOKEN not in content
        assert "authorization" not in content
    finally:
        srv.stop()


def test_config_tolerance_and_flag_precedence(tmp_path):
    """datev.json tolerant lesen; Flags haben Vorrang; kaputte Datei → Defaults."""
    root = tmp_path / "r"
    root.mkdir()
    assert load_config(root).client_id is None  # fehlende Datei

    (root / "datev.json").write_text("{kaputt", encoding="utf-8")
    assert load_config(root).client_id is None  # kaputte Datei → Defaults

    (root / "datev.json").write_text(
        json.dumps({
            "client_id": "111111-2",
            "document_types": {"Invoice": "Rechnungseingang", "CreditNote": "Rechnungsausgang"},
            "category": "ERP", "folder": "2026", "register": "01",
            "timeout": 5,
        }),
        encoding="utf-8",
    )
    cfg = load_config(root)
    assert cfg.client_id == "111111-2"
    assert cfg.document_type_for("CreditNote") == "Rechnungsausgang"
    assert cfg.timeout == 5.0
    overridden = load_config(root, client_id="999999-9", document_type="Alles", base_url="http://x")
    assert overridden.client_id == "999999-9"
    assert overridden.document_types == {} and overridden.default_document_type == "Alles"
    assert overridden.base_url == "http://x"
    # Preflight-Meldungen nennen die jeweiligen Lücken
    entry = type("E", (), {"business": {"doc_type": "Invoice"}})()
    assert preflight(cfg, [entry]) == []
    bare = DatevConfig(client_id="x")
    msgs = preflight(bare, [entry])
    assert any("doc_type 'Invoice'" in m for m in msgs)
    assert preflight(DatevConfig(client_id="x", default_document_type="D"), [type("E", (), {"business": {}})()]) == []


# ---------- base_url-Gate & Push-Log-Robustheit (Top-10-Punkt 9) ----------


def test_base_url_preflight_messages():
    """Unit: Meldungen des base_url-Preflights (https-Gate, kaputte URL)."""
    assert base_url_preflight(_push_cfg("https://accounting.example/v2")) == []
    insecure = base_url_preflight(_push_cfg("http://sandbox.example/v2"))
    assert len(insecure) == 1 and "--insecure-base-url" in insecure[0]
    # Freigabe lässt gültiges http durch
    assert base_url_preflight(_push_cfg("http://sandbox.example/v2"), allow_insecure=True) == []
    # Kaputte URLs (kein Schema, kein Host) bleiben trotz Freigabe Fehler
    for bad in ("accounting.example/api", "ftp://x/y", "", "https://"):
        msgs = base_url_preflight(_push_cfg(bad), allow_insecure=True)
        assert len(msgs) == 1 and "kaputte base_url" in msgs[0], bad


def test_push_http_without_release_fails_before_network(tmp_path, monkeypatch, capsys):
    """(a) http-base_url ohne Freigabe: CLI Exit 2 VOR dem ersten Netzaufruf;
    push_entries (Direktaufruf) wirft BaseUrlError."""
    base = tmp_path / "base"
    arch = ArchiveStore(base / "tenants" / "k")
    d = VALID_XML.read_bytes()
    arch.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
    monkeypatch.setenv("EAH_DATEV_TOKEN", TOKEN)
    monkeypatch.delenv("EAH_DATEV_INSECURE_BASE_URL", raising=False)

    def _canary(*a, **kw):
        raise AssertionError("Netz-Verbot verletzt: base_url-Gate muss vor dem Netz greifen")

    monkeypatch.setattr("einvoice_archive_hub.datevexport._http_request", _canary)
    rc = main([
        "archive", "--root", str(base), "--tenant", "k", "export-datev", "--push",
        "--client-id", CLIENT_ID, "--document-type", "Rechnungseingang",
        "--base-url", "http://127.0.0.1:1/platform/v2",
    ])
    out = capsys.readouterr().out
    assert rc == 2
    assert "kein https" in out and "--insecure-base-url" in out

    store = ArchiveStore(base / "tenants" / "k")
    with pytest.raises(BaseUrlError, match="kein https"):
        push_entries(store, _push_cfg("http://127.0.0.1:1/platform/v2"), TOKEN)


def test_push_http_with_flag_release_runs_and_warns(tmp_path, monkeypatch, capsys):
    """(b) http mit expliziter Freigabe (--insecure-base-url): Push läuft,
    laute stderr-WARNUNG bleibt sichtbar."""
    srv = _PushServer([(201, b"{}")])
    try:
        base = tmp_path / "base"
        arch = ArchiveStore(base / "tenants" / "k")
        d = VALID_XML.read_bytes()
        arch.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
        monkeypatch.setenv("EAH_DATEV_TOKEN", TOKEN)
        monkeypatch.delenv("EAH_DATEV_INSECURE_BASE_URL", raising=False)
        rc = main([
            "archive", "--root", str(base), "--tenant", "k", "export-datev", "--push",
            "--client-id", CLIENT_ID, "--document-type", "Rechnungseingang",
            "--base-url", srv.base_url, "--insecure-base-url",
        ])
        assert rc == 0
        assert len(srv.requests) == 1
        err = capsys.readouterr().err
        assert "WARNUNG" in err and "nicht-HTTPS" in err and "explizit freigegeben" in err
    finally:
        srv.stop()


def test_push_http_with_env_release_for_config_path(tmp_path, monkeypatch, capsys):
    """(b) Freigabe via EAH_DATEV_INSECURE_BASE_URL=1 für den Konfig-Pfad
    (base_url aus datev.json) — gleichwertig zum CLI-Flag."""
    srv = _PushServer([(201, b"{}")])
    try:
        base = tmp_path / "base"
        tenant = base / "tenants" / "k"
        tenant.mkdir(parents=True)
        arch = ArchiveStore(tenant)
        d = VALID_XML.read_bytes()
        arch.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
        (tenant / "datev.json").write_text(json.dumps({
            "client_id": CLIENT_ID,
            "default_document_type": "Rechnungseingang",
            "base_url": srv.base_url,
        }), encoding="utf-8")
        monkeypatch.setenv("EAH_DATEV_TOKEN", TOKEN)
        monkeypatch.setenv("EAH_DATEV_INSECURE_BASE_URL", "1")
        rc = main(["archive", "--root", str(base), "--tenant", "k", "export-datev", "--push"])
        assert rc == 0
        assert len(srv.requests) == 1
        assert "WARNUNG" in capsys.readouterr().err
    finally:
        srv.stop()


def test_push_broken_base_url_is_preflight_error(tmp_path, monkeypatch, capsys):
    """(c) Offensichtlich kaputte base_url (kein Schema, kein Host) →
    Preflight-Fehler vor Netz; Freigabe rettet keine kaputte URL."""
    base = tmp_path / "base"
    arch = ArchiveStore(base / "tenants" / "k")
    d = VALID_XML.read_bytes()
    arch.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
    monkeypatch.setenv("EAH_DATEV_TOKEN", TOKEN)
    monkeypatch.setenv("EAH_DATEV_INSECURE_BASE_URL", "1")

    def _canary(*a, **kw):
        raise AssertionError("Netz-Verbot verletzt: kaputte URL muss vor dem Netz auffallen")

    monkeypatch.setattr("einvoice_archive_hub.datevexport._http_request", _canary)
    for bad in ("accounting.example/api", "ftp://accounting.example/api"):
        rc = main([
            "archive", "--root", str(base), "--tenant", "k", "export-datev", "--push",
            "--client-id", CLIENT_ID, "--document-type", "Rechnungseingang",
            "--base-url", bad,
        ])
        out = capsys.readouterr().out
        assert rc == 2, bad
        assert "kaputte base_url" in out, bad

    store = ArchiveStore(base / "tenants" / "k")
    with pytest.raises(BaseUrlError, match="kaputte base_url"):
        push_entries(store, _push_cfg("accounting.example/api"), TOKEN)


def test_push_log_write_error_warns_but_does_not_abort(tmp_path, capsys):
    """(d) Unbeschreibbares Push-Log (Verzeichnis statt Datei): laute
    stderr-WARNUNG mit Idempotenz-Hinweis; Push-Ergebnis unverändert,
    kein Abbruch."""
    srv = _PushServer([(201, b"{}")])
    try:
        store = _store(tmp_path)
        log = tmp_path / "log-dir"
        log.mkdir()  # open("a") auf ein Verzeichnis → IsADirectoryError (OSError)
        report = push_entries(
            store, _push_cfg(srv.base_url), TOKEN, log_path=log, allow_insecure=True
        )
        assert report.exit_code == 0
        assert [i.status for i in report.items] == ["pushed"]
        err = capsys.readouterr().err
        assert "WARNUNG" in err and "Push-Log" in err and "Doppel-Push" in err
    finally:
        srv.stop()


# ---------- Redirect-Gate (kein stiller https→http-Downgrade) ----------


def _self_signed_cert(tmp_path: Path) -> tuple[Path, Path]:
    """Selbstsigniertes Server-Zertifikat (127.0.0.1) für den lokalen HTTPS-Testserver."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "srv.crt", tmp_path / "srv.key"
    cert_path.write_bytes(cert.public_bytes(Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(Encoding.PEM, PrivateFormat.TraditionalOpenSSL, NoEncryption())
    )
    return cert_path, key_path


class _HttpsRedirectServer:
    """Lokaler HTTPS-Server (Port 0, selbstsigniert): POST → 302 auf target, GET → 200."""

    def __init__(self, tmp_path: Path, target: str):
        cert_path, key_path = _self_signed_cert(tmp_path)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path)
        self.requests: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                outer.requests.append({"method": "POST", "path": self.path})
                self.send_response(302)
                self.send_header("Location", target)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):  # noqa: N802
                outer.requests.append({"method": "GET", "path": self.path})
                payload = b'{"file": [{"name": "ok"}]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, fmt, *a):
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), H)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"https://127.0.0.1:{self.port}/platform/v2"

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class _HttpTargetServer:
    """Plain-HTTP-Empfänger (Redirect-Ziel): zeichnet jeden Request auf, antwortet 200."""

    def __init__(self):
        self.requests: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def _ok(self):
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                outer.requests.append({"method": self.command, "path": self.path})
                payload = b'{"file": [{"name": "ok"}]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = _ok
            do_POST = _ok

            def log_message(self, fmt, *a):
                pass

        self.srv = HTTPServer(("127.0.0.1", 0), H)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/platform/v2"

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture()
def trust_any_https(monkeypatch):
    """Injiziert einen Client-SSL-Kontext ohne Zertifikatsprüfung in den
    Opener-Factory-Seam (``datevexport._build_opener``) — nötig für den
    selbstsignierten lokalen HTTPS-Testserver; der Produktionspfad bleibt
    unangetastet (Factory wird hier nur im Test ersetzt, wie _http_request)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def _test_opener(allow_insecure: bool):
        return urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            datevexport._GatedRedirectHandler(allow_insecure=allow_insecure),
        )

    monkeypatch.setattr(datevexport, "_build_opener", _test_opener)


def test_redirect_https_to_http_blocked_without_release(tmp_path, trust_any_https):
    """(a) https-Server antwortet 302 auf http: OHNE Freigabe wird der Hop
    abgelehnt (item-Fehler mit klarer Meldung) — das http-Ziel sieht NICHTS."""
    target = _HttpTargetServer()
    redirect_to = f"{target.base_url}/clients/{CLIENT_ID}/documents"
    srv = _HttpsRedirectServer(tmp_path, redirect_to)
    try:
        store = _store(tmp_path)
        report = push_entries(
            store, _push_cfg(srv.base_url), TOKEN,
            log_path=tmp_path / "log.jsonl", allow_insecure=False,
        )
        assert report.exit_code == 1
        assert [i.status for i in report.items] == ["error"]
        detail = report.items[0].detail
        assert "Redirect-Downgrade" in detail and "nicht-HTTPS" in detail
        assert "--insecure-base-url" in detail and redirect_to in detail
        assert target.requests == []  # kein stiller Downgrade: Ziel nie kontaktiert
    finally:
        srv.stop()
        target.stop()


def test_redirect_https_to_http_with_release_warns_and_runs(tmp_path, trust_any_https, capsys):
    """(a) MIT Freigabe: laute stderr-WARNUNG je Hop, dem Redirect wird
    gefolgt (302 → GET aufs http-Ziel), der Lauf läuft durch."""
    target = _HttpTargetServer()
    redirect_to = f"{target.base_url}/clients/{CLIENT_ID}/documents"
    srv = _HttpsRedirectServer(tmp_path, redirect_to)
    try:
        store = _store(tmp_path)
        report = push_entries(
            store, _push_cfg(srv.base_url), TOKEN,
            log_path=tmp_path / "log.jsonl", allow_insecure=True,
        )
        assert report.exit_code == 0
        assert [i.status for i in report.items] == ["pushed"]
        err = capsys.readouterr().err
        assert "WARNUNG" in err and "nicht-HTTPS" in err and redirect_to in err
        # Der Folge-Request ist der Redirect-GET (Location wird exakt genommen)
        assert target.requests == [{"method": "GET", "path": f"/platform/v2/clients/{CLIENT_ID}/documents"}]
    finally:
        srv.stop()
        target.stop()


def test_redirect_https_to_https_follows_normally(tmp_path, trust_any_https, capsys):
    """(b) https→https-Redirect läuft normal: Folge-Request, keine WARNUNG."""
    target = _HttpsRedirectServer(tmp_path, "https://example.invalid/never")
    srv = _HttpsRedirectServer(tmp_path, f"{target.base_url}/clients/{CLIENT_ID}/documents")
    try:
        store = _store(tmp_path)
        report = push_entries(
            store, _push_cfg(srv.base_url), TOKEN,
            log_path=tmp_path / "log.jsonl", allow_insecure=False,
        )
        assert report.exit_code == 0
        assert [i.status for i in report.items] == ["pushed"]
        assert "WARNUNG" not in capsys.readouterr().err  # https-Hop: laut
        assert target.requests == [{"method": "GET", "path": f"/platform/v2/clients/{CLIENT_ID}/documents"}]
    finally:
        srv.stop()
        target.stop()


def test_preflight_prints_all_messages(tmp_path, monkeypatch, capsys):
    """Kombinierte Preflight-Fehler werden ALLE ausgegeben (nicht nur der
    erste): client_id UND document_type UND https-Gate gleichzeitig sichtbar."""
    base = tmp_path / "base"
    arch = ArchiveStore(base / "tenants" / "k")
    d = VALID_XML.read_bytes()
    arch.store(d, _FakeValidation(), business=extract_business(d), render_view=False)
    monkeypatch.setenv("EAH_DATEV_TOKEN", TOKEN)

    def _canary(*a, **kw):
        raise AssertionError("Netz-Verbot verletzt: Preflight muss vor dem Netz abbrechen")

    monkeypatch.setattr(datevexport, "_http_request", _canary)
    (base / "tenants" / "k" / "datev.json").write_text("{}", encoding="utf-8")
    rc = main([
        "archive", "--root", str(base), "--tenant", "k", "export-datev", "--push",
        "--base-url", "http://127.0.0.1:1/platform/v2",
    ])
    out = capsys.readouterr().out
    assert rc == 2
    assert "client-id" in out
    assert "document_type" in out
    assert "kein https" in out
    assert out.count("FEHLER:") >= 3
