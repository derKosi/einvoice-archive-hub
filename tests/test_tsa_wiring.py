"""Offline-Tests: TSA-Wiring (M3b) — verify_timestamps() + CLI-Flags.

Wiederverwendet die Mini-PKI aus test_tsa_chain (M3a): Damit wird ein
echtes RFC-3161-Token gebaut und über einen Monkeypatch von
timestamping.request_timestamp in den Store-Ablauf von
`store.store(..., timestamp=True)` eingespeist — komplett ohne Netz.
Geprüft wird das Wiring: Store-Methode, CLI `archive verify --tsa`
(Flags + Env-Varianten), VDoku-Konfigurationsausgabe.
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from einvoice_archive_hub import timestamping, verfahrensdoku
from einvoice_archive_hub.cli import main as cli_main
from einvoice_archive_hub.gobd import ArchiveStore
from test_tsa_chain import MiniPKI

XML = b"<?xml version='1.0'?><invoice xmlns='urn:oasis:names:specification:ubl:schema:xsd:Invoice-2'/>"


class _FakeValidation:
    """Wie in test_core.py: Store-Tests ohne Engine-Overhead."""

    scenario = "Test-Szenario"
    spec_id = None
    valid = True
    findings = []


@pytest.fixture()
def pki() -> MiniPKI:
    return MiniPKI()


def _fake_request(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch):
    """Ersetzt den TSA-Netzwerkaufruf durch ein Mini-PKI-Token."""

    def fake_request(xml_bytes: bytes, tsa_url: str | None = None):  # noqa: ARG001
        token = pki.build_token(doc=xml_bytes)
        return timestamping.TimestampResult(
            ok=True,
            status="granted",
            gen_time=datetime.now(timezone.utc),
            serial="0x4711",
            imprint_matches=True,
            token_bytes=token,
            signature_ok=True,
            cert_subject="CN=M3A Test TSA",
        )

    monkeypatch.setattr(timestamping, "request_timestamp", fake_request)


def _archived_entry(tmp_path, pki, monkeypatch):
    """Archiviert ein Dokument mit (gepatchtem) Zeitstempel."""
    _fake_request(pki, monkeypatch)
    store = ArchiveStore(tmp_path / "arch")
    entry = store.store(
        XML, _FakeValidation(), filename="rechnung.xml",
        render_view=False, timestamp=True,
    )
    assert (tmp_path / "arch" / "timestamps").is_dir()
    return store, entry


def test_verify_timestamps_ok_with_own_root(tmp_path, pki, monkeypatch):
    store, entry = _archived_entry(tmp_path, pki, monkeypatch)
    roots = tmp_path / "root.pem"
    roots.write_bytes(pki.root_der)

    res = store.verify_timestamps(trust_roots=[str(roots)], check_revocation=False)
    assert len(res) == 1
    r = res[0]
    assert r["doc_id"] == entry.doc_id
    assert r["status"] == "ok", r.get("detail")
    assert r["signature_ok"] is True and r["imprint_ok"] is True
    assert r["chain_ok"] is True


def test_verify_timestamps_chain_failed_with_unrelated_root(tmp_path, pki, monkeypatch):
    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    other = MiniPKI(root_cn="Andere Root CA")
    roots = tmp_path / "other.pem"
    roots.write_bytes(other.root_der)

    (r,) = store.verify_timestamps(trust_roots=[str(roots)])
    assert r["status"] == "failed"
    assert r["chain_ok"] is False


def test_verify_timestamps_without_roots_chain_unknown(tmp_path, pki, monkeypatch):
    """Keine Trust-Anker: Kette wurde nicht geprüft (chain_ok=None).

    Die Aggregation ist worst-of über die ANGEFORDERTEN Prüfungen —
    Imprint+Signatur reichen hier für 'ok', aber die Kette darf sich
    niemals als geprüft ausgeben.
    """
    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    (r,) = store.verify_timestamps()
    assert r["status"] == "ok"
    assert r["chain_ok"] is None
    # Mit angestoßener Widerrufsprüfung aber ohne Anker dagegen: unbekannt.
    (r2,) = store.verify_timestamps(check_revocation=True)
    assert r2["status"] == "unbekannt"
    assert r2["revocation"] == "unbekannt"


def test_verify_timestamps_revoked(tmp_path, pki, monkeypatch):
    from test_tsa_chain import _stub_http

    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    _stub_http(monkeypatch, pki, crl=pki.build_crl(revoked_serials=[pki.tsa_cert.serial_number]))

    (r,) = store.verify_timestamps(check_revocation=True)
    assert r["status"] == "failed"
    assert r["revocation"] == "revoked"


def test_verify_timestamps_missing_token_file(tmp_path, pki, monkeypatch):
    store, entry = _archived_entry(tmp_path, pki, monkeypatch)
    (tmp_path / "arch" / "timestamps" / f"{entry.doc_id}.tsr").unlink()

    (r,) = store.verify_timestamps()
    assert r["status"] == "unbekannt"
    assert "fehlt" in r["error"]


def test_cli_verify_tsa_exit_0_ok_root(tmp_path, pki, monkeypatch, capsys):
    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    root = store.root
    roots = tmp_path / "root.pem"
    roots.write_bytes(pki.root_der)

    rc = cli_main(["archive", "--root", str(root), "verify", "--tsa",
                   "--tsa-trust-roots", str(roots)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "[TSA OK" in out and "fehlgeschlagen 0" in out or "0 fehlgeschlagen" in out


def test_cli_verify_tsa_exit_1_failed_chain(tmp_path, pki, monkeypatch, capsys):
    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    other = MiniPKI(root_cn="Fremde Root CA")
    roots = tmp_path / "other.pem"
    roots.write_bytes(other.root_der)

    rc = cli_main(["archive", "--root", str(store.root), "verify", "--tsa",
                   "--tsa-trust-roots", str(roots)])
    out = capsys.readouterr().out
    assert rc == 1
    assert "[TSA FEHLER" in out


def test_cli_verify_tsa_env_trust_roots(tmp_path, pki, monkeypatch, capsys):
    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    roots = tmp_path / "root.pem"
    roots.write_bytes(pki.root_der)
    monkeypatch.setenv("EAH_TSA_TRUST_ROOTS", str(roots))

    rc = cli_main(["archive", "--root", str(store.root), "verify", "--tsa"])
    capsys.readouterr()
    assert rc == 0


def test_cli_verify_tsa_env_revocation_revoked(tmp_path, pki, monkeypatch, capsys):
    from test_tsa_chain import _stub_http

    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    roots = tmp_path / "root.pem"
    roots.write_bytes(pki.root_der)
    monkeypatch.setenv("EAH_TSA_TRUST_ROOTS", str(roots))
    monkeypatch.setenv("EAH_TSA_CHECK_REVOCATION", "1")
    _stub_http(monkeypatch, pki, crl=pki.build_crl(revoked_serials=[pki.tsa_cert.serial_number]))

    rc = cli_main(["archive", "--root", str(store.root), "verify", "--tsa"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "Widerrufsprüfung aktiviert" in out


def test_cli_verify_tsa_no_timestamps(tmp_path, capsys):
    """Archiv ohne Zeitstempel: --tsa meldet das und bricht nicht ab."""
    store = ArchiveStore(tmp_path / "leer")
    store.store(XML, _FakeValidation(), render_view=False)

    rc = cli_main(["archive", "--root", str(store.root), "verify", "--tsa"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "keine Zeitstempel" in out


def test_vdoku_documents_tsa_config(tmp_path, pki, monkeypatch, capsys):
    """VDoku nennt Ketten-/Widerrufs-Konfiguration statt Roadmap-Verweis."""
    store, _ = _archived_entry(tmp_path, pki, monkeypatch)
    roots = tmp_path / "root.pem"
    roots.write_bytes(pki.root_der)
    monkeypatch.setenv("EAH_TSA_TRUST_ROOTS", str(roots))
    monkeypatch.setenv("EAH_TSA_CHECK_REVOCATION", "1")

    text = verfahrensdoku.generate_verfahrensdoku(store)
    assert "Trust-Anker" in text and "EAH_TSA_TRUST_ROOTS" in text
    assert "EAH_TSA_CHECK_REVOCATION" in text and "aktiviert" in text
    assert "verify --tsa" in text
    assert "bleibt Roadmap" not in text
