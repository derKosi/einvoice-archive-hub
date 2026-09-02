"""Tests für die Evidence Records (ROADMAP v0.2: TR-ESOR/ARS-Anlehnung).

Offline gegen die Mini-PKI (test_tsa_chain): der ERS-Pfad patcht
timestamping.request_timestamp_for_digest mit einem echten, signierten
Token (Imprint = Merkle-Root) — die Verifikation läuft UNPATCHED über
verify_token_for_digest, prüft also real CMS-Signatur und Imprint.

Abgedeckt: Merkle-Konstruktion (Determinismus, Duplizierungsregel,
Ordnungssensitivität), inkrementelle Records mit Kette, --full, Nothing-new/
Empty, Verifikation gegen Live-Index, Manipulationsfälle (Record, Token,
Index, Record-Kette) und die CLI-Wiring-Exit-Codes.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from einvoice_archive_hub import timestamping
from einvoice_archive_hub.cli import main as cli_main
from einvoice_archive_hub.evidencerecords import (
    build_evidence_record,
    leaf_hash,
    merkle_root,
    node_hash,
    verify_evidence_records,
)
from einvoice_archive_hub.gobd import ArchiveStore
from test_tsa_chain import MiniPKI

XML = b"<?xml version='1.0'?><invoice xmlns='urn:oasis:names:specification:ubl:schema:xsd:Invoice-2'/>"


class _FakeValidation:
    scenario = "ERS-Szenario"
    spec_id = None
    valid = True
    findings = []


@pytest.fixture()
def pki() -> MiniPKI:
    return MiniPKI()


def _fake_ers_request(pki: MiniPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    """ERS-TSA-Aufruf offline stellen: echtes Token mit Root-Imprint.

    serial/gen_time müssen EXAKT dem Token entsprechen (der Record bindet
    seine tsa-Metadaten an den Token) — eine echte TSA liefert die Werte
    ohnehin aus demselben Token.
    """

    def fake_request_for_digest(digest: bytes, tsa_url: str | None = None):  # noqa: ARG001
        gen = datetime.now(timezone.utc)
        token = pki.build_token(imprint=digest, gen_time=gen)
        return timestamping.TimestampResult(
            ok=True, status="granted", gen_time=gen, serial=hex(4711),
            imprint_matches=True, token_bytes=token, signature_ok=True,
            cert_subject="CN=M3A Test TSA",
        )

    monkeypatch.setattr(timestamping, "request_timestamp_for_digest", fake_request_for_digest)


def _store_with_entries(tmp_path, count: int) -> ArchiveStore:
    store = ArchiveStore(tmp_path / "arch")
    for i in range(count):
        store.store(
            XML + f"<!--{i}-->".encode(),
            _FakeValidation(), filename=f"r{i}.xml", render_view=False,
        )
    return store


# --- Merkle-Konstruktion ------------------------------------------------------

class TestMerkle:
    def test_single_leaf_root_is_leaf_hash(self):
        leaves = [leaf_hash("a" * 64)]
        assert merkle_root(leaves) == leaves[0]

    def test_two_leaves_pair_node(self):
        l0, l1 = leaf_hash("a" * 64), leaf_hash("b" * 64)
        assert merkle_root([l0, l1]) == node_hash(l0, l1)

    def test_odd_leaf_is_duplicated(self):
        """Drei Blätter: Restknoten dupliziert (RFC-6962-Stil), dokumentiert."""
        l0, l1, l2 = (leaf_hash(c * 64) for c in "abc")
        expected = node_hash(node_hash(l0, l1), node_hash(l2, l2))
        assert merkle_root([l0, l1, l2]) == expected

    def test_order_sensitive(self):
        leaves = [leaf_hash(c * 64) for c in "ab"]
        assert merkle_root(leaves) != merkle_root(leaves[::-1])

    def test_empty_tree_rejected(self):
        with pytest.raises(ValueError):
            merkle_root([])


# --- Record-Erzeugung ---------------------------------------------------------

class TestBuildEvidenceRecord:
    def test_incremental_records_cover_new_entries_only(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)

        r1 = build_evidence_record(store)
        assert r1.ok and r1.covers == (0, 1)

        store.store(XML + b"<!--neu-->", _FakeValidation(), filename="r2.xml", render_view=False)
        r2 = build_evidence_record(store)
        assert r2.ok and r2.covers == (2, 2)

        # Record-Kette: Record 2 verweist auf sha256 von Record 1
        rec1 = Path(r1.record_path)
        rec2 = json.loads(Path(r2.record_path).read_text())
        assert rec2["prev_ers_sha256"] == hashlib.sha256(rec1.read_bytes()).hexdigest()

    def test_full_covers_everything(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 3)
        build_evidence_record(store)
        r = build_evidence_record(store, full=True)
        assert r.ok and r.covers == (0, 2)

    def test_nothing_new_and_empty(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        assert build_evidence_record(store).ok
        again = build_evidence_record(store)
        assert again.status == "nothing_new"

        empty = ArchiveStore(tmp_path / "leer")
        assert build_evidence_record(empty).status == "empty"

    def test_tsa_failure_is_explicit_not_silent(self, tmp_path, monkeypatch):
        def failing(digest: bytes, tsa_url: str | None = None):  # noqa: ARG001
            return timestamping.TimestampResult(ok=False, error="TSA nicht erreichbar")

        monkeypatch.setattr(timestamping, "request_timestamp_for_digest", failing)
        store = _store_with_entries(tmp_path, 1)
        res = build_evidence_record(store)
        assert res.status == "tsa_failed" and "TSA" in res.error
        assert not list((tmp_path / "arch" / "evidencerecords").glob("ers-*.json"))


# --- Verifikation ---------------------------------------------------------------

class TestVerifyEvidenceRecords:
    def _prepared(self, tmp_path, pki, monkeypatch, count: int = 3):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, count)
        assert build_evidence_record(store).ok
        return store

    def test_valid_record_verifies_with_chain(self, tmp_path, pki, monkeypatch):
        store = self._prepared(tmp_path, pki, monkeypatch)
        roots = [pki.root_cert.public_bytes(Encoding.PEM)]
        results = verify_evidence_records(store, trust_roots=roots)
        assert len(results) == 1 and results[0].ok
        tsa_detail = results[0].detail["tsa"]
        assert tsa_detail["signature_ok"] is True and tsa_detail["hash_match"] is True
        assert tsa_detail["chain_ok"] is True

    def test_tampered_record_fails_position_check(self, tmp_path, pki, monkeypatch):
        store = self._prepared(tmp_path, pki, monkeypatch)
        rec = next((tmp_path / "arch" / "evidencerecords").glob("ers-*.json"))
        data = json.loads(rec.read_text())
        data["entries"][1]["sha256"] = "f" * 64  # Manipulation im Record
        rec.write_text(json.dumps(data))
        results = verify_evidence_records(store)
        assert results[0].status == "failed" and any("passt nicht" in e for e in results[0].errors)

    def test_tampered_index_fails_against_record(self, tmp_path, pki, monkeypatch):
        """Index-Manipulation zwischen Record und Prüfung wird sichtbar."""
        store = self._prepared(tmp_path, pki, monkeypatch)
        index = tmp_path / "arch" / "index.jsonl"
        lines = index.read_text().splitlines()
        first = json.loads(lines[0])
        first["sha256"] = "e" * 64  # Beleg-Hash im Index vertauscht
        lines[0] = json.dumps(first)
        index.write_text("\n".join(lines) + "\n")
        results = verify_evidence_records(store)
        assert results[0].status == "failed" and any("Index-Position" in e for e in results[0].errors)

    def test_missing_token_fails(self, tmp_path, pki, monkeypatch):
        store = self._prepared(tmp_path, pki, monkeypatch)
        (tmp_path / "arch" / "evidencerecords" / "ers-000001.tsr").unlink()
        results = verify_evidence_records(store)
        assert results[0].status == "failed" and any("Token fehlt" in e for e in results[0].errors)

    def test_broken_record_chain_detected(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        store.store(XML + b"<!--x-->", _FakeValidation(), filename="r1.xml", render_view=False)
        build_evidence_record(store)
        # Record 1 manipulieren → Record 2's prev_ers_sha256 passt nicht mehr.
        # Die Schutzzusage ist bewusst: Record 1 selbst bleibt inhaltlich
        # token-gebunden ok (entries/root/tsa), die Manipulation wird über
        # die GEBROCHENE KETTE sichtbar — das ist das Beweismodell.
        rec1 = next((tmp_path / "arch" / "evidencerecords").glob("ers-000001.json"))
        data = json.loads(rec1.read_text())
        data["created"] = "2000-01-01T00:00:00Z"
        rec1.write_text(json.dumps(data))
        results = verify_evidence_records(store)
        assert [v.status for v in results] == ["ok", "failed"]
        assert any("Kette" in e for e in results[1].errors)

    def test_tampered_tsa_metadata_fails_against_token(self, tmp_path, pki, monkeypatch):
        """tsa-Block ist token-gebunden: serial/gen_time-Manipulation fällt auf."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec = next((tmp_path / "arch" / "evidencerecords").glob("ers-*.json"))
        data = json.loads(rec.read_text())
        data["tsa"]["serial"] = "0xdead"
        rec.write_text(json.dumps(data))
        results = verify_evidence_records(store)
        assert results[0].status == "failed" and any("serial" in e for e in results[0].errors)

    def test_no_records_is_clean_no_op(self, tmp_path):
        store = ArchiveStore(tmp_path / "arch")
        assert verify_evidence_records(store) == []


# --- CLI-Wiring -----------------------------------------------------------------

def _run(argv) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = cli_main(argv)
    return rc, buf.getvalue()


class TestCliEvidenceRecords:
    def test_ers_and_verify_ers_ok(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        rc, out = _run(["archive", "--root", str(store.root), "ers"])
        assert rc == 0 and "ERS Record geschrieben" in out

        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
        assert rc == 0 and "ERS-Quote: 1/1 OK" in out

    def test_verify_ers_without_records_is_informational(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        _store_with_entries(tmp_path, 1)
        rc, out = _run(["archive", "--root", str(tmp_path / "arch"), "verify", "--ers"])
        assert rc == 0 and "keine Evidence Records" in out

    def test_verify_ers_fails_on_tamper(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        _run(["archive", "--root", str(store.root), "ers"])
        rec = next((tmp_path / "arch" / "evidencerecords").glob("ers-*.json"))
        rec.write_text("kaputt")
        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
        assert rc == 1 and "ERS-Quote: 0/1" in out

    def test_ers_empty_archive_exit_0(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        rc, out = _run(["archive", "--root", str(tmp_path / "leer"), "ers"])
        assert rc == 0 and "nichts zu belegen" in out
