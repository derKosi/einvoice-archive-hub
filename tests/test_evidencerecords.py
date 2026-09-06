"""Tests für die Evidence Records (ROADMAP v0.2 + M-A-Härtung).

Offline gegen die Mini-PKI (test_tsa_chain): der ERS-Pfad patcht
timestamping.request_timestamp_for_digest mit einem echten, signierten
Token (Imprint = der v2-Imprint-Digest Root ‖ Vorgänger) — die
Verifikation läuft UNPATCHED über verify_token_for_digest, prüft also
real CMS-Signatur und Imprint.

Abgedeckt: Merkle-Konstruktion (Determinismus, Duplizierungsregel,
Ordnungssensitivität), inkrementelle Records mit Kette, --full, Nothing-new/
Empty, Verifikation gegen Live-Index, Manipulationsfälle (Record, Token,
Index, Record-Kette), CLI-Wiring-Exit-Codes sowie die M-A-Härtung:
Head-Externalisierung (--expect-head gegen Tail-Deletion), Imprint v2
(Root ‖ prev; Legacy-Kompatibilität), Parallel-Läufe unter _archive_lock
und die ehrliche Lücken-Semantik bei korrupten Alt-Records.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import Encoding

from einvoice_archive_hub import timestamping
from einvoice_archive_hub.cli import main as cli_main
from einvoice_archive_hub.evidencerecords import (
    EMPTY_ERS_HEAD,
    _ers_imprint_digest,
    build_evidence_record,
    ers_record_summary,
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
    """ERS-TSA-Aufruf offline stellen: echtes Token mit v2-Imprint-Digest.

    build_evidence_record übermittelt den Imprint-Digest selbst (v2:
    sha256(root ‖ prev)); das Fake-Token impriniert exakt diesen Digest.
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


def _record_files(store: ArchiveStore) -> list[Path]:
    return sorted((store.root / "evidencerecords").glob("ers-*.json"))


def _head_of(store: ArchiveStore) -> str:
    """Externer Vergleichswert: SHA-256 des jüngsten Record-Files."""
    return hashlib.sha256(_record_files(store)[-1].read_bytes()).hexdigest()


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


# --- M-A: Imprint v2 (Root ‖ Vorgänger) ----------------------------------------

class TestImprintV2:
    def test_new_records_stamp_root_and_prev(self, tmp_path, pki, monkeypatch):
        """Neue Records tragen imprint_version 2; der Token-Imprint liegt über
        sha256(root ‖ prev) — beide Komponenten sind damit token-gebunden."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        r1 = build_evidence_record(store)
        rec1 = json.loads(Path(r1.record_path).read_text())
        assert rec1["imprint_version"] == 2

        # Genesis-Fall: erster Record ohne Vorgänger → 32 Null-Bytes als prev
        expected1 = hashlib.sha256(
            bytes.fromhex(rec1["merkle_root"]) + b"\x00" * 32
        ).digest()
        v = verify_evidence_records(store, trust_roots=[pki.root_cert.public_bytes(Encoding.PEM)])
        assert v.results[0].ok
        assert v.results[0].detail["tsa"]["hash_match"] is True
        # Der Imprint-Abgleich läuft real (unpatched) — zusätzlich der
        # direkte Gegenbeweis: Ein Token über root ALONE würde v2 nicht matchen.
        token_over_root = pki.build_token(imprint=bytes.fromhex(rec1["merkle_root"]))
        tv = timestamping.verify_token_for_digest(token_over_root, expected1)
        assert tv.hash_match is False

        store.store(XML + b"<!--x-->", _FakeValidation(), filename="x.xml", render_view=False)
        r2 = build_evidence_record(store)
        rec2 = json.loads(Path(r2.record_path).read_text())
        expected2 = hashlib.sha256(
            bytes.fromhex(rec2["merkle_root"]) + bytes.fromhex(rec2["prev_ers_sha256"])
        ).digest()
        real_token_imprint = timestamping.verify_token_for_digest(
            (store.root / rec2["tsa_token"]).read_bytes(), expected2
        )
        assert real_token_imprint.hash_match is True

    def test_prev_tampering_breaks_chain_and_imprint(self, tmp_path, pki, monkeypatch):
        """Manipulation am Vorgänger-Hash fällt DOPPELT auf: Kette UND Imprint."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        build_evidence_record(store)
        store.store(XML + b"<!--x-->", _FakeValidation(), filename="x.xml", render_view=False)
        build_evidence_record(store)
        rec2_path = _record_files(store)[1]
        rec2 = json.loads(rec2_path.read_text())
        rec2["prev_ers_sha256"] = "b" * 64
        rec2_path.write_text(json.dumps(rec2))

        report = verify_evidence_records(store)
        v2 = report.results[1]
        assert v2.status == "failed"
        assert any("Kette" in e for e in v2.errors)
        assert any("Token-Imprint" in e for e in v2.errors)
        assert v2.detail["tsa"]["hash_match"] is False

    def test_root_tampering_breaks_rebuild_and_imprint(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec_path = _record_files(store)[0]
        rec = json.loads(rec_path.read_text())
        rec["merkle_root"] = "c" * 64
        rec_path.write_text(json.dumps(rec))

        report = verify_evidence_records(store)
        v = report.results[0]
        assert v.status == "failed"
        assert any("Merkle-Root" in e for e in v.errors)
        assert v.detail["tsa"]["hash_match"] is False

    def test_legacy_record_verifies_with_label(self, tmp_path, pki, monkeypatch):
        """Bestands-Record (Imprint nur Root, ohne imprint_version) verifiziert
        weiter und wird als 'legacy-imprint' gekennzeichnet."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec_path = _record_files(store)[0]
        rec = json.loads(rec_path.read_text())
        gen_time = datetime.fromisoformat(rec["tsa"]["gen_time"])
        # In einen Bestands-Record umschreiben: Token NUR über den Root,
        # imprint_version-Feld entfernen (era vor M-A).
        legacy_token = pki.build_token(imprint=bytes.fromhex(rec["merkle_root"]), gen_time=gen_time)
        (store.root / rec["tsa_token"]).write_bytes(legacy_token)
        del rec["imprint_version"]
        rec_path.write_text(json.dumps(rec))

        report = verify_evidence_records(store, trust_roots=[pki.root_cert.public_bytes(Encoding.PEM)])
        v = report.results[0]
        assert v.ok
        assert v.detail["imprint"] == "legacy-imprint"
        assert v.detail["tsa"]["hash_match"] is True

    def test_forged_legacy_label_on_v2_record_fails(self, tmp_path, pki, monkeypatch):
        """Ein v2-Record, der sich als legacy ausgibt (Feld entfernt), failt:
        die Prüfung rechnet dann die v1-Basis (nur Root) — der echte Token
        impriniert aber root ‖ prev."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec_path = _record_files(store)[0]
        rec = json.loads(rec_path.read_text())
        del rec["imprint_version"]
        rec_path.write_text(json.dumps(rec))

        report = verify_evidence_records(store)
        v = report.results[0]
        assert v.status == "failed"
        assert v.detail["imprint"] == "legacy-imprint"
        assert v.detail["tsa"]["hash_match"] is False

    def test_unknown_imprint_version_fails_closed(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec_path = _record_files(store)[0]
        rec = json.loads(rec_path.read_text())
        rec["imprint_version"] = 99
        rec_path.write_text(json.dumps(rec))

        report = verify_evidence_records(store)
        v = report.results[0]
        assert v.status == "failed"
        assert any("imprint_version" in e for e in v.errors)

    def test_odd_length_root_fails_closed_with_clear_error(self, tmp_path, pki, monkeypatch):
        """FIX: 63-Hex-Root → klarer fail-closed-Fehler an der Imprint-Basis
        (unabhängig vom Rebuild-Check), kein stiller Verzicht auf den Abgleich."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec_path = _record_files(store)[0]
        rec = json.loads(rec_path.read_text())
        rec["merkle_root"] = "c" * 63
        rec_path.write_text(json.dumps(rec))

        report = verify_evidence_records(store)
        v = report.results[0]
        assert v.status == "failed"
        assert any("Imprint-Basis unbrauchbar" in e and "merkle_root" in e for e in v.errors)

    def test_wrong_length_prev_fails_closed_with_clear_error(self, tmp_path, pki, monkeypatch):
        """FIX: prev_ers_sha256 mit falscher Länge (62 Hex = 31 Bytes) →
        fail-closed an der Imprint-Basis statt still ein kurzes prev einzubacken."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec_path = _record_files(store)[0]
        rec = json.loads(rec_path.read_text())
        rec["prev_ers_sha256"] = "b" * 62
        rec_path.write_text(json.dumps(rec))

        report = verify_evidence_records(store)
        v = report.results[0]
        assert v.status == "failed"
        assert any("Imprint-Basis unbrauchbar" in e and "prev_ers_sha256" in e for e in v.errors)

    def test_ers_imprint_digest_rejects_wrong_lengths(self):
        """Unit: Längen-Gate direkt an der Imprint-Basis (fail-closed)."""
        with pytest.raises(ValueError, match="merkle_root"):
            _ers_imprint_digest(b"x" * 31, None)
        with pytest.raises(ValueError, match="prev_ers_sha256"):
            _ers_imprint_digest(b"x" * 32, "zz")  # gar kein Hex
        with pytest.raises(ValueError, match="prev_ers_sha256"):
            _ers_imprint_digest(b"x" * 32, "a" * 62)  # 31 Bytes statt 32
        assert len(_ers_imprint_digest(b"x" * 32, None)) == 32  # Genesis unverändert ok


# --- M-A: Head-Externalisierung --------------------------------------------------

class TestHeadExternalization:
    def test_report_carries_head_and_counts(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        assert build_evidence_record(store).ok

        report = verify_evidence_records(store)
        assert report.head_sha256 == _head_of(store)
        assert (report.readable, report.unreadable) == (1, 0)
        assert report.ok

        empty = ArchiveStore(tmp_path / "leer")
        empty_report = verify_evidence_records(empty)
        assert empty_report.head_sha256 is None and empty_report.results == []

    def test_expect_head_detects_tail_deletion(self, tmp_path, pki, monkeypatch):
        """Löschen des jüngsten Records ist intern unsichtbar — nur der externe
        Vergleichswert (--expect-head) deckt es auf (Exit 1)."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        _run(["archive", "--root", str(store.root), "ers"])
        head = _head_of(store)

        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers", "--expect-head", head])
        assert rc == 0 and "ERS-Head stimmt mit --expect-head überein" in out

        # Tail-Deletion: das jüngste (einzige) Record-File löschen
        for f in _record_files(store):
            f.unlink()
        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers", "--expect-head", head])
        assert rc == 1 and "NICHT mit --expect-head" in out and head in out

    def test_expect_head_empty_head_semantics(self, tmp_path, pki, monkeypatch):
        """Leer-Head 64×'0': leeres Archiv + Leer-Head = Exit 0; Records
        vorhanden + Leer-Head = Abweichung (Exit 1)."""
        _fake_ers_request(pki, monkeypatch)
        rc, out = _run(
            ["archive", "--root", str(tmp_path / "leer"), "verify", "--ers",
             "--expect-head", EMPTY_ERS_HEAD]
        )
        assert rc == 0 and "Leer-Head" in out

        store = _store_with_entries(tmp_path, 1)
        assert build_evidence_record(store).ok
        rc, out = _run(
            ["archive", "--root", str(store.root), "verify", "--ers",
             "--expect-head", EMPTY_ERS_HEAD]
        )
        assert rc == 1 and "NICHT mit --expect-head" in out

    def test_expect_head_invalid_format_exit_2(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        rc, out = _run(
            ["archive", "--root", str(store.root), "verify", "--ers", "--expect-head", "xyz"]
        )
        assert rc == 2 and "SHA-256-Hexwert" in out

    def test_verify_always_prints_head(self, tmp_path, pki, monkeypatch):
        """Der Head wird auch ohne --expect-head und auch ohne Records immer
        ausgegeben (mit Hinweis auf die externe Ablage)."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
        assert rc == 0 and "ERS-Head:" in out and _head_of(store) in out
        assert "extern ablegen" in out

        rc, out = _run(["archive", "--root", str(tmp_path / "leer"), "verify", "--ers"])
        assert rc == 0 and EMPTY_ERS_HEAD in out and "extern ablegen" in out

    def test_unreadable_head_is_clean_failure(self, tmp_path, pki, monkeypatch):
        """FIX: Head-File unlesbar (chmod 000) → sauberer fail-closed-Verify
        (Exit 1, klare Meldung), kein Traceback und kein verfälschter Leer-Head."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        head_file = _record_files(store)[-1]
        head_file.chmod(0o000)
        try:
            rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
            assert rc == 1
            assert "ERS-Head: NICHT LESBAR" in out and "nicht lesbar" in out
            assert "Traceback" not in out
            assert "Leer-Head" not in out

            # Auch mit --expect-head ist kein Vergleich führbar → fail-closed (Exit 1)
            rc, out = _run([
                "archive", "--root", str(store.root), "verify", "--ers",
                "--expect-head", EMPTY_ERS_HEAD,
            ])
            assert rc == 1 and "--expect-head" in out
        finally:
            head_file.chmod(0o644)


# --- M-A: Parallel-Läufe -----------------------------------------------------------

class TestParallelBuild:
    def test_parallel_runs_share_lock_no_seq_collision(self, tmp_path, pki, monkeypatch):
        """Zwei gleichzeitige ers-Läufe: _archive_lock serialisiert — kein
        Seq-Konflikt, kein os.replace-Überschreiben, konsistenter Endzustand."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 5)

        results: list = []
        errors: list = []
        barrier = threading.Barrier(2)

        def worker():
            try:
                barrier.wait()
                results.append(build_evidence_record(store))
            except Exception as exc:  # noqa: BLE001 — Fehler werden assertiert
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
        # Genau ein Lauf erzeugt den Record, der andere sieht nothing_new —
        # niemals zwei Records mit gleicher Seq (Überschreiben).
        ok_runs = [r for r in results if r.ok]
        nothing_new = [r for r in results if r.status == "nothing_new"]
        assert len(ok_runs) == 1 and len(nothing_new) == 1
        assert len(_record_files(store)) == 1

        report = verify_evidence_records(store)
        assert report.ok and (report.readable, report.unreadable) == (1, 0)
        rec = json.loads(_record_files(store)[0].read_text())
        assert rec["covers"] == {"start_index": 0, "end_index": 4, "count": 5}

    def test_sequential_after_parallel_covers_rest(self, tmp_path, pki, monkeypatch):
        """Nach dem parallelisierten Lauf deckt ein weiterer Record die neuen
        Einträge lückenlos ab (Start hinter dem bereits Gedeckten)."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 3)
        assert build_evidence_record(store).ok
        store.store(XML + b"<!--n-->", _FakeValidation(), filename="n.xml", render_view=False)
        r = build_evidence_record(store)
        assert r.ok and r.covers == (3, 3)
        report = verify_evidence_records(store)
        assert report.ok


# --- M-A: Lücken-Semantik --------------------------------------------------------

class TestGapSemantics:
    def test_unreadable_tail_record_is_gap_not_fail_open(self, tmp_path, pki, monkeypatch):
        """Korrupter JÜNGSTER Record: sein (unbekanntes) Cover zählt nicht mehr
        still mit — der neue Record beginnt an der kleinsten nicht nachweisbar
        gedeckten Position (hier 0) und deckt die Lücke komplett."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 3)
        r1 = build_evidence_record(store)
        assert r1.ok and r1.covers == (0, 2)

        Path(r1.record_path).write_text("{kaputt")  # Record 1 unlesbar machen
        store.store(XML + b"<!--3-->", _FakeValidation(), filename="r3.xml", render_view=False)
        store.store(XML + b"<!--4-->", _FakeValidation(), filename="r4.xml", render_view=False)

        r2 = build_evidence_record(store)
        assert r2.ok
        assert r2.covers == (0, 4)  # ehrlich: Abdeckung ab 0, NICHT ab 3
        assert r2.note and "unlesbar" in r2.note

        report = verify_evidence_records(store)
        assert (report.readable, report.unreadable) == (1, 1)
        assert report.results[0].status == "failed" and "nicht lesbar" in report.results[0].errors[0]
        # Tamper-Evidenz: Der korruptierte Record-1 hat andere Bytes als bei
        # Record-2-Erzeugung → dessen Kette bricht zu Recht (niemals fail-open).
        assert report.results[1].status == "failed" and any("Kette" in e for e in report.results[1].errors)

    def test_reconstructed_middle_interval_from_neighbours(self, tmp_path, pki, monkeypatch):
        """Unlesbarer Record MIT lesbarem Vorgänger und Nachfolger: Intervall
        aus der Kette rekonstruierbar (pred_end+1 … succ_start-1) → zählt als
        gedeckt, der nächste Record beginnt dahinter."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 3)
        assert build_evidence_record(store).ok            # r1: 0..2
        for i in range(3, 5):
            store.store(XML + f"<!--{i}-->".encode(), _FakeValidation(), filename=f"r{i}.xml", render_view=False)
        assert build_evidence_record(store).ok            # r2: 3..4
        for i in range(5, 7):
            store.store(XML + f"<!--{i}-->".encode(), _FakeValidation(), filename=f"r{i}.xml", render_view=False)
        assert build_evidence_record(store).ok            # r3: 5..6

        rec2_path = _record_files(store)[1]
        rec2_path.write_text("{kaputt")                    # r2 unlesbar machen
        store.store(XML + b"<!--7-->", _FakeValidation(), filename="r7.xml", render_view=False)

        r4 = build_evidence_record(store)
        assert r4.ok
        assert r4.covers == (7, 7)  # r2-Intervall [3..4] rekonstruiert → keine Lücke
        report = verify_evidence_records(store)
        assert (report.readable, report.unreadable) == (3, 1)  # r2 unlesbar, r3/r4 lesbar
        # Tamper-Evidenz: r3's Kette bricht, weil r2's Bytes nach der
        # Korruption nicht mehr zum Vorgänger-Hash passen.
        assert report.results[2].status == "failed" and any("Kette" in e for e in report.results[2].errors)

    def test_unreadable_first_record_starts_at_zero(self, tmp_path, pki, monkeypatch):
        """Erster Record unlesbar: struktureller Start 0 ist bekannt, Ende über
        den Nachfolger rekonstruierbar → zählt als gedeckt."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        assert build_evidence_record(store).ok            # r1: 0..1
        store.store(XML + b"<!--2-->", _FakeValidation(), filename="r2.xml", render_view=False)
        assert build_evidence_record(store).ok            # r2: 2..2
        store.store(XML + b"<!--3-->", _FakeValidation(), filename="r3.xml", render_view=False)

        _record_files(store)[0].write_text("nope")         # r1 unlesbar
        r3 = build_evidence_record(store)
        assert r3.ok
        assert r3.covers == (3, 3)  # r1 [0..1] via Nachfolger r2 (start 2) rekonstruiert
        summary = ers_record_summary(store)
        assert (summary["readable"], summary["unreadable"], summary["record_count"]) == (2, 1, 3)

    def test_verify_reports_readable_and_unreadable(self, tmp_path, pki, monkeypatch):
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        _run(["archive", "--root", str(store.root), "ers"])
        _record_files(store)[0].write_text("kaputt")
        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
        assert rc == 1
        # Ohne Nachfolger ist das Intervall nicht rekonstruierbar → LÜCKE
        # (Token-Existenz allein reicht nicht, siehe Lücken-Semantik).
        assert "ERS-Records: 0 lesbar, 1 unlesbar" in out
        assert "1 davon gilt als LÜCKE" in out
        assert "deckt die Lücke neu" in out
        assert "ERS-Quote: 0/1 OK" in out

    def test_reconstructed_cover_requires_existing_token(self, tmp_path, pki, monkeypatch):
        """FIX (a): korruptes JSON + VORHANDENER .tsr → das rekonstruierte
        Intervall gilt als gedeckt (nächster Record beginnt dahinter); verify
        flaggt den unlesbaren Record weiterhin als FEHLER (gedeckt-aber-flagged)."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 2)
        assert build_evidence_record(store).covers == (0, 1)      # r1: 0..1
        for i in range(2, 4):
            store.store(XML + f"<!--{i}-->".encode(), _FakeValidation(), filename=f"r{i}.xml", render_view=False)
        assert build_evidence_record(store).covers == (2, 3)      # r2: 2..3
        for i in range(4, 6):
            store.store(XML + f"<!--{i}-->".encode(), _FakeValidation(), filename=f"r{i}.xml", render_view=False)
        assert build_evidence_record(store).covers == (4, 5)      # r3: 4..5

        rec2_path = _record_files(store)[1]
        rec2_path.write_text("{kaputt")  # r2 korrupt, Token bleibt liegen
        store.store(XML + b"<!--6-->", _FakeValidation(), filename="r6.xml", render_view=False)

        r4 = build_evidence_record(store)
        assert r4.ok and r4.covers == (6, 6)  # r2-Intervall [2..3] rekonstruiert + Token vorhanden
        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
        assert rc == 1  # unlesbarer Record bleibt FEHLER
        assert "1 unlesbar" in out and "gedeckt-aber-flagged" in out

    def test_missing_token_makes_gap_not_nothing_new(self, tmp_path, pki, monkeypatch):
        """FIX (b): korruptes JSON + GELÖSCHTER .tsr → dauerhaft 'gedeckt' ist
        unmöglich: der nächste Lauf (ohne neue Belege!) erzeugt einen NEUEN
        Record mit Überdeckung statt nothing_new; die Lücke ist danach weg."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 3)
        r1 = build_evidence_record(store)
        assert r1.ok and r1.covers == (0, 2)

        Path(r1.record_path).write_text("{kaputt")
        (store.root / "evidencerecords" / "ers-000001.tsr").unlink()  # Beweisstück weg

        r2 = build_evidence_record(store)  # KEINE neuen Belege im Archiv
        assert r2.status == "ok"  # nicht nothing_new — die Lücke wird neu gedeckt
        assert r2.covers == (0, 2)
        assert r2.note and "Token" in r2.note
        assert len(_record_files(store)) == 2

        # Danach ist alles (wieder) belegt — kein Dauernichts-Neu:
        assert build_evidence_record(store).status == "nothing_new"
        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
        assert "1 davon gilt als LÜCKE" in out  # der Befund bleibt ehrlich ausgewiesen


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
        report = verify_evidence_records(store, trust_roots=roots)
        assert len(report.results) == 1 and report.results[0].ok
        tsa_detail = report.results[0].detail["tsa"]
        assert tsa_detail["signature_ok"] is True and tsa_detail["hash_match"] is True
        assert tsa_detail["chain_ok"] is True

    def test_tampered_record_fails_position_check(self, tmp_path, pki, monkeypatch):
        store = self._prepared(tmp_path, pki, monkeypatch)
        rec = next((tmp_path / "arch" / "evidencerecords").glob("ers-*.json"))
        data = json.loads(rec.read_text())
        data["entries"][1]["sha256"] = "f" * 64  # Manipulation im Record
        rec.write_text(json.dumps(data))
        report = verify_evidence_records(store)
        assert report.results[0].status == "failed" and any("passt nicht" in e for e in report.results[0].errors)

    def test_tampered_index_fails_against_record(self, tmp_path, pki, monkeypatch):
        """Index-Manipulation zwischen Record und Prüfung wird sichtbar."""
        store = self._prepared(tmp_path, pki, monkeypatch)
        index = tmp_path / "arch" / "index.jsonl"
        lines = index.read_text().splitlines()
        first = json.loads(lines[0])
        first["sha256"] = "e" * 64  # Beleg-Hash im Index vertauscht
        lines[0] = json.dumps(first)
        index.write_text("\n".join(lines) + "\n")
        report = verify_evidence_records(store)
        assert report.results[0].status == "failed" and any("Index-Position" in e for e in report.results[0].errors)

    def test_missing_token_fails(self, tmp_path, pki, monkeypatch):
        store = self._prepared(tmp_path, pki, monkeypatch)
        (tmp_path / "arch" / "evidencerecords" / "ers-000001.tsr").unlink()
        report = verify_evidence_records(store)
        assert report.results[0].status == "failed" and any("Token fehlt" in e for e in report.results[0].errors)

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
        report = verify_evidence_records(store)
        assert [v.status for v in report.results] == ["ok", "failed"]
        assert any("Kette" in e for e in report.results[1].errors)

    def test_tampered_tsa_metadata_fails_against_token(self, tmp_path, pki, monkeypatch):
        """tsa-Block ist token-gebunden: serial/gen_time-Manipulation fällt auf."""
        _fake_ers_request(pki, monkeypatch)
        store = _store_with_entries(tmp_path, 1)
        build_evidence_record(store)
        rec = next((tmp_path / "arch" / "evidencerecords").glob("ers-*.json"))
        data = json.loads(rec.read_text())
        data["tsa"]["serial"] = "0xdead"
        rec.write_text(json.dumps(data))
        report = verify_evidence_records(store)
        assert report.results[0].status == "failed" and any("serial" in e for e in report.results[0].errors)

    def test_no_records_is_clean_no_op(self, tmp_path):
        store = ArchiveStore(tmp_path / "arch")
        report = verify_evidence_records(store)
        assert report.results == [] and report.head_sha256 is None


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
        assert "ERS-Head:" in out and _head_of(store) in out  # Head sofort extern ablegen

        rc, out = _run(["archive", "--root", str(store.root), "verify", "--ers"])
        assert rc == 0 and "ERS-Quote: 1/1 OK" in out
        assert "imprint-v2" in out  # Imprint-Kennzeichnung je Record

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
