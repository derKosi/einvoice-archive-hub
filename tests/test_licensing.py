"""Tests für die Lizenzprüfung (ROADMAP v1.0: Lizenzschlüssel).

Geprüft wird der volle Weg: Signatur-Roundtrip (Ed25519), Manipulations-
und Formatabweisung, Ablauf-Semantik (nicht-brickend), Mandanten-Limit
über die echte CLI (eah.main — inkl. Env/Flag-Auflösung) sowie die
Serve-Integration (/healthz-Feld, UI-Badge).

Die Tests signieren mit eigenen Keypairs (tests/licensing_testkit.py) und
ersetzen den eingebetteten Public Key per monkeypatch — kein geheimer
Schlüssel im Repo. Ein einziges Artefakt
(tests/fixtures/sample-license-expired.txt) ist mit dem REALEN Signing-Key
signiert und bewusst ABGELAUFEN: es beweist den echten Signier-/Verifikations-
pfad, verleiht aber praktisch keine Rechte.
"""
from __future__ import annotations

import contextlib
import io
import json
import threading
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from einvoice_archive_hub import licensing
from einvoice_archive_hub.cli import _claim_new_tenant_dir, _tenant_license_gate, main
from einvoice_archive_hub.licensing import (
    EVALUATION_MAX_TENANTS,
    LicenseError,
    check_new_tenant_allowed,
    check_new_tenant_claimed,
    count_tenants,
    find_license,
    verify_license_bytes,
)
from licensing_testkit import gen_keypair, make_license_text, use_test_key

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"
VALID_XML = DATA / "01.01a-INVOICE_ubl.xml"


# --- Test-Signatur-Infrastruktur -------------------------------------------

@pytest.fixture()
def keypair():
    """Frisches Ed25519-Keypair je Test (keine geteilten Secrets)."""
    return gen_keypair()


@pytest.fixture()
def with_test_key(monkeypatch, keypair):
    """Verifiziert im gesamten Test gegen das Test-Keypair statt den Embedded Key."""
    priv, pub_pem = keypair
    use_test_key(monkeypatch, pub_pem)
    return priv


# --- Kern: Signatur / Format / Felder --------------------------------------

class TestVerifyLicenseBytes:
    def test_roundtrip_fields(self, with_test_key):
        lic = verify_license_bytes(make_license_text(with_test_key).encode("utf-8"))
        assert lic.license_id == "EAH-TEST0001"
        assert lic.licensee == "Testkunde GmbH"
        assert lic.tier == "standard"
        assert lic.expires_at is None
        assert lic.max_tenants == 3
        assert lic.status == "ok"

    def test_tampered_payload_rejected(self, with_test_key):
        text = make_license_text(with_test_key, licensee="Ehrlich AG")
        # Ein Byte im Payload-Teil drehen (erstes Zeichen des Base64 tauschen)
        body = text.split("\n")[1]
        payload, sig = body.split(".")
        flipped = ("A" if payload[0] != "A" else "B") + payload[1:]
        with pytest.raises(LicenseError):
            verify_license_bytes(f"-----BEGIN EAH LICENSE-----\n{flipped}.{sig}\n-----END EAH LICENSE-----\n".encode())

    def test_signature_from_foreign_key_rejected(self, keypair):
        _, pub_pem = keypair
        other = Ed25519PrivateKey.generate()
        text = make_license_text(other)  # mit fremdem Key signiert
        with pytest.raises(LicenseError):
            verify_license_bytes(text.encode("utf-8"), public_key_pem=pub_pem)

    def test_wrong_product_rejected(self, with_test_key):
        with pytest.raises(LicenseError):
            verify_license_bytes(make_license_text(with_test_key, product="anderes-produkt").encode("utf-8"))

    def test_missing_licensee_rejected(self, with_test_key):
        payload = make_license_text(with_test_key, licensee="")
        with pytest.raises(LicenseError):
            verify_license_bytes(payload.encode("utf-8"))

    def test_max_tenants_must_be_int_or_null(self, with_test_key):
        with pytest.raises(LicenseError):
            verify_license_bytes(make_license_text(with_test_key, max_tenants="3").encode("utf-8"))

    def test_max_tenants_bool_rejected(self, with_test_key):
        """bool ist int-Subklasse — True würde still als Limit 1 zählen; klarer Fehler."""
        with pytest.raises(LicenseError) as exc:
            verify_license_bytes(make_license_text(with_test_key, max_tenants=True).encode("utf-8"))
        assert "nicht-negative Ganzzahl" in str(exc.value)

    def test_max_tenants_negative_rejected(self, with_test_key):
        with pytest.raises(LicenseError) as exc:
            verify_license_bytes(make_license_text(with_test_key, max_tenants=-2).encode("utf-8"))
        assert "nicht-negative Ganzzahl" in str(exc.value)

    def test_max_tenants_zero_is_valid_but_blocks_new(self, with_test_key):
        """0 ist ein gültiges (hartes) Limit: keine Neuanlage, Bestand unberührt."""
        lic = verify_license_bytes(make_license_text(with_test_key, max_tenants=0).encode("utf-8"))
        assert "LIZENZ-LIMIT" in lic.check_new_tenant(0)

    def test_garbage_and_empty_rejected(self, with_test_key):
        with pytest.raises(LicenseError):
            verify_license_bytes(b"irgendein Text ohne Armor und ohne Punkt")
        with pytest.raises(LicenseError):
            verify_license_bytes(b"-----BEGIN EAH LICENSE-----\n\n-----END EAH LICENSE-----\n")


class TestExpiry:
    """Ablauf ist Status, kein Blocker: effective_max_tenants fällt aufs Evaluation-Limit."""

    def test_expired(self, with_test_key):
        lic = verify_license_bytes(make_license_text(with_test_key, expires_at="1999-12-31").encode("utf-8"))
        assert lic.status == "expired"
        assert lic.effective_max_tenants == EVALUATION_MAX_TENANTS

    def test_valid_until_inclusive_future(self, with_test_key):
        lic = verify_license_bytes(make_license_text(with_test_key, expires_at="2999-12-31").encode("utf-8"))
        assert lic.status == "ok"
        assert lic.effective_max_tenants == 3

    def test_perpetual(self, with_test_key):
        lic = verify_license_bytes(make_license_text(with_test_key, expires_at=None, max_tenants=None).encode("utf-8"))
        assert lic.status == "ok"
        assert lic.effective_max_tenants is None  # unbegrenzt
        assert lic.check_new_tenant(10_000) is None

    def test_check_new_tenant_boundaries(self, with_test_key):
        lic = verify_license_bytes(make_license_text(with_test_key, max_tenants=2).encode("utf-8"))
        assert lic.check_new_tenant(0) is None
        assert lic.check_new_tenant(1) is None
        assert "LIZENZ-LIMIT" in lic.check_new_tenant(2)
        assert "Bestehende Mandanten bleiben nutzbar" in lic.check_new_tenant(2)

    def test_expired_license_message_mentions_evaluation(self, with_test_key):
        lic = verify_license_bytes(make_license_text(with_test_key, expires_at="1999-01-01").encode("utf-8"))
        msg = lic.check_new_tenant(1)
        assert "abgelaufene Lizenz" in msg


# --- Ablageorte / Auflösung (find_license) ---------------------------------

class TestFindLicense:
    def test_none_found_reports_evaluation(self, tmp_path):
        lic, line = find_license(tmp_path)
        assert lic is None
        assert "Evaluationsmodus" in line

    def test_root_file_loaded(self, tmp_path, with_test_key):
        (tmp_path / "license.txt").write_text(make_license_text(with_test_key), encoding="utf-8")
        lic, line = find_license(tmp_path)
        assert lic is not None and lic.licensee == "Testkunde GmbH"
        assert "license.txt" in line

    def test_env_path_wins_over_root_file(self, tmp_path, with_test_key, monkeypatch):
        (tmp_path / "license.txt").write_text(make_license_text(with_test_key, licensee="Root-Kunde"), encoding="utf-8")
        other = tmp_path / "anderer-ordner"
        other.mkdir()
        (other / "env.txt").write_text(make_license_text(with_test_key, licensee="Env-Kunde"), encoding="utf-8")
        monkeypatch.setenv("EAH_LICENSE", str(other / "env.txt"))
        lic, _ = find_license(tmp_path)
        assert lic.licensee == "Env-Kunde"

    def test_env_path_missing_file_is_evaluation_not_error(self, tmp_path, monkeypatch):
        """Compose-Frischstart (leerer Lizenzordner): informational, kein 'UNGÜLTIG'."""
        monkeypatch.setenv("EAH_LICENSE", str(tmp_path / "fehlt.txt"))
        lic, line = find_license(tmp_path)
        assert lic is None
        assert "nicht vorhandene" in line
        assert "UNGÜLTIG" not in line

    def test_invalid_root_file_reports_invalid(self, tmp_path):
        (tmp_path / "license.txt").write_text("kaputt", encoding="utf-8")
        lic, line = find_license(tmp_path)
        assert lic is None
        assert "UNGÜLTIG" in line

    def test_count_tenants(self, tmp_path):
        assert count_tenants(tmp_path) == 0
        (tmp_path / "tenants" / "a").mkdir(parents=True)
        (tmp_path / "tenants" / "b").mkdir(parents=True)
        (tmp_path / "tenants" / "datei.txt").write_text("kein Verzeichnis", encoding="utf-8")
        assert count_tenants(tmp_path) == 2

    def test_check_new_tenant_allowed_module_level(self, tmp_path):
        assert check_new_tenant_allowed(tmp_path, None) is None  # 0 < 1
        (tmp_path / "tenants" / "a").mkdir(parents=True)
        assert "LIZENZ-LIMIT" in check_new_tenant_allowed(tmp_path, None)


# --- Echtes Signier-Artefakt (realer Embedded Key) --------------------------

class TestRealSigningArtifact:
    def test_expired_sample_verifies_with_embedded_key(self):
        """Mit dem realen Key (scripts/license-keygen.py + license-sign.py) signiert
        und bewusst abgelaufen — beweist den echten Pfad, verleiht keine Rechte."""
        lic = verify_license_bytes(
            (REPO / "tests" / "fixtures" / "sample-license-expired.txt").read_bytes()
        )
        assert lic.status == "expired"
        assert lic.licensee == "Beispiel-Kunde GmbH (Testartefakt)"


# --- CLI: license install/status/show --------------------------------------

def _run(argv) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


class TestCliLicenseCommands:
    def test_install_status_and_replace_protection(self, tmp_path, with_test_key):
        lic_file = tmp_path / "kunde.txt"
        lic_file.write_text(make_license_text(with_test_key), encoding="utf-8")
        root = tmp_path / "arch"

        rc, out = _run(["license", "--root", str(root), "install", str(lic_file)])
        assert rc == 0
        assert (root / "license.txt").read_text(encoding="utf-8") == lic_file.read_text(encoding="utf-8")
        assert "Testkunde GmbH" in out

        rc, out = _run(["license", "--root", str(root), "install", str(lic_file)])
        assert rc == 2  # existiert bereits, ohne --force
        rc, out = _run(["license", "--root", str(root), "install", str(lic_file), "--force"])
        assert rc == 0

        rc, out = _run(["license", "--root", str(root), "status"])
        assert rc == 0
        assert "EAH-TEST0001" in out and "Status: OK" in out

    def test_install_invalid_license_fails_cleanly(self, tmp_path):
        bad = tmp_path / "bad.txt"
        bad.write_text("nicht eine Lizenz", encoding="utf-8")
        rc, out = _run(["license", "--root", str(tmp_path / "arch"), "install", str(bad)])
        assert rc == 1
        assert "UNGÜLTIG" in out
        assert not (tmp_path / "arch" / "license.txt").exists()

    def test_show_does_not_install(self, tmp_path, with_test_key):
        lic_file = tmp_path / "kunde.txt"
        lic_file.write_text(make_license_text(with_test_key), encoding="utf-8")
        rc, out = _run(["license", "show", str(lic_file)])
        assert rc == 0
        assert "Status: OK" in out
        assert not (tmp_path / "license.txt").exists()

    def test_status_without_license(self, tmp_path):
        rc, out = _run(["license", "--root", str(tmp_path), "status"])
        assert rc == 0
        assert "Evaluationsmodus" in out


# --- CLI: Mandanten-Limit über 'put' ---------------------------------------

def _put(root: Path, tenant: str) -> int:
    return _run(["archive", "--root", str(root), "--tenant", tenant, "put", str(VALID_XML)])[0]


class TestTenantLimit:
    def test_evaluation_allows_first_blocks_second(self, tmp_path):
        """Ohne Lizenz: 1 Mandant frei, Neuanlage #2 → Exit 2, Bestand bleibt."""
        assert _put(tmp_path, "mandant-a") == 0
        rc, out = _run(["archive", "--root", str(tmp_path), "--tenant", "mandant-b", "put", str(VALID_XML)])
        assert rc == 2
        assert "LIZENZ-LIMIT" in out
        # Bestandsmandant bleibt vollständig nutzbar (kein Lockout):
        rc, out = _run(["archive", "--root", str(tmp_path), "--tenant", "mandant-a", "list"])
        assert rc == 0 and "1 Eintrag" in out

    def test_license_raises_limit(self, tmp_path, with_test_key):
        lic_file = tmp_path / "kunde.txt"
        lic_file.write_text(make_license_text(with_test_key, max_tenants=2), encoding="utf-8")
        _run(["license", "--root", str(tmp_path), "install", str(lic_file)])
        assert _put(tmp_path, "a") == 0
        assert _put(tmp_path, "b") == 0
        rc, out = _run(["archive", "--root", str(tmp_path), "--tenant", "c", "put", str(VALID_XML)])
        assert rc == 2 and "LIZENZ-LIMIT" in out

    def test_unlimited_license(self, tmp_path, with_test_key):
        lic_file = tmp_path / "oem.txt"
        lic_file.write_text(make_license_text(with_test_key, max_tenants=None, tier="oem"), encoding="utf-8")
        _run(["license", "--root", str(tmp_path), "install", str(lic_file)])
        for t in ("a", "b", "c"):
            assert _put(tmp_path, t) == 0

    def test_expired_license_limits_like_evaluation_but_keeps_existing(self, tmp_path, with_test_key):
        lic_file = tmp_path / "alt.txt"
        lic_file.write_text(
            make_license_text(with_test_key, max_tenants=5, expires_at="1999-01-01"), encoding="utf-8"
        )
        _run(["license", "--root", str(tmp_path), "install", str(lic_file)])
        assert _put(tmp_path, "bestand") == 0
        rc, out = _run(["archive", "--root", str(tmp_path), "--tenant", "zweit", "put", str(VALID_XML)])
        assert rc == 2 and "abgelaufene Lizenz" in out
        rc, out = _run(["license", "--root", str(tmp_path), "status"])
        assert "ABGELAUFEN" in out

    def test_base_archive_without_tenant_never_limited(self, tmp_path):
        """Nur die Mandanten-Neuanlage ist lizenzrelevant — Basisarchiv nie."""
        rc, _ = _run(["archive", "--root", str(tmp_path), "put", str(VALID_XML)])
        assert rc == 0

    def test_env_tenant_respects_limit(self, tmp_path, monkeypatch):
        monkeypatch.setenv("EAH_TENANT", "mandant-a")
        assert _run(["archive", "--root", str(tmp_path), "put", str(VALID_XML)])[0] == 0
        monkeypatch.setenv("EAH_TENANT", "mandant-b")
        rc, out = _run(["archive", "--root", str(tmp_path), "put", str(VALID_XML)])
        assert rc == 2 and "LIZENZ-LIMIT" in out

    def test_limit_reached_leaves_no_partial_tenant_dir(self, tmp_path):
        """Abgewiesene Neuanlage: kein Teil-Schreiben, der geclaimte Ordner wird zurückgerollt."""
        assert _put(tmp_path, "a") == 0
        rc, out = _run(["archive", "--root", str(tmp_path), "--tenant", "b", "put", str(VALID_XML)])
        assert rc == 2 and "LIZENZ-LIMIT" in out
        assert not (tmp_path / "tenants" / "b").exists()
        # Bestandsmandant unberührt:
        assert count_tenants(tmp_path) == 1


# --- TOCTOU-Gate: exklusiver Claim statt is_dir()-Check ---------------------

class TestTenantClaimGate:
    @staticmethod
    def _gate_args(root: Path, tenant: str):
        return SimpleNamespace(op="put", tenant=tenant, root=str(root))

    @staticmethod
    def _race(fn_a, fn_b) -> list:
        """Lässt zwei Workers hinter einer Barriere starten (echtes Race-Fenster)."""
        barrier = threading.Barrier(2)
        results: list = []

        def run(fn):
            barrier.wait()
            results.append(fn())

        threads = [threading.Thread(target=run, args=(fn,)) for fn in (fn_a, fn_b)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return results

    def test_claim_same_name_exactly_one_wins(self, tmp_path):
        results = self._race(
            lambda: _claim_new_tenant_dir(tmp_path, "m1"),
            lambda: _claim_new_tenant_dir(tmp_path, "m1"),
        )
        assert sorted(results) == [False, True]
        assert count_tenants(tmp_path) == 1

    def test_gate_race_same_new_tenant_within_limit(self, tmp_path, monkeypatch):
        """Beide Threads legen denselben NEUEN Mandanten an: genau eine
        Neuanlage (os.mkdir entscheidet), Limit (Evaluation 1) nicht
        überschritten, beide dürfen in denselben Mandanten schreiben."""
        monkeypatch.delenv("EAH_TENANT", raising=False)
        monkeypatch.delenv("EAH_LICENSE", raising=False)
        results = self._race(
            lambda: _tenant_license_gate(self._gate_args(tmp_path, "m1")),
            lambda: _tenant_license_gate(self._gate_args(tmp_path, "m1")),
        )
        assert results == [0, 0]
        assert count_tenants(tmp_path) == 1

    def test_gate_race_same_name_at_limit_never_slips_through(self, tmp_path, monkeypatch):
        """FIX Claim-Race: Am Limit racen zwei Prozesse um DENSELBEN neuen
        Namen — der FileExistsError-Pfad ("Bestandsmandant") darf niemals
        durchwinken, solange der Sieger-Claim noch zurückgerollt werden
        kann (alter Bug: Mandant trotz Limit). Claim + Limit-Prüfung +
        Rollback laufen jetzt in einer kritischen Sektion unter derselben
        flock-Sperre (tenants/.gate.lock) und serialisieren sich dadurch."""
        monkeypatch.delenv("EAH_TENANT", raising=False)
        monkeypatch.delenv("EAH_LICENSE", raising=False)
        (tmp_path / "tenants" / "voll").mkdir(parents=True)
        for _ in range(5):  # mehrfach: das alte Race-Fenster war mikrosekundig
            results = self._race(
                lambda: _tenant_license_gate(self._gate_args(tmp_path, "neu")),
                lambda: _tenant_license_gate(self._gate_args(tmp_path, "neu")),
            )
            assert results == [2, 2]  # beide sehen die Limit-Abweisung, keiner "Bestandsmandant"
            assert not (tmp_path / "tenants" / "neu").exists()  # Rollback vollständig
            assert count_tenants(tmp_path) == 1  # kein Mandant ohne Gate-Pass entstanden

    def test_gate_race_different_names_at_limit_rolls_back(self, tmp_path, monkeypatch):
        """Limit erreicht, zwei VERSCHIEDENE Namen racen: beide Neuanlagen
        scheitern mit Exit 2, geclaimte Ordner werden best-effort entfernt
        (kein Halber bleibt, Limit wird nicht überschritten)."""
        monkeypatch.delenv("EAH_TENANT", raising=False)
        monkeypatch.delenv("EAH_LICENSE", raising=False)
        (tmp_path / "tenants" / "voll").mkdir(parents=True)
        results = self._race(
            lambda: _tenant_license_gate(self._gate_args(tmp_path, "x")),
            lambda: _tenant_license_gate(self._gate_args(tmp_path, "y")),
        )
        assert results == [2, 2]
        assert count_tenants(tmp_path) == 1
        assert not (tmp_path / "tenants" / "x").exists()
        assert not (tmp_path / "tenants" / "y").exists()

    def test_fresh_claim_does_not_consume_budget(self, tmp_path, monkeypatch):
        """Erste Neuanlage: nur der frische Claim existiert — der Abzug macht
        sie erlaubt (ohne Abzug würde count=1 das Evaluationslimit 1 fälschlich
        sprengen)."""
        monkeypatch.delenv("EAH_LICENSE", raising=False)
        (tmp_path / "tenants" / "neu").mkdir(parents=True)  # simuliert den frischen Claim
        assert check_new_tenant_claimed(tmp_path, None) is None

    def test_claimed_check_respects_reached_limit(self, tmp_path, monkeypatch):
        """Bestand hat das Limit erreicht: der frisch geclaimte Ordner wird
        abgezogen, die Prüfung weist die Neuanlage ab."""
        monkeypatch.delenv("EAH_LICENSE", raising=False)
        (tmp_path / "tenants" / "bestand").mkdir(parents=True)  # Evaluationslimit 1 erreicht
        (tmp_path / "tenants" / "neu").mkdir()  # frischer Claim
        assert "LIZENZ-LIMIT" in check_new_tenant_claimed(tmp_path, None)

# --- Unparsbares expires_at: Zustand 'unbekannt', fail-open -----------------

class TestUnparsableExpiry:
    def test_status_unknown_warns_once_and_stays_fail_open(self, with_test_key, monkeypatch, capsys):
        monkeypatch.setattr(licensing, "_EXPIRY_UNKNOWN_WARNED", False)
        lic = verify_license_bytes(
            make_license_text(with_test_key, expires_at="31.02.2027").encode("utf-8")
        )
        assert lic.expiry_state == "unbekannt"
        assert lic.status == "unbekannt"
        assert lic.expired is False  # nicht härter: zählt NICHT als abgelaufen
        assert lic.effective_max_tenants == 3  # Limit-Verhalten unverändert
        err = capsys.readouterr().err
        assert "unbekannt" in err and "EAH-TEST0001" in err
        # Einmal-Warnung: erneutes Laden warnt nicht erneut (Dauerbetrieb).
        verify_license_bytes(
            make_license_text(with_test_key, expires_at="31.02.2027").encode("utf-8")
        )
        assert capsys.readouterr().err == ""

    def test_perpetual_and_valid_dates_stay_untouched(self, with_test_key, capsys):
        lic = verify_license_bytes(make_license_text(with_test_key).encode("utf-8"))
        assert lic.expiry_state == "ok" and capsys.readouterr().err == ""
        lic = verify_license_bytes(
            make_license_text(with_test_key, expires_at=None).encode("utf-8")
        )
        assert lic.expiry_state == "ok" and capsys.readouterr().err == ""

    def test_gate_unchanged_with_unknown_expiry(self, tmp_path, with_test_key, monkeypatch):
        """Lizenz mit unparsbarem Ablaufdatum begrenzt Neuanlagen wie eine ok-Lizenz."""
        monkeypatch.setattr(licensing, "_EXPIRY_UNKNOWN_WARNED", False)
        lic_file = tmp_path / "lizenz.txt"
        lic_file.write_text(
            make_license_text(with_test_key, max_tenants=2, expires_at="31.02.2027"),
            encoding="utf-8",
        )
        _run(["license", "--root", str(tmp_path), "install", str(lic_file)])
        assert _put(tmp_path, "a") == 0
        assert _put(tmp_path, "b") == 0
        rc, out = _run(["archive", "--root", str(tmp_path), "--tenant", "c", "put", str(VALID_XML)])
        assert rc == 2 and "LIZENZ-LIMIT" in out


# --- Serve-Integration (/healthz, UI-Badge) --------------------------------

class TestServeLicenseSurface:
    def _get(self, port: int, path: str) -> tuple[int, bytes]:
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as exc:  # noqa: BLE001 — Status wird gezielt geprüft
            return exc.code, exc.read()

    def test_healthz_none_and_badge_evaluation(self, tmp_path, monkeypatch):
        from einvoice_archive_hub.webui import build_server

        srv = build_server(str(tmp_path), port=0)
        port = srv.server_address[1]
        import threading

        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            status, body = self._get(port, "/healthz")
            assert status == 200
            doc = json.loads(body)
            assert doc == {"status": "ok", "license": "none"}
            status, page = self._get(port, "/")
            assert status == 200 and b"Evaluationsmodus" in page
        finally:
            srv.shutdown()

    def test_healthz_ok_and_badge_shows_licensee_escaped(self, tmp_path, with_test_key):
        from einvoice_archive_hub.webui import build_server

        (tmp_path / "license.txt").write_text(
            make_license_text(with_test_key, licensee='Kunde <script>alert(1)</script> GmbH'),
            encoding="utf-8",
        )
        srv = build_server(str(tmp_path), port=0)
        port = srv.server_address[1]
        import threading

        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            _, body = self._get(port, "/healthz")
            assert json.loads(body)["license"] == "ok"
            _, page = self._get(port, "/")
            assert b"Kunde &lt;script&gt;" in page  # escaped, kein XSS
            assert b"<script>alert(1)</script>" not in page
        finally:
            srv.shutdown()

    def test_healthz_expired(self, tmp_path, with_test_key):
        from einvoice_archive_hub.webui import build_server

        (tmp_path / "license.txt").write_text(
            make_license_text(with_test_key, expires_at="1999-01-01"), encoding="utf-8"
        )
        srv = build_server(str(tmp_path), port=0)
        port = srv.server_address[1]
        import threading

        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            _, body = self._get(port, "/healthz")
            assert json.loads(body)["license"] == "expired"
        finally:
            srv.shutdown()
