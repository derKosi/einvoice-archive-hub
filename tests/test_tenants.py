"""Tests für die Mandantenfähigkeit (ROADMAP v0.3: Archiv-Roots je Mandant).

Mandant = isoliertes Archiv unter <root>/tenants/<NAME> (eigene Blobs,
eigener Index, eigene Hash-Chain). Getestet wird über die CLI-Hauptfunktion
(eah.main), damit Flags/Env-Auflösung mit geprüft werden.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from einvoice_archive_hub.cli import main
from licensing_testkit import install_unlimited_license

REPO = Path(__file__).resolve().parents[1]
DATA = REPO / "data" / "kosuit-testsuite"
VALID_XML = DATA / "01.01a-INVOICE_ubl.xml"


@pytest.fixture(autouse=True)
def _unlimited_license(tmp_path, monkeypatch):
    """Unbegrenzte Testlizenz: Tenancy ist hier Gegenstand, nicht das
    Lizenz-Limit (das wird in test_licensing.py geprüft)."""
    install_unlimited_license(tmp_path, monkeypatch)


def _put(root: Path, tenant: str | None = None, env: dict | None = None, monkeypatch=None) -> int:
    argv = ["archive", "--root", str(root)]
    if tenant:
        argv += ["--tenant", tenant]
    argv += ["put", str(VALID_XML)]
    if env and monkeypatch:
        for k, v in env.items():
            monkeypatch.setenv(k, v)
    return main(argv)


def _list(root: Path, tenant: str | None) -> tuple[int, str]:
    argv = ["archive", "--root", str(root)]
    if tenant:
        argv += ["--tenant", tenant]
    argv += ["list"]
    import contextlib
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = main(argv)
    return rc, buf.getvalue()


def test_tenant_isolation(tmp_path, monkeypatch):
    """Zwei Mandanten unter demselben Basispfad sehen sich gegenseitig nicht."""
    _put(tmp_path, "mandant-a")
    _put(tmp_path, "mandant-b")

    for tenant in ("mandant-a", "mandant-b"):
        rc, out = _list(tmp_path, tenant)
        assert rc == 0
        assert "74fb09c609d5fba1" in out  # eigener Eintrag sichtbar
        assert "-- 1 Eintrag/Einträge" in out

    # Getrennte Indizes und Chains je Mandant
    index_a = (tmp_path / "tenants" / "mandant-a" / "index.jsonl").read_text()
    index_b = (tmp_path / "tenants" / "mandant-b" / "index.jsonl").read_text()
    assert index_a and index_b and index_a != index_b


def test_tenant_idempotency_per_tenant(tmp_path):
    """Idempotenz gilt je Mandant: derselbe Beleg in beiden Mandanten ok."""
    assert _put(tmp_path, "a") == 0
    assert _put(tmp_path, "b") == 0
    # Erneutes put in denselben Mandanten: idempotent (kein zweiter Entry)
    rc, out = _list(tmp_path, "a")
    assert rc == 0 and "-- 1 Eintrag/Einträge" in out


def test_tenant_missing_root_clear_error(tmp_path, capsys):
    """Lesender Zugriff auf fehlenden Mandanten-Root -> klarer Fehler, Exit 1."""
    rc = main(["archive", "--root", str(tmp_path), "--tenant", "nobody", "list"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "existiert nicht" in out
    assert "nobody" in out


def test_tenant_invalid_name_rejected(tmp_path, capsys):
    """Pfad-Tricks in --tenant werden abgewiesen (Exit 2, kein Root angelegt):
    Separatoren, führender Punkt, '..'-Sequenz, Überlänge — Validierung VOR
    jedem Dateisystem-Zugriff."""
    for bad in ("../escape", "../evil", "a/b", ".hidden", "a..b", "x" * 65):
        rc = main(["archive", "--root", str(tmp_path), "--tenant", bad, "list"])
        assert rc == 2, bad
        assert "ungültiger Mandanten-Name" in capsys.readouterr().out
    assert not (tmp_path / "tenants").exists()


def test_tenant_invalid_name_rejected_before_gate(tmp_path, capsys):
    """Auch der Schreibpfad ('put') weist unsichere Namen VOR dem Lizenz-Gate
    ab — es findet kein Dateisystem-Zugriff statt (kein tenants/-Ordner, kein
    Claim, kein Rollback)."""
    rc = main(["archive", "--root", str(tmp_path), "--tenant", "../evil", "put", str(VALID_XML)])
    out = capsys.readouterr().out
    assert rc == 2 and "ungültiger Mandanten-Name" in out
    assert not (tmp_path / "tenants").exists()


def test_tenant_name_length_boundaries(tmp_path):
    """64 Zeichen sind erlaubt (Grenze inklusive), 65 nicht."""
    assert _put(tmp_path, "a" * 64) == 0
    rc = main(["archive", "--root", str(tmp_path), "--tenant", "a" * 65, "list"])
    assert rc == 2


def test_tenant_via_env_flag_precedence(tmp_path, monkeypatch):
    """EAH_TENANT wirkt; --tenant hat Vorrang vor EAH_TENANT."""
    monkeypatch.setenv("EAH_TENANT", "env-mandant")
    assert _put(tmp_path) == 0
    rc, out = _list(tmp_path, None)
    assert rc == 0 and "74fb09c609d5fba1" in out

    # Flag-Vorrang: --tenant andere-mandant erzeugt/verwendet das andere Archiv
    rc = main([
        "archive", "--root", str(tmp_path), "--tenant", "anderer",
        "put", str(VALID_XML),
    ])
    assert rc == 0
    assert (tmp_path / "tenants" / "anderer" / "index.jsonl").exists()


def test_missing_root_and_env_error(tmp_path, monkeypatch, capsys):
    """Weder --root noch EAH_ROOT -> Fehler Exit 2."""
    monkeypatch.delenv("EAH_ROOT", raising=False)
    rc = main(["archive", "list"])
    assert rc == 2
    assert "kein Archiv-Root" in capsys.readouterr().out


def test_untouched_root_behavior_unchanged(tmp_path, monkeypatch):
    """Ohne Mandant: Bestandsverhalten — Root wird direkt genutzt, kein tenants/-Pfad."""
    monkeypatch.delenv("EAH_TENANT", raising=False)
    assert _put(tmp_path, None) == 0
    assert (tmp_path / "index.jsonl").exists()
    assert not (tmp_path / "tenants").exists()
