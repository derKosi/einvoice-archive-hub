"""Gemeinsame Test-Infrastruktur für Lizenz-bezogene Tests (test_licensing.py,
test_tenants.py, test_webhooks.py).

Signiert wird mit frischen, testlokalen Ed25519-Keypairs; der eingebettete
Public Key wird je Test per monkeypatch ersetzt. Keine geheimen Schlüssel
im Repo — ein einziges Artefakt mit dem REALEN Key liegt bewusst abgelaufen
unter tests/fixtures/sample-license-expired.txt (siehe test_licensing.py).
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from einvoice_archive_hub import licensing


def gen_keypair() -> tuple[Ed25519PrivateKey, str]:
    """Frisches Keypair: (privater Key, Public-Key-PEM)."""
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    return priv, pub_pem


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def make_license_text(priv: Ed25519PrivateKey, **overrides) -> str:
    """Signierte Lizenzdatei (PEM-artig), Felder per Override anpassbar."""
    payload = {
        "product": "einvoice-archive-hub",
        "license_id": "EAH-TEST0001",
        "licensee": "Testkunde GmbH",
        "tier": "standard",
        "issued_at": "2026-01-01",
        "expires_at": None,
        "max_tenants": 3,
    }
    payload.update(overrides)
    payload_bytes = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    sig = priv.sign(payload_bytes)
    return (
        "-----BEGIN EAH LICENSE-----\n"
        f"{_b64url(payload_bytes)}.{_b64url(sig)}\n"
        "-----END EAH LICENSE-----\n"
    )


def use_test_key(monkeypatch, pub_pem: str) -> None:
    """Verifizierung während des Tests gegen den Test-Key statt den Embedded Key."""
    monkeypatch.setattr(licensing, "PUBLIC_KEY_PEM", pub_pem)


def install_unlimited_license(root: Path, monkeypatch, **overrides) -> None:
    """Unbegrenzte Testlizenz in <root>/license.txt ablegen + Key patchen.

    Für Tests, deren Gegenstand NICHT das Lizenz-Limit ist (Tenancy,
    Webhooks, …) — dort soll kein zweiter Mandant am Limit scheitern.
    """
    priv, pub_pem = gen_keypair()
    use_test_key(monkeypatch, pub_pem)
    overrides.setdefault("max_tenants", None)
    text = make_license_text(priv, **overrides)
    root.mkdir(parents=True, exist_ok=True)
    (root / "license.txt").write_text(text, encoding="utf-8")
