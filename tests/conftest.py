"""Globale Test-Isolation: Host-Umgebungsvariablen dürfen Lizenz-Auflösung
und Archiv-Ziele nicht beeinflussen (Determinismus über Rechner hinweg)."""
from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _isolated_license_env(monkeypatch):
    monkeypatch.delenv("EAH_LICENSE", raising=False)
    monkeypatch.delenv("EAH_TENANT", raising=False)
