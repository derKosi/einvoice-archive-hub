"""Zentrale Discovery der gebündelten Referenz-Ressourcen (third_party/).

Alle Module, die XSDs/Schematrons/Viewer-XSLTs laden, suchen ihre
Ressourcen über EINE Funktion — statt über drei leicht abweichende
Hardcoded-Heuristiken. Suchreihenfolge:

1. Env-Override ``EAH_THIRD_PARTY`` (zeigt direkt auf das third_party-
   Verzeichnis; für Installationen außerhalb des Repo-Layouts, z. B.
   Docker/systemd mit separatem Ressourcenpfad).
2. Packagenahe Repo-Layout-Kandidaten (src-Layout: Repo-Wurzel zwei
   Ebenen über der Paketdatei; editable/flat-Installtionen darunter).
3. ``Path.cwd()`` (Docker-Image: WORKDIR /app enthält third_party/).

Fehlerfall: klare FileNotFoundError mit der Liste aller probierten Pfade
— kein stiller Fallback auf leere Ressourcenlisten mehr.
"""
from __future__ import annotations

import os
from pathlib import Path

ENV_VAR = "EAH_THIRD_PARTY"
DIR_NAME = "third_party"


def find_third_party() -> Path:
    """Findet das gebündelte third_party/-Verzeichnis und gibt es zurück.

    Wirft FileNotFoundError mit allen probierten Pfaden, wenn nichts
    gefunden wurde (Ressourcen fehlen → Aufrufer muss laut failen).
    """
    tried: list[Path] = []

    env = os.environ.get(ENV_VAR)
    if env:
        env_path = Path(env).expanduser()
        tried.append(env_path)
        if env_path.is_dir():
            return env_path

    here = Path(__file__).resolve()
    # src-Layout: <repo>/src/einvoice_archive_hub/resources.py → parents[2] = <repo>;
    # parents[1]/parents[3] decken flache/editable-Layouts ab, cwd das Docker-Image.
    candidates = (here.parents[2], here.parents[1], here.parents[3], Path.cwd())
    for candidate in candidates:
        tp = candidate / DIR_NAME
        tried.append(tp)
        if tp.is_dir():
            return tp

    hint = (
        f"third_party/ nicht gefunden (bündelt KoSIT-Validator-Konfiguration "
        f"und XRechnung-Viewer). Probiert: {', '.join(str(p) for p in tried)}. "
        "Abhilfe: scripts/vendor_resources.py ausführen oder "
        f"{ENV_VAR} auf das third_party-Verzeichnis setzen."
    )
    raise FileNotFoundError(hint)
