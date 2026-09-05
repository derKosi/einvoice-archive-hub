"""Webhook-Versand bei erfolgreichem Ingest (ROADMAP v0.3).

Design-Entscheidungen:

- **Konfiguration je Archiv-Root** (und damit je Mandant, da ein Mandanten-Root
  ein vollständiges isoliertes Archiv ist): Datei ``webhooks.json`` im
  effektiven Root. Wird je Versand frisch gelesen — Änderungen wirken ohne
  Neustart. Format::

      {"targets": [
          {"url": "https://fibu.example/hook",
           "secret": "…",            // optional, aktiviert HMAC-SHA256-Signatur
           "timeout": 5}             // optional, Sekunden (Default 5)
      ]}

- **Parallelität**: Der Versand je Ingest-Batch läuft über einen begrenzten
  ThreadPool (``MAX_WORKERS = 5``). Die Batch-Latenz ist damit das Maximum
  (nicht die Summe) der Ziel-Latenzen, begrenzt durch das Ziel-Timeout —
  worst case ``ceil(anzahl_ziele / 5) * timeout``. Ein hängendes Ziel
  blockiert die anderen Ziele und den Ingest nicht.

- **Fail-open**: Der Webhook-Versand läuft NACH dem append-only Index-Append
  und darf den Ingest niemals scheitern lassen. Fehler werden je Ziel als
  Status zurückgegeben und von den Aufrufern (CLI, Web-API) sichtbar
  ausgewiesen — niemals still verschluckt.

- **Signatur**: bei konfiguriertem Secret HMAC-SHA256 über
  ``"<timestamp>.<body>"`` im Header ``X-EAH-Signature: sha256=<hex>``;
  der UNIX-Zeitstempel steht in ``X-EAH-Timestamp`` (Replay-Schutz durch
  Altersprüfung beim Empfänger möglich). Zusätzliche Kontext-Header:
  ``X-EAH-Event`` und ``X-EAH-Doc-Id``.

- **Keine neuen Dependencies** (stdlib ``urllib``/``hmac``); nur http/https.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

WEBHOOKS_FILE = "webhooks.json"
DEFAULT_TIMEOUT_S = 5.0
# Begrenzter Pool je Ingest-Batch: genug Paralleität für typische
# Fachsoftware-Setups, ohne beliebige Thread-Zahlen bei vielen Zielen.
MAX_WORKERS = 5


def load_targets(root: str | Path) -> list[dict]:
    """Liest webhooks.json aus dem (Mandanten-)Root; tolerant bei Fehlern.

    Eine kaputte oder fehlende Config ist kein Ingest-Fehler — Ergebnis ist
    schlicht "keine Ziele". Ein Ziel ohne URL oder mit nicht-http(s)-Schema
    wird übersprungen (ebenfalls sichtbar im Status als "skip").
    """
    path = Path(root) / WEBHOOKS_FILE
    if not path.is_file():
        return []
    try:
        cfg = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    targets = cfg.get("targets") if isinstance(cfg, dict) else None
    if not isinstance(targets, list):
        return []
    out: list[dict] = []
    for t in targets:
        if not isinstance(t, dict):
            continue
        url = t.get("url")
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            continue
        out.append(
            {
                "url": url,
                "secret": t.get("secret") if isinstance(t.get("secret"), str) else None,
                "timeout": float(t["timeout"]) if isinstance(t.get("timeout"), (int, float)) else DEFAULT_TIMEOUT_S,
            }
        )
    return out


def build_payload(entry, base_url: str | None = None) -> bytes:
    """Payload für einen archivierten Entry (JSON-Bytes).

    Enthält die Entry-Metadaten, die Strukturdaten (business), den
    Entry-Hash (Verkettungsnachweis) und — wenn bekannt — Links relativ
    bzw. absolut zur Detail-/View-URL.
    """
    biz = entry.business or {}
    view_path = biz.get("view")
    payload = {
        "event": "invoice.archived",
        "doc_id": entry.doc_id,
        "sha256": entry.sha256,
        "entry_hash": entry.entry_hash,
        "received_at": entry.received_at,
        "filename": entry.filename,
        "valid": entry.valid,
        "scenario": entry.scenario,
        "spec_id": entry.spec_id,
        "finding_count": entry.finding_count,
        "business": biz,
        "view_path": view_path,
        "view_url": f"{base_url.rstrip('/')}/{view_path}" if (base_url and view_path) else None,
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")


def _sign(secret: str, timestamp: str, body: bytes) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.".encode() + body, hashlib.sha256)
    return "sha256=" + mac.hexdigest()


def _send_target(target: dict, body: bytes, doc_id: str) -> dict:
    """Versendet den Payload an EIN Ziel; Rückgabe wie dispatch (fail-open).

    Eigene Funktion (statt Inline-Loop), damit dispatch die Ziele im
    ThreadPool parallel abarbeiten kann.
    """
    url = target["url"]
    timeout = target["timeout"]
    ts = str(int(time.time()))
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-EAH-Event": "invoice.archived",
        "X-EAH-Doc-Id": doc_id,
        "X-EAH-Timestamp": ts,
    }
    if target["secret"]:
        headers["X-EAH-Signature"] = _sign(target["secret"], ts, body)
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            code = resp.status
        return {"url": url, "status": "ok" if code < 400 else "failed",
                "detail": f"HTTP {code}"}
    except urllib.error.HTTPError as exc:
        return {"url": url, "status": "failed", "detail": f"HTTP {exc.code}"}
    except Exception as exc:  # noqa: BLE001 — fail-open: Netz-/Timeout-/DNS-Fehler
        return {"url": url, "status": "failed", "detail": f"{type(exc).__name__}: {exc}"[:200]}


def dispatch(root: str | Path, entry, base_url: str | None = None) -> list[dict]:
    """Versendet den Entry an alle konfigurierten Ziele. Fail-open.

    Rückgabe: je Ziel ein Status-Dict ``{"url", "status", "detail"}`` mit
    status ∈ {"ok", "failed", "none"}. Kein Ziel konfiguriert → leere Liste
    (die Aufrufer unterscheiden das von "alles ok").

    Parallel über einen begrenzten ThreadPool (MAX_WORKERS); Ergebnisse
    werden in Ziel-Reihenfolge gesammelt (deterministisch), die Batch-Laufzeit
    richtet sich aber nach dem langsamsten Ziel (Timeout), nicht nach der Summe.
    """
    targets = load_targets(root)
    if not targets:
        return []
    body = build_payload(entry, base_url=base_url)
    doc_id = entry.doc_id
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(targets))) as pool:
        # map liefert Ergebnisse in Ziel-Reihenfolge (unabhängig von der
        # Fertigstellungs-Reihenfolge) und join't die Threads am Ende.
        results = list(pool.map(lambda t: _send_target(t, body, doc_id), targets))
    return results
