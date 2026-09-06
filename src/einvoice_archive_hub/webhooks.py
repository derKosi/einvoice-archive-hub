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

- **Zustell-Journal** (``webhook-delivery-log.jsonl`` im effektiven Root,
  append-only, NIE Payloads — nur Metadaten): Jeder Versand je Ziel schreibt
  einen ``attempt``-Eintrag (ts, target, doc_sha, event_key, status ok|error,
  attempt-Nummer, Kurzinfo). Jeder Fehlversuch zusätzlich einen
  ``pending``-Eintrag; ein erfolgreicher Nachversand (Replay oder Auto-Retry)
  hängt einen ``resolved``-Eintrag an. Einträge werden nie gelöscht oder
  nachträglich verändert (gleiche Grundregel wie Index/Hash-Chain), gelesen
  wird tolerant (halbe/kaputte Zeilen übersprungen). Schreibfehler sind
  fail-open, aber sichtbar (stderr-Warnung) — ohne Zeile fehlt die
  Replay-Basis.

- **Kein verlorenes Event**: ``eah webhooks replay [--limit N] [--target URL]
  [--all]`` versendet offene pending-Einträge erneut — Payload wird dabei
  deterministisch aus dem Archiv-Entry rekonstruiert (NICHT aus dem Journal),
  Signatur frisch (neuer Zeitstempel, Schema unverändert). Zusätzlich
  versendet jeder ``dispatch``-Aufruf zu Beginn max. 10 älteste offene
  pending-Einträge mit (``AUTO_RETRY_LIMIT``, gleicher ThreadPool) —
  der Ingest bleibt führend, Retries blockieren nicht nennenswert.
  Damit gilt at-least-once: Ein toter Empfänger kostet kein Event mehr,
  sondern höchstens Duplikate nach Erholung (Empfänger-Seite muss idempotent
  sein, z. B. über ``event_key``/``sha256``).

- **Keine neuen Dependencies** (stdlib ``urllib``/``hmac``); nur http/https.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

WEBHOOKS_FILE = "webhooks.json"
# Append-only Zustell-Journal im effektiven (Mandanten-)Root. Keine Payloads
# darin — die werden beim Replay deterministisch aus dem Archiv rekonstruiert.
DELIVERY_LOG_NAME = "webhook-delivery-log.jsonl"
DEFAULT_TIMEOUT_S = 5.0
# Opportunistischer Auto-Retry-Deckel je dispatch-Aufruf: max. so viele
# älteste pending-Einträge werden zusätzlich mitversendet. Ingest bleibt
# führend (worst case +10 Ziele im selben Pool, parallel zum eigentlichen Versand).
AUTO_RETRY_LIMIT = 10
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


# ---------- Zustell-Journal (append-only JSONL, tolerant) ----------
#
# Record-Arten (alle ohne Payload, nur Metadaten):
#   {"kind": "attempt",  "ts", "target", "doc_sha", "event_key",
#    "status": "ok"|"error", "attempt": N, "detail": "HTTP 500"|…}
#   {"kind": "pending",  "ts", "target", "doc_sha", "event_key", "detail"}
#   {"kind": "resolved", "ts", "event_key", "mode": "auto"|"replay", "detail"}
# event_key = "<doc_sha>|<target>" (deterministisch; '|' kommt in beiden
# Teilen nie vor: SHA-256-Hex bzw. URL). Offen ist ein event_key genau dann,
# wenn sein letzter pending-Eintrag noch keinen späteren resolved-Eintrag hat.


def journal_path(root: str | Path) -> Path:
    """Pfad des Zustell-Journals im effektiven (Mandanten-)Root."""
    return Path(root) / DELIVERY_LOG_NAME


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _event_key(doc_sha: str, target: str) -> str:
    return f"{doc_sha}|{target}"


def read_journal(root: str | Path) -> list[dict]:
    """Liest das Journal tolerant (Muster: datevexport._load_push_log).

    Fehlende Datei → leere Liste; halbe/kaputte Zeilen und Nicht-Objekte
    werden übersprungen statt zu crashen — ein abgebrochener Schreibvorgang
    darf die zustellbare Historie nicht unlesbar machen.
    """
    path = journal_path(root)
    if not path.is_file():
        return []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    out: list[dict] = []
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict):
            out.append(rec)
    return out


def pending_deliveries(root: str | Path) -> list[dict]:
    """Offene pending-Einträge, älteste zuerst (Journal-Dateiordnung).

    Ableitung ohne Löschen: ein späterer resolved-Eintrag "schließt" den
    event_key; ein erneuter Fehlversuch nach Resolution öffnet ihn wieder
    (es zählt dann der neuere pending-Eintrag als Öffnungszeitpunkt).
    """
    open_items: list[dict] = []
    open_keys: set[str] = set()
    for rec in read_journal(root):
        key = rec.get("event_key")
        if not isinstance(key, str):
            continue
        kind = rec.get("kind")
        if kind == "pending":
            if key not in open_keys:
                open_keys.add(key)
                open_items.append(
                    {
                        "event_key": key,
                        "target": rec.get("target"),
                        "doc_sha": rec.get("doc_sha"),
                        "ts": rec.get("ts"),
                        "detail": rec.get("detail"),
                    }
                )
        elif kind == "resolved" and key in open_keys:
            open_keys.discard(key)
            open_items = [p for p in open_items if p["event_key"] != key]
    return open_items


def attempt_counts(root: str | Path) -> dict[str, int]:
    """Anzahl attempt-Einträge je event_key (Basis für die attempt-Nummer)."""
    counts: dict[str, int] = {}
    for rec in read_journal(root):
        key = rec.get("event_key")
        if rec.get("kind") == "attempt" and isinstance(key, str):
            counts[key] = counts.get(key, 0) + 1
    return counts


def next_attempt_number(counts: dict[str, int], key: str) -> int:
    """Nächste attempt-Nummer für einen event_key (zählt den Dict-Stand hoch)."""
    n = counts.get(key, 0) + 1
    counts[key] = n
    return n


def append_record(root: str | Path, record: dict) -> None:
    """Append-only Journal-Zeile, best-effort (Muster: _append_push_log).

    Ein Schreibfehler darf Ingest/Versand nicht abbrechen (fail-open), bleibt
    aber NICHT still: Ohne Zeile fehlt die Replay-Basis (Event ggf. verloren)
    bzw. die Resolution — die stderr-Warnung macht das sichtbar.
    """
    path = journal_path(root)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError as exc:
        print(
            f"WARNUNG: Webhook-Journal {path} nicht beschreibbar ({exc}) — "
            "dieser Versand ist NICHT replay-fähig protokolliert.",
            file=sys.stderr,
        )


def replay_one(
    root: str | Path,
    pending: dict,
    target: dict,
    entry,
    *,
    attempt: int,
    mode: str = "replay",
) -> dict:
    """Versendet EIN pending-Event frisch signiert und journalisiert den Versuch.

    Payload wird deterministisch aus dem Archiv-Entry rekonstruiert
    (``build_payload``, bewusst NICHT aus dem Journal — dort liegen keine
    Payloads). Die Signatur ist frisch: aktueller UNIX-Zeitstempel,
    HMAC-Schema unverändert. Erfolg → ``resolved``-Eintrag (mode "replay"
    bzw. "auto"), Fehlversuch → neuer ``pending``-Eintrag; beides nur
    angehängt, nie gelöscht.
    """
    res = _send_target(target, build_payload(entry), entry.doc_id)
    ok = res["status"] == "ok"
    key = pending["event_key"]
    append_record(
        root,
        {
            "kind": "attempt",
            "ts": _now_iso(),
            "target": pending["target"],
            "doc_sha": pending["doc_sha"],
            "event_key": key,
            "status": "ok" if ok else "error",
            "attempt": attempt,
            "detail": res["detail"],
        },
    )
    if ok:
        append_record(
            root,
            {"kind": "resolved", "ts": _now_iso(), "event_key": key,
             "mode": mode, "detail": res["detail"]},
        )
    else:
        append_record(
            root,
            {"kind": "pending", "ts": _now_iso(), "target": pending["target"],
             "doc_sha": pending["doc_sha"], "event_key": key, "detail": res["detail"]},
        )
    return {"url": pending["target"], "status": res["status"], "detail": res["detail"],
            "resolved": ok}


def dispatch(root: str | Path, entry, base_url: str | None = None) -> list[dict]:
    """Versendet den Entry an alle konfigurierten Ziele. Fail-open.

    Rückgabe: je Ziel EIN Status-Dict ``{"url", "status", "detail"}`` mit
    status ∈ {"ok", "failed"} (nur der Versand DIESES Entries; kein Ziel
    konfiguriert → leere Liste). Jeder Versuch wird im Zustell-Journal
    protokolliert; Fehlversuche erzeugen einen ``pending``-Eintrag.

    Zu Beginn werden zusätzlich max. ``AUTO_RETRY_LIMIT`` älteste offene
    pending-Einträge opportunistisch mitversendet (gleicher ThreadPool,
    Started zuerst): Zustellversuch + Journal-Buchhaltung (attempt, bei
    Erfolg ``resolved`` mode "auto", bei Fehler neuer ``pending``). Retries
    sind im Rückgabewert NICHT enthalten (der contract je Entry bleibt
    unverändert); sie werden auf stderr je Zeile ausgewiesen. Nur Ziele,
    die noch in webhooks.json konfiguriert sind, werden retries-fähig
    gesendet (Secret/Timeout aus der aktuellen Config).

    Parallel über einen begrenzten ThreadPool (MAX_WORKERS); Ergebnisse
    werden in Task-Reihenfolge gesammelt (deterministisch), die Batch-
    Laufzeit richtet sich nach dem langsamsten Ziel (Timeout), nicht nach
    der Summe.
    """
    targets = load_targets(root)
    if not targets:
        return []
    by_url = {t["url"]: t for t in targets}

    # Journal-State (tolerant) + opportunistischer Auto-Retry zu Beginn.
    counts = attempt_counts(root)
    open_pending = pending_deliveries(root)
    tasks = _collect_retries(root, open_pending[:AUTO_RETRY_LIMIT], by_url, base_url, counts)

    body = build_payload(entry, base_url=base_url)
    for t in targets:
        key = _event_key(entry.sha256, t["url"])
        tasks.append(
            {
                "target": t,
                "body": body,
                "doc_id": entry.doc_id,
                "doc_sha": entry.sha256,
                "event_key": key,
                "attempt": next_attempt_number(counts, key),
                "retry": False,
            }
        )
    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(tasks))) as pool:
        # map liefert Ergebnisse in Task-Reihenfolge (unabhängig von der
        # Fertigstellungs-Reihenfolge) und join't die Threads am Ende.
        results = list(pool.map(lambda tk: _send_target(tk["target"], tk["body"], tk["doc_id"]), tasks))

    current: list[dict] = []
    for tk, res in zip(tasks, results):
        ok = res["status"] == "ok"
        append_record(
            root,
            {
                "kind": "attempt",
                "ts": _now_iso(),
                "target": tk["target"]["url"],
                "doc_sha": tk["doc_sha"],
                "event_key": tk["event_key"],
                "status": "ok" if ok else "error",
                "attempt": tk["attempt"],
                "detail": res["detail"],
            },
        )
        if tk["retry"]:
            if ok:
                append_record(
                    root,
                    {"kind": "resolved", "ts": _now_iso(), "event_key": tk["event_key"],
                     "mode": "auto", "detail": res["detail"]},
                )
            else:
                append_record(
                    root,
                    {"kind": "pending", "ts": _now_iso(), "target": tk["target"]["url"],
                     "doc_sha": tk["doc_sha"], "event_key": tk["event_key"],
                     "detail": res["detail"]},
                )
            # Sichtbar (fail-open, niemals still): der Aufrufer kennt die
            # mitversendeten Retries nicht — sie stehen nur im stderr + Journal.
            mark = "OK" if ok else "FEHLER"
            print(
                f"webhook retry [{mark:6}] {tk['target']['url']}  {tk['doc_id']}  {res['detail']}",
                file=sys.stderr,
            )
        else:
            if not ok:
                append_record(
                    root,
                    {"kind": "pending", "ts": _now_iso(), "target": tk["target"]["url"],
                     "doc_sha": tk["doc_sha"], "event_key": tk["event_key"],
                     "detail": res["detail"]},
                )
            current.append(res)
    return current


def _collect_retries(
    root: str | Path,
    items: list[dict],
    by_url: dict[str, dict],
    base_url: str | None,
    counts: dict[str, int],
) -> list[dict]:
    """Baut Retry-Tasks (Älteste zuerst, Deckel bereits angewendet).

    Payload je pending-Eintrag aus dem Archiv-Entry (doc_sha → Entry);
    fehlt der Entry oder ist das Ziel nicht (mehr) konfiguriert, wird der
    Eintrag übersprungen und bleibt offen — ``replay`` meldet solche Fälle
    laut. Jeder Fehler hier ist fail-open: Auto-Retry darf den Ingest nie
    behindern (dann läuft eben nur der eigentliche Versand).
    """
    tasks: list[dict] = []
    entries: dict[str, Any] | None = None
    for p in items:
        target_url = p.get("target")
        doc_sha = p.get("doc_sha")
        key = p.get("event_key")
        if not (isinstance(target_url, str) and isinstance(doc_sha, str) and isinstance(key, str)):
            continue  # korrupte Journal-Zeile — unangetastet lassen
        target_cfg = by_url.get(target_url)
        if target_cfg is None:
            continue  # Ziel nicht (mehr) konfiguriert — unangetastet lassen
        if entries is None:
            try:
                from .gobd import ArchiveStore  # lazy: kein Import-Zyklus, keine Kosten ohne pending

                entries = {e.sha256: e for e in ArchiveStore(root).list_entries()}
            except Exception as exc:  # noqa: BLE001 — fail-open: ohne Index kein Retry
                print(
                    f"webhook retry: Archiv-Index nicht lesbar ({exc}) — Auto-Retry übersprungen.",
                    file=sys.stderr,
                )
                return []
        e = entries.get(doc_sha)
        if e is None:
            print(
                f"webhook retry: Entry {doc_sha} nicht im Index — übersprungen "
                "(bleibt pending; 'eah webhooks replay' meldet es laut).",
                file=sys.stderr,
            )
            continue
        tasks.append(
            {
                "target": target_cfg,
                "body": build_payload(e, base_url=base_url),
                "doc_id": e.doc_id,
                "doc_sha": p.get("doc_sha"),
                "event_key": key,
                "attempt": next_attempt_number(counts, key),
                "retry": True,
            }
        )
    return tasks
