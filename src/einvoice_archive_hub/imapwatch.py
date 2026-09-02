"""E-Mail-Eingang als Ingest-Quelle (ROADMAP v0.3): IMAP-Poller.

Design (bewusst konservativ, wie webhooks stdlib-only über imaplib/email):
- **Polling statt IDLE**: robust gegen Router-/Proxy-Timeouts, cron- und
  systemd-tauglich (`eah watch --once` = genau ein Durchlauf, Exit 1 bei
  Fehlern — als Alert-Signal für Cron-Mail).
- **\\Seen als Fortschrittszeiger**: nur UNSEEN-Nachrichten; nach der
  Verarbeitung (auch bei Fehlern — der Log bleibt sichtbar) wird \\Seen
  gesetzt, damit eine Mail nie endlos wiederholt wird.
- **Anhänge**: XML- und PDF-Anhänge laufen durch denselben Pfad wie
  `eah archive put` (ZUGFeRD-Extraktion, KoSIT-Pipeline, append-only
  Store, Webhooks). Invalide Belege werden archiviert und im Log
  ausgewiesen — identische Semantik, kein Stillstand.
- **Fail-open**: Netz-/IMAP-Fehler beenden den Dauerbetrieb nicht
  (Log + nächster Poll); keine Anhänge ⇒ Mail gilt als bearbeitet.

Kein Passwort als CLI-Flag (ps-Auslesung): nur EAH_IMAP_PASSWORD oder
--imap-password-file.
"""
from __future__ import annotations

import email
import email.utils
import imaplib
import sys
import time
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path

# Nur diese Anhänge sind Rechnungs-Kandidaten; alles andere (Signaturen,
# Bilder, Dispo-PDFs ohne E-Rechnungs-XML) wird ignoriert.
MIN_POLL_INTERVAL_S = 10
_XML_TYPES = ("application/xml", "text/xml")
_PDF_TYPE = "application/pdf"


@dataclass
class MailConfig:
    """Verbindungsparameter für den IMAP-Poller (Passwort nie loggen)."""

    host: str
    user: str
    password: str
    port: int = 993
    folder: str = "INBOX"
    use_tls: bool = True
    mark_seen: bool = True
    interval: int = 300


def extract_invoice_parts(msg: Message) -> list[tuple[str, bytes]]:
    """XML-/PDF-Anhänge einer Mail als (dateiname, bytes); Rest ignoriert.

    Der Content-Type ODER der Dateisuffix entscheidet ( viele Fachsoftware
    schickt .xml als application/octet-stream ). Doppelte Dateinamen werden
    mit Suffix eindeutig gemacht (rechnung.xml, rechnung-2.xml), damit der
    Store keine Namen kollidieren lässt.
    """
    out: list[tuple[str, bytes]] = []
    used: set[str] = set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            continue
        fname = (part.get_filename() or "").strip()
        ctype = (part.get_content_type() or "").lower()
        is_xml = ctype in _XML_TYPES or fname.lower().endswith(".xml")
        is_pdf = ctype == _PDF_TYPE or fname.lower().endswith(".pdf")
        if not (is_xml or is_pdf):
            continue
        name = fname or ("anhang.xml" if is_xml else "anhang.pdf")
        stem, dot, suffix = name.rpartition(".")
        candidate = name
        n = 2
        while candidate.lower() in used:
            candidate = f"{stem or name}-{n}.{suffix or 'bin'}"
            n += 1
        used.add(candidate.lower())
        out.append((candidate, payload))
    return out


def ingest_parts(root: Path, parts: list[tuple[str, bytes]]) -> list[dict]:
    """Anhänge archivieren — gleiche Semantik wie `eah archive put`.

    - PDF → ZUGFeRD-XML extrahieren, PDF als Leseträger persistieren
    - invalid ⇒ trotzdem archiviert (append-only) und als invalid gemeldet
    - Webhooks nur für echte Neuzugänge (Idempotenz, wie CLI put)
    - Einzelanhang-Fehler (z. B. Attachment ist gar kein XML) werden als
      Ergebnis ausgewiesen und brechen den Lauf nicht ab.
    """
    from .engine import ValidationEngine
    from .gobd import ArchiveStore
    from .indexer import extract_business
    from .webhooks import dispatch as dispatch_webhooks

    store = ArchiveStore(root)
    engine = ValidationEngine()
    try:
        from .viewer import HtmlRenderer

        renderer = HtmlRenderer()
    except FileNotFoundError:
        renderer = None

    known_shas = {e.sha256 for e in store.list_entries()}
    results: list[dict] = []
    for name, data in parts:
        pdf_bytes = None
        if data[:5] == b"%PDF-":
            from .zugferd import extract_from_pdf

            zx = extract_from_pdf(data)
            if not zx.has_xml or zx.xml_bytes is None:
                results.append({
                    "filename": name, "status": "skipped",
                    "detail": zx.errors[0] if zx.errors else "keine E-Rechnungs-XML im PDF",
                })
                continue
            pdf_bytes = data
            data = zx.xml_bytes
        try:
            res = engine.validate_bytes(data, source=f"imap:{name}")
        except Exception as exc:  # noqa: BLE001 — Kaputter Anhang darf den Lauf nicht beenden
            results.append({"filename": name, "status": "error", "detail": str(exc)[:200]})
            continue
        biz = extract_business(data)
        entry = store.store(
            data, res, business=biz, filename=name,
            render_view=renderer is not None, engine=renderer,
            pdf_bytes=pdf_bytes, pdf_filename=name if pdf_bytes else None,
        )
        wh = dispatch_webhooks(root, entry) if entry.sha256 not in known_shas else []
        for w in wh:
            if w["status"] != "ok":
                print(f"webhook FEHLER {w['url']}: {w['detail']}", file=sys.stderr)
        results.append({
            "filename": name, "status": "ok", "doc_id": entry.doc_id,
            "valid": entry.valid, "webhooks": len(wh),
        })
    return results


@dataclass
class PollSummary:
    """Ergebnis eines Poll-Durchlaufs (für Log-Zeile und Cron-Alert)."""

    mails: int = 0
    archived: int = 0
    invalid: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


class MailClient:
    """Dünne imaplib-Hülle — für Tests durch Fake-Implementierung ersetzbar."""

    def __init__(self, cfg: MailConfig):
        self.cfg = cfg
        self._c: imaplib.IMAP4 | None = None

    def connect(self) -> None:
        if self.cfg.use_tls:
            self._c = imaplib.IMAP4_SSL(self.cfg.host, self.cfg.port)
        else:
            self._c = imaplib.IMAP4(self.cfg.host, self.cfg.port)
        self._c.login(self.cfg.user, self.cfg.password)

    def select(self) -> None:
        # Read-write wegen \Seen; mit mark_seen=False bewusst read-only.
        assert self._c is not None
        self._c.select(self.cfg.folder, readonly=not self.cfg.mark_seen)

    def unseen_uids(self) -> list[bytes]:
        assert self._c is not None
        typ, data = self._c.uid("SEARCH", "UNSEEN")
        if typ != "OK":
            raise RuntimeError(f"IMAP SEARCH fehlgeschlagen: {typ}")
        return (data[0] or b"").split()

    def fetch(self, uid: bytes) -> Message | None:
        assert self._c is not None
        # UIDs aus SEARCH sind Dezimal-ASCII — decode ist hier sicher.
        typ, data = self._c.uid("FETCH", uid.decode("ascii"), "(RFC822)")
        if typ != "OK":
            return None
        for item in data:
            if isinstance(item, tuple) and item[1]:
                return email.message_from_bytes(item[1])
        return None

    def mark_seen(self, uid: bytes) -> None:
        assert self._c is not None
        self._c.uid("STORE", uid.decode("ascii"), "+FLAGS", "(\\Seen)")

    def close(self) -> None:
        if self._c is None:
            return
        try:
            self._c.close()
        except imaplib.IMAP4.error:
            pass  # z. B. bei read-only-Selektion ohne Änderungen — kein Fehlerfall
        try:
            self._c.logout()
        except imaplib.IMAP4.error:
            pass
        self._c = None


def poll_once(cfg: MailConfig, root: str | Path, client: MailClient | None = None) -> PollSummary:
    """Ein Poll-Durchlauf: UNSEEN lesen, Anhänge archivieren, \\Seen setzen.

    IMAP-Fehler werden nicht abgefangen (watch()/Aufrufer entscheidet über
    Retry) — Einzel-Mail-Fehler landen in summary.errors.
    """
    own = client is None
    if own:
        client = MailClient(cfg)
        client.connect()
    assert client is not None
    summary = PollSummary()
    try:
        client.select()
        for uid in client.unseen_uids():
            summary.mails += 1
            try:
                msg = client.fetch(uid)
                if msg is None:
                    summary.errors.append(f"Mail {uid.decode()}: nicht abholbar (FETCH)")
                else:
                    parts = extract_invoice_parts(msg)
                    if not parts:
                        _log(f"Mail {uid.decode()}: keine XML/PDF-Anhänge — übersprungen")
                    else:
                        for r in ingest_parts(Path(root), parts):
                            if r["status"] == "ok":
                                summary.archived += 1
                                if not r["valid"]:
                                    summary.invalid += 1
                                _log(
                                    f"archiviert {r['doc_id']} aus {r['filename']} "
                                    f"({'OK' if r['valid'] else 'INVALID'})"
                                )
                            elif r["status"] == "skipped":
                                summary.skipped += 1
                                _log(f"ÜBERSPRUNGEN {r['filename']}: {r.get('detail', '')}")
                            else:
                                summary.errors.append(f"{r['filename']}: {r.get('detail', r['status'])}")
            except Exception as exc:  # noqa: BLE001 — Einzel-Mail-Fehler killt den Poll nicht
                summary.errors.append(f"Mail {uid.decode()}: {exc}")
            if cfg.mark_seen:
                try:
                    client.mark_seen(uid)
                except Exception as exc:  # noqa: BLE001 — Flag-Fehler ≠ Verarbeitungsfehler
                    summary.errors.append(f"Mail {uid.decode()}: \\Seen nicht setzbar ({exc})")
    finally:
        if own:
            client.close()
    return summary


def watch(cfg: MailConfig, root: str | Path, once: bool = False) -> int:
    """Dauerbetrieb (Polling) oder Einzeldurchlauf (--once → cron-tauglich).

    Fail-open: Ein fehlgeschlagener Durchlauf wird geloggt und (im
    Dauerbetrieb) im nächsten Intervall erneut versucht. Exit-Codes bei
    --once: 0 = Lauf ohne Fehler, 1 = es gab Fehler (Alert-Signal).
    """
    tls_note = "TLS" if cfg.use_tls else "ohne TLS"
    print(
        f"IMAP-Watcher: {cfg.user}@{cfg.host}:{cfg.port}/{cfg.folder} ({tls_note}), "
        f"Intervall {cfg.interval}s → Archiv {root}"
        + ("  (Einzellauf)" if once else "")
    )
    while True:
        try:
            s = poll_once(cfg, root)
            if s.mails or s.errors:
                _log(
                    f"Durchlauf: {s.mails} Mail(s), {s.archived} archiviert "
                    f"({s.invalid} invalid), {len(s.errors)} Fehler"
                )
            for err in s.errors:
                _log(f"FEHLER: {err}")
            if once:
                return 0 if s.ok else 1
        except KeyboardInterrupt:
            return 0
        except Exception as exc:  # noqa: BLE001 — Netz/Störungen beenden den Betrieb nicht
            _log(f"FEHLER beim Pollen: {exc}")
            if once:
                return 1
        time.sleep(max(MIN_POLL_INTERVAL_S, cfg.interval))


def _log(line: str) -> None:
    print(f"[watch] {line}", flush=True)
