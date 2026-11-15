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
  ausgewiesen — identische Semantik, kein Stillstand. Überlyße Anhänge
  (Default-Grenze wie das API-Body-Limit) werden VOR dem Dekodieren
  übersprungen und im Log ausgewiesen.
- **Socket-Timeout**: Verbindungs-/Lese-Timeouts (Default 60 s) machen
  Black-Hole-TCP unmöglich; ein Timeout ist ein normaler Poll-Fehler
  im Fail-open-Pfad (Log + nächster Poll), kein Crash.
- **Fail-open**: Netz-/IMAP-Fehler beenden den Dauerbetrieb nicht
  (Log + nächster Poll); keine Anhänge ⇒ Mail gilt als bearbeitet.

Kein Passwort als CLI-Flag (ps-Auslesung): nur EAH_IMAP_PASSWORD oder
--imap-password-file.
"""
from __future__ import annotations

import email
import email.utils
import imaplib
import json
import os
import select
import sys
import tempfile
import time
from dataclasses import dataclass, field
from email.message import Message
from pathlib import Path

# Nur diese Anhänge sind Rechnungs-Kandidaten; alles andere (Signaturen,
# Bilder, Dispo-PDFs ohne E-Rechnungs-XML) wird ignoriert.
MIN_POLL_INTERVAL_S = 10
_XML_TYPES = ("application/xml", "text/xml")
_PDF_TYPE = "application/pdf"

# Socket-Timeout für IMAP-Verbindung/Operationen (seit Python 3.9 an beide
# Konstruktoren durchreichbar). Ohne Timeout hängt Black-Hole-TCP (verlorene
# Pakete, tote NAT-Verbindungen) den Dauerbetrieb endlos auf.
DEFAULT_SOCKET_TIMEOUT_S = 60.0

# Anhangs-Größenlimit in MB — bewusst wie das API-Body-Limit (MAX_BODY_BYTES
# = 25 MB in webui.py). Größere Anhänge werden vor dem Dekodieren übersprungen.
DEFAULT_MAX_ATTACHMENT_MB = 25.0
IMAP_STATE_NAME = "imap-state.json"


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
    # Sekunden bis Socket-Timeout (IMAP-Konstruktor-Parameter, Default 60).
    socket_timeout: float = DEFAULT_SOCKET_TIMEOUT_S
    # Max. Anhangsgröße in MB; None = unbegrenzt (Tests/Integration).
    max_attachment_mb: float | None = DEFAULT_MAX_ATTACHMENT_MB
    # True → UIDVALIDITY/UIDNEXT-Zustand in imap-state.json statt nur \Seen.
    use_uid_state: bool = False
    # True → IMAP IDLE (RFC 2177) statt blindem time.sleep() zwischen Polls.
    use_idle: bool = False


def _decoded_size_estimate(part: Message) -> int | None:
    """Größe des dekodierten Anhangs schätzen, OHNE ihn zu dekodieren.

    Robuste Variante gegenüber den Alternativen: Der per-Mime-Part
    üblicherweise fehlende/vertrauenswürdige Content-Length-Header ist als
    Basis ungeeignet, und ein Größencheck erst NACH get_payload(decode=True)
    hätte den Body bereits komplett in den RAM verdoppelt — zu spät zum
    Sparen. Schätzung aus dem rohen (bereits im Speicher liegenden)
    Encoded-Payload: Base64 ⇒ len * 3/4 (Whitespace-Zeilenumbrüche machen
    die Schätzung leicht zu GROSS — konservativ), alle übrigen Encodings
    (7bit/8bit/quoted-printable/binary) dekodieren auf höchstens die
    Encoded-Länge. Liefert None, wenn kein String-Payload vorliegt (dann
    greift der Check nicht — das Limit ist ein RAM-Schutz, kein Sicherheits-
    feature).
    """
    raw = part.get_payload(decode=False)
    if not isinstance(raw, str):
        return None
    cte = (part.get("Content-Transfer-Encoding") or "").strip().lower()
    if cte == "base64":
        return len(raw) * 3 // 4
    return len(raw)


def extract_invoice_parts(
    msg: Message, max_mb: float | None = DEFAULT_MAX_ATTACHMENT_MB
) -> tuple[list[tuple[str, bytes]], list[dict]]:
    """XML-/PDF-Anhänge einer Mail als (dateiname, bytes); Rest ignoriert.

    Rückgabe: (parts, skipped). parts enthält die archivierbaren Anhänge,
    skipped Status-Dicts ``{"filename", "status": "skipped", "detail"}``
    für Anhänge über dem Größenlimit (gleiche Ergebnis-Form wie die
    skipped-Gründe aus ingest_parts, damit poll_once sie einheitlich
    zählt/loggt). Überlyße Anhänge werden VOR get_payload(decode=True)
    erkannt (siehe _decoded_size_estimate) und nicht dekodiert; max_mb=None
    schaltet das Limit ab.

    Der Content-Type ODER der Dateisuffix entscheidet ( viele Fachsoftware
    schickt .xml als application/octet-stream ). Doppelte Dateinamen werden
    mit Suffix eindeutig gemacht (rechnung.xml, rechnung-2.xml), damit der
    Store keine Namen kollidieren lässt.
    """
    parts: list[tuple[str, bytes]] = []
    skipped: list[dict] = []
    used: set[str] = set()
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = (part.get_filename() or "").strip()
        ctype = (part.get_content_type() or "").lower()
        is_xml = ctype in _XML_TYPES or fname.lower().endswith(".xml")
        is_pdf = ctype == _PDF_TYPE or fname.lower().endswith(".pdf")
        if not (is_xml or is_pdf):
            continue
        name = fname or ("anhang.xml" if is_xml else "anhang.pdf")
        if max_mb is not None:
            est = _decoded_size_estimate(part)
            if est is not None and est > int(max_mb * 1024 * 1024):
                skipped.append({
                    "filename": name, "status": "skipped",
                    "detail": (
                        f"Anhang über Limit (~{est / 1024 / 1024:.1f} MB > "
                        f"{max_mb:g} MB) — nicht dekodiert (RAM-Schutz)"
                    ),
                })
                continue
        payload = part.get_payload(decode=True)
        if not isinstance(payload, (bytes, bytearray)) or not payload:
            continue
        stem, dot, suffix = name.rpartition(".")
        candidate = name
        n = 2
        while candidate.lower() in used:
            candidate = f"{stem or name}-{n}.{suffix or 'bin'}"
            n += 1
        used.add(candidate.lower())
        parts.append((candidate, payload))
    return parts, skipped


def _load_known_shas(root: Path) -> set[str]:
    """SHA-256 aller archivierten Einträge (eine Index-Lesung)."""
    from .gobd import ArchiveStore

    return {e.sha256 for e in ArchiveStore(root).list_entries()}


def ingest_parts(
    root: Path, parts: list[tuple[str, bytes]], known_shas: set[str] | None = None
) -> list[dict]:
    """Anhänge archivieren — gleiche Semantik wie `eah archive put`.

    - PDF → ZUGFeRD-XML extrahieren, PDF als Leseträger persistieren
    - invalid ⇒ trotzdem archiviert (append-only) und als invalid gemeldet
    - Webhooks nur für echte Neuzugänge (Idempotenz, wie CLI put)
    - Einzelanhang-Fehler (z. B. Attachment ist gar kein XML) werden als
      Ergebnis ausgewiesen und brechen den Lauf nicht ab.

    known_shas: optionale, VOR der Runde geladene Menge der bereits
    archivierten SHA-256 (O(1) statt Index-Lesung je Mail — poll_once lädt
    sie EINMAL pro Poll-Zyklus und teilt sie über alle Mails). Die Menge
    wird in-place aktualisiert (live-Menge): frisch archivierte SHAs landen
    darin, damit Duplikate innerhalb derselben Runde keinen zweiten
    Webhook auslösen. None ⇒ die Menge wird hier selbst geladen (direkte
    Nutzung ohne poll_once, z. B. Tests).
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

    if known_shas is None:
        known_shas = _load_known_shas(root)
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
        is_new = entry.sha256 not in known_shas
        wh = dispatch_webhooks(root, entry) if is_new else []
        known_shas.add(entry.sha256)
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
        # Socket-Timeout gegen Black-Hole-TCP (seit Python 3.9 an beide
        # Konstruktoren); Timeout-Fehler sind normale Poll-Fehler (fail-open).
        timeout = self.cfg.socket_timeout
        if self.cfg.use_tls:
            self._c = imaplib.IMAP4_SSL(self.cfg.host, self.cfg.port, timeout=timeout)
        else:
            self._c = imaplib.IMAP4(self.cfg.host, self.cfg.port, timeout=timeout)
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

    def uid_validity(self) -> int | None:
        """Liest UIDVALIDITY des aktuell selektierten Ordners (None falls unbekannt)."""
        assert self._c is not None
        typ, data = self._c.response("UIDVALIDITY")
        if typ == "OK" and data and data[0]:
            try:
                raw = data[0].decode("ascii") if isinstance(data[0], bytes) else str(data[0])
                return int(raw.strip())
            except (ValueError, UnicodeDecodeError):
                return None
        return None

    def uids_since(self, last_uid: int) -> list[bytes]:
        """Alle UIDs strikt > last_uid (fängt RFC-3501 UID n:*-Eigenheit ab)."""
        assert self._c is not None
        typ, data = self._c.uid("SEARCH", f"UID {last_uid + 1}:*")
        if typ != "OK":
            raise RuntimeError(f"IMAP UID SEARCH fehlgeschlagen: {typ}")
        raw_uids = (data[0] or b"").split()
        out: list[tuple[int, bytes]] = []
        for u in raw_uids:
            try:
                val = int(u)
            except ValueError:
                continue
            if val > last_uid:
                out.append((val, u))
        out.sort(key=lambda item: item[0])
        return [u for _, u in out]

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

    def supports_idle(self) -> bool:
        """True, wenn der IMAP-Server RFC-2177 IDLE als Capability meldet."""
        if self._c is None:
            return False
        caps = getattr(self._c, "capabilities", ()) or ()
        return any(
            (c.decode("ascii", errors="ignore") if isinstance(c, bytes) else str(c)).upper() == "IDLE"
            for c in caps
        )

    def idle_wait(self, timeout: float = 300.0) -> bool:
        """Wartet per IMAP IDLE auf neue Nachrichten (True) oder Timeout (False)."""
        assert self._c is not None
        tag = self._c._new_tag()  # type: ignore[attr-defined]
        tag_bytes = tag if isinstance(tag, bytes) else str(tag).encode("ascii")
        self._c.send(tag_bytes + b" IDLE\r\n")
        cont = self._c.readline()
        if not cont.startswith(b"+"):
            raise RuntimeError(f"IMAP IDLE abgelehnt: {cont!r}")
        sock = self._c.socket()
        rlist, _, _ = select.select([sock], [], [], max(1.0, float(timeout)))
        pushed = bool(rlist)
        if pushed:
            # Mindestens eine untagged Push-Zeile (z. B. * 3 EXISTS) konsumieren
            self._c.readline()
        self._c.send(b"DONE\r\n")
        while True:
            line = self._c.readline()
            if not line or line.startswith(tag_bytes):
                break
        return pushed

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


def _mailbox_key(cfg: MailConfig) -> str:
    return f"{cfg.host}:{cfg.port}/{cfg.user}/{cfg.folder}"


def _load_uid_state(root: Path, key: str) -> tuple[int | None, int]:
    state_path = root / IMAP_STATE_NAME
    if not state_path.exists():
        return None, 0
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        entry = (data or {}).get(key) or {}
        uv = entry.get("uidvalidity")
        last_uid = int(entry.get("last_uid") or 0)
        return (int(uv) if uv is not None else None), last_uid
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None, 0


def _save_uid_state(root: Path, key: str, uidvalidity: int | None, last_uid: int) -> None:
    root.mkdir(parents=True, exist_ok=True)
    state_path = root / IMAP_STATE_NAME
    data: dict = {}
    if state_path.exists():
        try:
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, ValueError, json.JSONDecodeError):
            data = {}
    data[key] = {"uidvalidity": uidvalidity, "last_uid": last_uid}
    fd, tmp_name = tempfile.mkstemp(prefix=".imap-state-", suffix=".tmp", dir=str(root))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp_name, state_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def poll_once(cfg: MailConfig, root: str | Path, client: MailClient | None = None) -> PollSummary:
    """Ein Poll-Durchlauf: UNSEEN (oder UIDVALIDITY/UIDNEXT) lesen, Anhänge archivieren.

    IMAP-Fehler werden nicht abgefangen (watch()/Aufrufer entscheidet über
    Retry) — Einzel-Mail-Fehler landen in summary.errors.
    """
    own = client is None
    if own:
        client = MailClient(cfg)
        client.connect()
    assert client is not None
    summary = PollSummary()
    root_path = Path(root)
    mb_key = _mailbox_key(cfg)
    cur_uv: int | None = None
    prev_uv: int | None = None
    last_uid = 0
    max_uid = 0
    try:
        client.select()
        if cfg.use_uid_state:
            cur_uv = client.uid_validity()
            prev_uv, last_uid = _load_uid_state(root_path, mb_key)
            if prev_uv is not None and cur_uv is not None and cur_uv != prev_uv:
                _log(f"UIDVALIDITY geändert ({prev_uv} → {cur_uv}) — setze UID-Fortschritt zurück")
                last_uid = 0
            max_uid = last_uid
            target_uids = client.uids_since(last_uid)
        else:
            target_uids = client.unseen_uids()

        # known_shas EINMAL pro Poll-Zyklus laden und an alle Mails der Runde
        # teilen (O(N) statt O(N·M) Index-Lesungen); lazy — Mails ohne
        # anhängige Rechnungs-Anhänge verursachen keine Lesung.
        known_shas: set[str] | None = None
        for uid in target_uids:
            summary.mails += 1
            try:
                msg = client.fetch(uid)
                if msg is None:
                    summary.errors.append(f"Mail {uid.decode()}: nicht abholbar (FETCH)")
                else:
                    parts, skipped = extract_invoice_parts(msg, max_mb=cfg.max_attachment_mb)
                    for s in skipped:
                        summary.skipped += 1
                        _log(f"ÜBERSPRUNGEN {s['filename']}: {s.get('detail', '')}")
                    if not parts:
                        if not skipped:
                            _log(f"Mail {uid.decode()}: keine XML/PDF-Anhänge — übersprungen")
                    else:
                        if known_shas is None:
                            known_shas = _load_known_shas(root_path)
                        for r in ingest_parts(root_path, parts, known_shas=known_shas):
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
            if cfg.use_uid_state:
                try:
                    uid_int = int(uid)
                    if uid_int > max_uid:
                        max_uid = uid_int
                except ValueError:
                    pass
            if cfg.mark_seen:
                try:
                    client.mark_seen(uid)
                except Exception as exc:  # noqa: BLE001 — Flag-Fehler ≠ Verarbeitungsfehler
                    summary.errors.append(f"Mail {uid.decode()}: \\Seen nicht setzbar ({exc})")
        if cfg.use_uid_state and (max_uid != last_uid or cur_uv != prev_uv):
            _save_uid_state(root_path, mb_key, cur_uv, max_uid)
    finally:
        if own:
            client.close()
    return summary


def watch(cfg: MailConfig, root: str | Path, once: bool = False) -> int:
    """Dauerbetrieb (Polling oder IMAP IDLE) oder Einzeldurchlauf (--once).

    Fail-open: Ein fehlgeschlagener Durchlauf wird geloggt und (im
    Dauerbetrieb) im nächsten Intervall erneut versucht. Exit-Codes bei
    --once: 0 = Lauf ohne Fehler, 1 = es gab Fehler (Alert-Signal).
    """
    tls_note = "TLS" if cfg.use_tls else "ohne TLS"
    mode_note = "IDLE" if (cfg.use_idle and not once) else f"Intervall {cfg.interval}s"
    print(
        f"IMAP-Watcher: {cfg.user}@{cfg.host}:{cfg.port}/{cfg.folder} ({tls_note}), "
        f"{mode_note} → Archiv {root}"
        + ("  (Einzellauf)" if once else "")
    )
    while True:
        client: MailClient | None = None
        try:
            if cfg.use_idle and not once:
                client = MailClient(cfg)
                client.connect()
                s = poll_once(cfg, root, client=client)
            else:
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
            if client is not None and client.supports_idle():
                # RFC 2177 empfiehlt max. 29 Minuten pro IDLE-Befehl
                client.idle_wait(timeout=min(float(max(MIN_POLL_INTERVAL_S, cfg.interval)), 1740.0))
                continue
        except KeyboardInterrupt:
            return 0
        except Exception as exc:  # noqa: BLE001 — Netz/Störungen beenden den Betrieb nicht
            _log(f"FEHLER beim Pollen: {exc}")
            if once:
                return 1
        finally:
            if client is not None:
                client.close()
        time.sleep(max(MIN_POLL_INTERVAL_S, cfg.interval))


def _log(line: str, *, level: str = "info", **fields) -> None:
    from .logutil import emit_log

    emit_log("watch", line, level=level, **fields)
