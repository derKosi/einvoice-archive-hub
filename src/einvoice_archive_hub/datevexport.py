"""DATEV accounting:documents-Weiterleitung valider Belege (ROADMAP v0.3).

Offline-first, zwei Fähigkeiten:

1. **Bundle-Export** (``eah … export-datev``): deterministisch, ohne
   Zugangsdaten — ``<root>/datev-export/`` mit Kopien der Original-XML
   (nur valide Belege), optional ZUGFeRD-PDFs, ``manifest.csv``,
   ``SHA256SUMS`` und ``chain-report.json``.
2. **Optionaler Live-Push** (``--push``) an die DATEV accounting:documents-API
   (Belege-online-Posteingang der Kanzlei). Auth via OAuth2 Authorization-Code
   ist bewusst NICHT Teil dieses Moduls — ein Bearer-Token wird von außen
   entgegen genommen (``EAH_DATEV_TOKEN`` / ``--token-file``), siehe
   ``docs/datev-export.md``.

Design-Entscheidungen (bewusst):

- **Nur valide Belege**: ``valid=True`` ist die Schwelle für Export UND Push —
  invalide Belege gehören nicht in die Finanzbuchhaltung der Kanzlei.
- **Upload-Name = SHA-256** (``<sha256>.xml`` / ``<pdf_sha256>.pdf``): Original-
  dateinamen kollidieren im Accounting regelmäßig („rechnung.xml" von vielen
  Lieferanten) und würden DATEVs Duplicate-Prüfung (#DCO01253 = gleicher Name +
  Dokumenttyp) auf legitime, verschiedene Belege auslösen. Mit SHA-256-Namen
  bedeutet #DCO01253 exakt „dieser Bytestrom wurde bereits übertragen" — das
  ist ein Idempotenz-Signal (Status ``duplicate``), kein Fehler. Die menschen-
  lesbaren Kontextdaten stehen im DATEV-``note`` und im ``manifest.csv``.
- **Index bleibt unangetastet**: ``business`` ist Teil des Entry-Hash
  (``gobd.ArchiveEntry.compute_hash``) — jede nachträgliche Beschreibung würde
  die gesamte Hash-Kette brechen. Push-Ergebnisse stehen ausschließlich im
  append-only ``datev-push-log.jsonl`` (niemals Zugangsdaten hinein).
- **Per-Datei, nicht per-Entry**: XML und (bei ``--include-pdf``) PDF sind
  getrennte Übertragungen mit eigenem Log-Eintrag — ein PDF-only-Fehler ist
  einzeln wiederholbar, ohne das XML erneut zu senden.
- **Kein Retry-Queue** (gleiche Philosophie wie webhooks.py): ein Lauf,
  sichtbare Status je Datei, der nächste Lauf überspringt Bekanntes.
- **base_url nur mit Freigabe außerhalb von HTTPS**: Abweichende API-Basen
  (Sandbox/Test/Mock) sind häufig plain HTTP — der Push startet daher nur
  mit expliziter Freigabe (``--insecure-base-url`` bzw.
  ``EAH_DATEV_INSECURE_BASE_URL=1``); ohne Freigabe bricht der Preflight
  vor dem ersten Netzaufruf ab (Exit 2), bei Freigabe läuft eine laute
  stderr-WARNUNG mit. Offensichtlich kaputte URLs (kein http(s)-Schema,
  kein Host) sind immer ein Preflight-Fehler.
- **Redirect-Hops unter demselben Gate**: CPython urllib folgt https→http-
  Redirects still — das Gate auf die base_url allein sähe nur die erste
  URL. Der eigene Redirect-Handler (``_GatedRedirectHandler``) prüft daher
  JEDEN Hop gegen dieselben Regeln: https ok; http nur mit Freigabe +
  lauter stderr-WARNUNG; alles andere (kaputtes Ziel) → Abbruch mit klarer
  Meldung. Kein stiller Downgrade.
- **Keine neuen Dependencies** (stdlib ``urllib``/``uuid``/``csv``/``json``).
"""
from __future__ import annotations

import csv
import json
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

BASE_URL = "https://accounting-documents.api.datev.de/platform/v2"
CONFIG_FILE = "datev.json"
EXPORT_DIR_NAME = "datev-export"
PUSH_LOG_NAME = "datev-push-log.jsonl"
MANIFEST_NAME = "manifest.csv"
# Env-Freigabe für eine Nicht-HTTPS-base_url (Konfig-Pfad datev.json);
# CLI-Pfad: --insecure-base-url (siehe cli.py). Beide wirken gleich.
INSECURE_BASE_URL_ENV = "EAH_DATEV_INSECURE_BASE_URL"
# DATEV-Limit je Datei (öffentlich dokumentiert); als Konstante, damit Tests
# und abweichende Umgebungen (Sandbox) nicht am Wert hängen.
MAX_DOCUMENT_BYTES = 20 * 1024 * 1024
DEFAULT_TIMEOUT_S = 30.0
# Duplicate-Erkennung über Body-Marker statt Statuscode: der offizielle
# HTTP-Status für #DCO01253 ist in der öffentlich zugänglichen Referenz nicht
# verifizierbar — der Fehlercode im Body ist es (case-insensitive).
DUPLICATE_MARKERS = ("dco01253", "duplicatefilefault")

# (Spaltenname, Beschreibung) — Vorbild INDEX_FIELDS in z7export.py; hier kein
# index.xml, daher zwei statt drei Elemente je Tuple.
MANIFEST_FIELDS: list[tuple[str, str]] = [
    ("doc_id", "Eindeutige Dokument-ID (SHA-256-Präfix, 16 Hexzeichen)"),
    ("sha256", "SHA-256 der Original-XML (= Upload-Dateiname <sha256>.xml)"),
    ("document_type", "DATEV-Belegtyp (aus datev.json; leer, wenn nicht konfiguriert)"),
    ("doc_type", "Erkannter Belegtyp im Archiv (Invoice/CreditNote/CII-Invoice)"),
    ("invoice_number", "Rechnungsnummer (BT-1)"),
    ("issue_date", "Rechnungsdatum (BT-2, ISO 8601)"),
    ("due_date", "Fälligkeitsdatum (BT-9, ISO 8601)"),
    ("currency", "Währung (BT-5)"),
    ("net_amount", "Nettobetrag (BT-131)"),
    ("tax_amount", "Steuerbetrag gesamt (BT-110)"),
    ("total_amount", "Bruttobetrag (BT-112)"),
    ("supplier_name", "Verkäufername (BT-27)"),
    ("buyer_name", "Käufername (BT-44)"),
    ("supplier_vat_id", "USt-IdNr. Verkäufer (BT-31/BT-32)"),
    ("buyer_vat_id", "USt-IdNr. Käufer (BT-47/BT-48)"),
    ("filename", "Original-Dateiname bei Aufnahme"),
    ("xml_file", "Pfad der Original-XML im Bundle (belege/<sha256>.xml)"),
    ("pdf_file", "Pfad des PDF-Leseträgers im Bundle, wenn vorhanden"),
]


@dataclass(frozen=True)
class DatevConfig:
    """Normalisierte Konfiguration aus datev.json + CLI-Overrides."""

    client_id: str | None = None
    document_types: dict = field(default_factory=dict)  # doc_type -> DATEV-Belegtyp
    default_document_type: str | None = None
    category: str | None = None
    folder: str | None = None
    register: str | None = None
    note_prefix: str | None = None
    base_url: str = BASE_URL
    timeout: float = DEFAULT_TIMEOUT_S

    def document_type_for(self, doc_type: str | None) -> str | None:
        """doc_type → DATEV-Belegtyp; explizites Mapping schlägt den Default.

        ``None`` = nicht konfigurierbar (Preflight fängt das vor dem Push ab).
        """
        if doc_type and doc_type in self.document_types:
            return self.document_types[doc_type]
        return self.default_document_type


def load_config(
    root: str | Path,
    *,
    client_id: str | None = None,
    document_type: str | None = None,
    base_url: str | None = None,
) -> DatevConfig:
    """Liest datev.json aus dem (Mandanten-)Root; tolerant bei Fehlern.

    Eine fehlende/kaputte Config ist wie bei webhooks.json kein harter Fehler —
    sie resultiert in Defaults; die Push-Pflichtfelder prüft ``preflight`` mit
    klaren Meldungen. Flags haben Vorrang; ``document_type`` setzt die GESAMTE
    Zuordnung auf einen Wert (alle Belege erhalten denselben Belegtyp).
    """
    raw: dict = {}
    path = Path(root) / CONFIG_FILE
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                raw = data
        except (OSError, ValueError):
            raw = {}

    def _s(key: str) -> str | None:
        v = raw.get(key)
        return v.strip() if isinstance(v, str) and v.strip() else None

    doc_types: dict = {}
    dt_raw = raw.get("document_types")
    if isinstance(dt_raw, dict):
        for k, v in dt_raw.items():
            if isinstance(k, str) and isinstance(v, str) and v.strip():
                doc_types[k] = v.strip()

    timeout = DEFAULT_TIMEOUT_S
    if isinstance(raw.get("timeout"), (int, float)) and raw["timeout"] > 0:
        timeout = float(raw["timeout"])

    return DatevConfig(
        client_id=client_id or _s("client_id"),
        # --document-type ersetzt das gesamte Mapping (dokumentierte Semantik).
        document_types={} if document_type else doc_types,
        default_document_type=document_type or _s("default_document_type"),
        category=_s("category"),
        folder=_s("folder"),
        register=_s("register"),
        note_prefix=_s("note_prefix"),
        base_url=base_url or _s("base_url") or BASE_URL,
        timeout=timeout,
    )


def select_entries(store) -> list:
    """Valide Belege in Index-Reihenfolge (deterministisch)."""
    return store.query(valid=True)


# ---------- Bundle-Export ----------


def export_datev(store, out_dir: str | Path | None = None, *, include_pdf: bool = False, cfg: DatevConfig | None = None) -> Path:
    """Erzeugt das DATEV-Bundle im Archiv-Root (oder gegebenem Pfad).

    Überschneidend statt löschend (wie export_audit_bundle) — append-only-Spirit.
    Fehlende Blobs sind keine stillen Löcher: sie werden in chain-report.json
    unter ``missing_blobs`` gemeldet (GoBD: Verfügbarkeit nachweisen, nicht
    verschweigen).
    """
    out = Path(out_dir) if out_dir else store.root / EXPORT_DIR_NAME
    out.mkdir(parents=True, exist_ok=True)
    belege_dir = out / "belege"
    belege_dir.mkdir(parents=True, exist_ok=True)
    cfg = cfg or DatevConfig()
    entries = select_entries(store)

    missing: list[dict] = []
    xml_copied = 0
    pdf_copied = 0
    rows: list[list[str]] = []

    for e in entries:
        biz = e.business or {}
        xml_name = f"{e.sha256}.xml"
        blob = store.blobs / xml_name
        if blob.exists():
            shutil.copy2(blob, belege_dir / xml_name)
            xml_copied += 1
        else:
            missing.append({"doc_id": e.doc_id, "kind": "xml", "expected": f"blobs/{xml_name}"})

        pdf_name = ""
        if include_pdf and biz.get("pdf_blob"):
            pdf_sha = str(biz.get("pdf_sha256") or Path(str(biz["pdf_blob"])).stem)
            pdf_name = f"{pdf_sha}.pdf"
            pdf_blob = store.root / str(biz["pdf_blob"])
            if pdf_blob.exists():
                shutil.copy2(pdf_blob, belege_dir / pdf_name)
                pdf_copied += 1
            else:
                missing.append({"doc_id": e.doc_id, "kind": "pdf", "expected": str(biz["pdf_blob"])})

        rows.append(
            [_field_value(e, name, xml_name=xml_name, pdf_name=pdf_name, cfg=cfg) for name, _ in MANIFEST_FIELDS]
        )

    # ---------- manifest.csv (wie z7export: Semikolon, UTF-8) ----------
    manifest = out / MANIFEST_NAME
    with manifest.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter=";", quoting=csv.QUOTE_MINIMAL)
        w.writerow([name for name, _ in MANIFEST_FIELDS])
        w.writerows(rows)

    # ---------- SHA256SUMS über alle Bundle-Belege ----------
    belege = sorted(belege_dir.glob("*"))
    (out / "SHA256SUMS").write_text(
        "".join(f"{_sha_file(p)}  {p.name}\n" for p in belege), encoding="utf-8"
    )

    # ---------- chain-report ----------
    ok, err = store.verify_chain()
    report = {
        "generated_at": _now(),
        "chain_ok": ok,
        "chain_error": err,
        "entry_count": len(store.list_entries()),
        "valid_count": len(entries),
        "belege_count": xml_copied,
        "pdf_count": pdf_copied,
        "include_pdf": include_pdf,
        "missing_blobs": missing,
        "document_types_configured": bool(cfg.document_types or cfg.default_document_type),
    }
    (out / "chain-report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return out


def _field_value(e, name: str, *, xml_name: str, pdf_name: str, cfg: DatevConfig) -> str:
    """Manifest-Zellenwert; Mengenlehre bewusst einfach (Text, leer = unbekannt)."""
    if name == "document_type":
        return cfg.document_type_for((e.business or {}).get("doc_type")) or ""
    if name == "doc_type":
        return str((e.business or {}).get("doc_type") or "")
    if name == "xml_file":
        return f"belege/{xml_name}"
    if name == "pdf_file":
        return f"belege/{pdf_name}" if pdf_name else ""
    if hasattr(e, name) and not name.startswith("_"):
        v = getattr(e, name)
        if v is not None:
            return str(v).lower() if isinstance(v, bool) else str(v)
    return str((e.business or {}).get(name, "") or "")


def _sha_file(p: Path) -> str:
    import hashlib

    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------- Push (accounting:documents) ----------


@dataclass
class PushItem:
    """Ergebnis je Datei (nicht je Entry — PDF ist eine eigene Übertragung)."""

    doc_id: str
    sha256: str
    kind: str  # "xml" | "pdf"
    upload_name: str
    status: str  # pushed|duplicate|skipped|error|would-push|would-skip
    detail: str = ""


@dataclass
class PushReport:
    """Aggregat für Log, CLI-Zusammenfassung und Exit-Code."""

    items: list[PushItem] = field(default_factory=list)
    dry_run: bool = False

    @property
    def errors(self) -> list[PushItem]:
        return [i for i in self.items if i.status == "error"]

    @property
    def exit_code(self) -> int:
        # duplicate/skipped sind KEIN Fehler (Idempotenz-Signal bzw. erwünscht).
        return 1 if self.errors else 0


def build_metadata(entry, cfg: DatevConfig, *, upload_name: str) -> dict:
    """DATEV-Metadaten je Beleg (Pflicht: document_type; Rest optional).

    Die category/folder/register-Hierarchie darf nur vollständig sein —
    unvollständige Ebenen werden still verworfen (nicht invalid), wie von der
    API verlangt. Das ``note`` kompensiert den nichtssagenden SHA-256-Namen.
    """
    biz = entry.business or {}
    dt = cfg.document_type_for(biz.get("doc_type"))
    meta: dict = {"document_type": dt}

    note_parts = [
        p
        for p in (
            cfg.note_prefix,
            biz.get("invoice_number"),
            biz.get("supplier_name"),
            biz.get("issue_date"),
        )
        if p
    ]
    if note_parts:
        meta["note"] = " — ".join(str(p) for p in note_parts)

    if cfg.category:
        meta["category"] = cfg.category
        if cfg.folder:
            meta["folder"] = cfg.folder
            if cfg.register:
                meta["register"] = cfg.register
    return meta


def build_multipart(*, filename: str, content_type: str, file_bytes: bytes, metadata: dict) -> tuple[str, bytes]:
    """Multipart-Body für POST /clients/{id}/documents (rein, stdlib-only).

    Rückgabe: (Content-Type-Header inkl. Boundary, Body). Die ``metadata``-
    Teil-Nutzdaten sind sortiert/deterministisch (getestet); der Boundary ist
    pro Aufruf frisch (uuid4), die Dateinamen sind ASCII (SHA-256-Namen) —
    daher bewusst kein RFC-2231-``filename*``.
    """
    boundary = uuid.uuid4().hex
    meta_json = json.dumps(metadata, ensure_ascii=False, sort_keys=True).encode("utf-8")
    file_head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n"
    ).encode()
    meta_head = (
        f"\r\n--{boundary}\r\n"
        'Content-Disposition: form-data; name="metadata"\r\n'
        "Content-Type: application/json\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    body = file_head + file_bytes + meta_head + meta_json + tail
    return f"multipart/form-data; boundary={boundary}", body


class _GatedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prüft JEDEN Redirect-Hop gegen dieselben base_url-Gate-Regeln.

    CPython folgt https→http-Redirects still (kein Downgrade-Schutz) — das
    base_url-Gate (``base_url_preflight``) sieht nur die erste URL. Diese
    Handler-Klasse greift deshalb VOR jedem Folgerequest ein:

    - https-Ziel: normal folgen.
    - http-Ziel: nur mit expliziter Freigabe (``allow_insecure``), mit
      lauter stderr-WARNUNG je Hop.
    - alles andere (kein Schema/Host): Abbruch mit klarer Meldung.

    Verstöße werden als ``BaseUrlError`` geworfen (kein stiller Downgrade,
    kein Rückfall auf die Redirect-Antwort).
    """

    def __init__(self, allow_insecure: bool = False):
        self.allow_insecure = allow_insecure

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 — Signatur wie Basisklasse
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise BaseUrlError(
                f"Redirect-Ziel {newurl!r} ist keine gültige http(s)-URL — Hop abgelehnt "
                "(gleiche Regel wie das base_url-Gate; kein stiller Downgrade)."
            )
        if parsed.scheme != "https":
            if not self.allow_insecure:
                raise BaseUrlError(
                    f"Redirect-Downgrade auf nicht-HTTPS {newurl!r} abgelehnt — "
                    "Freigabe nötig: --insecure-base-url bzw. "
                    f"{INSECURE_BASE_URL_ENV}=1 (dieselbe Regel wie für die base_url)."
                )
            print(
                f"WARNUNG: DATEV-Push folgt Redirect auf nicht-HTTPS {newurl!r} — "
                "Token und Belege laufen unverschlüsselt (explizit freigegeben).",
                file=sys.stderr,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener(allow_insecure: bool) -> urllib.request.OpenerDirector:
    """Opener-Factory (Test-Seam): Gated-Redirect-Handler statt Default."""
    return urllib.request.build_opener(_GatedRedirectHandler(allow_insecure=allow_insecure))


def _http_request(
    method: str,
    url: str,
    *,
    headers: dict | None = None,
    body: bytes | None = None,
    timeout: float = DEFAULT_TIMEOUT_S,
    allow_insecure: bool = False,
) -> tuple[int, bytes]:
    """Einziger Netz-Seam dieses Moduls (Tests ersetzen ihn via monkeypatch).

    Redirect-Hops laufen über ``_GatedRedirectHandler`` — ein Downgrade auf
    nicht-HTTPS ohne Freigabe bricht den Request mit ``BaseUrlError`` ab
    (kein stiller Folgen). HTTP-Fehlerstatus wird als ``(code, body)``
    zurückgegeben (kein Raise), damit _classify den Body auf Duplicate-
    Marker prüfen kann; URLError/Timeout/DNS propagieren bewusst (Aufrufer
    stuft als "error" ein).
    """
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with _build_opener(allow_insecure).open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read()
        except Exception:  # noqa: BLE001 — Body-Lesung darf den Status nicht überdecken
            err_body = b""
        return exc.code, err_body


def _classify(status_code: int, body: bytes) -> tuple[str, str]:
    """→ (status, detail). Duplicate per Body-Marker, statuscode-unabhängig."""
    text = body.decode("utf-8", errors="replace")
    low = text.lower()
    if any(marker in low for marker in DUPLICATE_MARKERS):
        snippet = text.strip()[:160]
        return "duplicate", f"HTTP {status_code} bereits vorhanden: {snippet}" if snippet else f"HTTP {status_code} bereits vorhanden"
    if 200 <= status_code < 300:
        return "pushed", f"HTTP {status_code}"
    snippet = " ".join(text.split())[:160]
    return "error", f"HTTP {status_code} {snippet}".strip()


def _load_push_log(log_path: Path) -> set:
    """Menge der bereits übertragenen SHA-256 (letzter Status pushed/duplicate).

    Tolerant wie der Index-Lesepfad: kaputte Zeilen werden übersprungen statt
    zu crashen; Zeitstempel werden bewusst NICHT geparst (3.9-kompatibel).
    """
    done: set = set()
    if not log_path.is_file():
        return done
    try:
        lines = log_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return done
    for line in lines:
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        sha = rec.get("sha256")
        if isinstance(sha, str) and rec.get("status") in ("pushed", "duplicate"):
            done.add(sha)
    return done


def _append_push_log(log_path: Path, record: dict) -> None:
    """Append-only JSONL, best-effort — ein Log-Schreibfehler darf den
    Übertragungs-Lauf nicht abbrechen (der Status wurde bereits ermittelt).

    Der Fehler bleibt aber NICHT still: Ohne Log-Eintrag fehlt die
    Idempotenz-Basis — der nächste Lauf würde die Datei als noch nicht
    übertragen sehen und erneut pushen (Doppel-Push-Risiko).
    """
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
    except OSError as exc:
        print(
            f"WARNUNG: Push-Log {log_path} nicht beschreibbar ({exc}) — "
            "Übertragung läuft weiter, aber dieser Lauf ist NICHT "
            "idempotent protokolliert (Doppel-Push beim nächsten Lauf möglich).",
            file=sys.stderr,
        )


class BaseUrlError(ValueError):
    """base_url-Verstoß (kaputt oder nicht freigegebenes Nicht-HTTPS).

    Wird von push_entries VOR dem ersten Netzaufruf geworfen; die CLI
    prüft dieselbe Logik bereits im Preflight (Exit 2). Während des Laufs
    kann der Fehler zusätzlich aus dem Redirect-Gate entstehen (Hop auf
    nicht freigegebenes Nicht-HTTPS) — er wird je Datei als "error"
    sichtbar, nie still verschluckt.
    """


def base_url_preflight(cfg: DatevConfig, *, allow_insecure: bool = False) -> list[str]:
    """base_url-Verstöße VOR dem ersten Netzaufruf (deutsche Meldungen).

    Offensichtlich kaputte URLs (kein http(s)-Schema, kein Host) sind immer
    Fehler. Nicht-HTTPS ist ein Fehler, außer explizit freigegeben
    (``--insecure-base-url`` bzw. ``EAH_DATEV_INSECURE_BASE_URL=1``) —
    abweichende API-Basen für Sandbox/Test/Mock sind häufig plain HTTP.
    """
    url = cfg.base_url
    parsed = urllib.parse.urlparse(url or "")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return [
            f"kaputte base_url {url!r} — https://<host>/… erwartet "
            "(datev.json: base_url bzw. --base-url)"
        ]
    if parsed.scheme != "https" and not allow_insecure:
        return [
            f"base_url {url!r} nutzt kein https — bewusste Freigabe nötig: "
            f"--insecure-base-url bzw. {INSECURE_BASE_URL_ENV}=1 "
            "(sonst Abbruch vor dem ersten Netzaufruf)"
        ]
    return []


def _warn_insecure_base_url(cfg: DatevConfig) -> None:
    """Laute stderr-WARNUNG beim freigegebenen Nicht-HTTPS-Push (einmal je Lauf)."""
    print(
        f"WARNUNG: DATEV-Push an nicht-HTTPS base_url {cfg.base_url!r} — "
        "Token und Belege laufen unverschlüsselt (explizit freigegeben).",
        file=sys.stderr,
    )


def preflight(cfg: DatevConfig, entries: list) -> list[str]:
    """Config-Lücken VOR dem ersten Netzaufruf (deutsche Fehlermeldungen).

    Ziel: kein Teil-Push unter falschem/fehlendem Belegtyp. Ein leerer
    ``business``-Dicts ist möglich (Parser-Lauf ohne Strukturdaten) — auch
    dafür braucht es dann ``default_document_type``.
    """
    errs: list[str] = []
    if not cfg.client_id:
        errs.append(
            "keine DATEV client-id konfiguriert (datev.json: client_id oder --client-id, Format <BeraterNr>-<MandantNr>)"
        )
    doc_types = {(e.business or {}).get("doc_type") or None for e in entries}
    if None in doc_types and not cfg.default_document_type:
        errs.append(
            "mindestens ein Beleg ohne erkennbaren doc_type — "
            "default_document_type in datev.json oder --document-type nötig"
        )
    for dt in sorted(dt for dt in doc_types if dt):
        if not cfg.document_types.get(dt) and not cfg.default_document_type:
            errs.append(
                f"keine document_type-Zuordnung für doc_type {dt!r} "
                "(datev.json: document_types oder --document-type)"
            )
    return errs


def push_entries(
    store,
    cfg: DatevConfig,
    token: str,
    *,
    include_pdf: bool = False,
    force_all: bool = False,
    dry_run: bool = False,
    log_path: Path | None = None,
    allow_insecure: bool = False,
) -> PushReport:
    """Überträgt valide Belege an accounting:documents (oder plant in dry_run).

    Sequenziell, je Datei ein Status; bereits Übertragenes (Push-Log:
    pushed/duplicate) wird übersprungen, ``force_all`` übersteuert das.
    Je Versuch (pushed/duplicate/error) wird eine Log-Zeile geschrieben —
    auch Fehler bleiben damit auditierbar. dry_run: kein Netz, kein Log.

    base_url-Gate: kaputte oder nicht freigegebene Nicht-HTTPS-URLs werfen
    ``BaseUrlError`` VOR dem ersten Netzaufruf (Freigabe via
    ``allow_insecure`` = --insecure-base-url / EAH_DATEV_INSECURE_BASE_URL);
    bei freigegebenem Nicht-HTTPS läuft eine laute stderr-WARNUNG. Das Gate
    gilt für den ganzen Push-Auftrag — auch für dry_run, damit der Plan
    nicht aus einer Konfiguration erzeugt wird, die der echte Lauf
    zurückweisen würde — und dank _GatedRedirectHandler für JEDEN Redirect-
    Hop derselben Übertragung (kein stiller Downgrade mitten im Lauf).
    """
    problems = base_url_preflight(cfg, allow_insecure=allow_insecure)
    if problems:
        raise BaseUrlError("; ".join(problems))
    if urllib.parse.urlparse(cfg.base_url).scheme != "https":
        _warn_insecure_base_url(cfg)

    report = PushReport(dry_run=dry_run)
    entries = select_entries(store)
    # Das Log wird auch im dry_run gelesen (nur Lesen ist harmlos): "would-skip"
    # soll zeigen, was der echte Lauf überspringen würde. force_all übersteuert.
    already = set() if force_all else (_load_push_log(log_path) if log_path else set())

    for e in entries:
        biz = e.business or {}
        files: list[tuple[str, str, str, str, bytes | None]] = [
            ("xml", e.sha256, f"{e.sha256}.xml", "application/xml", store.get_blob(e.sha256))
        ]
        if include_pdf and biz.get("pdf_blob"):
            pdf_blob_rel = str(biz["pdf_blob"])
            pdf_sha = str(biz.get("pdf_sha256") or Path(pdf_blob_rel).stem)
            pdf_path = store.root / pdf_blob_rel
            files.append(("pdf", pdf_sha, f"{pdf_sha}.pdf", "application/pdf", pdf_path.read_bytes() if pdf_path.exists() else None))

        for kind, sha, upload_name, content_type, blob in files:
            item = PushItem(doc_id=e.doc_id, sha256=sha, kind=kind, upload_name=upload_name, status="error")
            if blob is None:
                item.detail = "Blob fehlt im Archiv (Index ohne Blob — verify --deep zeigt Details)"
                report.items.append(item)
                continue
            if len(blob) > MAX_DOCUMENT_BYTES:
                item.detail = f"Datei zu groß für DATEV ({len(blob)} > {MAX_DOCUMENT_BYTES} Bytes)"
                report.items.append(item)
                continue
            if sha in already:
                item.status = "would-skip" if dry_run else "skipped"
                item.detail = "bereits übertragen (Push-Log; --all zum Erzwingen)"
                report.items.append(item)
                continue
            if dry_run:
                item.status = "would-push"
                report.items.append(item)
                continue

            metadata = build_metadata(e, cfg, upload_name=upload_name)
            if not metadata.get("document_type"):
                # Defensive-Klammer: preflight sollte das abgefangen haben
                # (Exit 2 vor Netz); Direktaufrufer bekommen einen klaren
                # Datei-Status statt eines API-Fehlers.
                item.status = "error"
                item.detail = "kein DATEV document_type konfiguriert (datev.json / --document-type)"
                report.items.append(item)
                continue
            content_type_header, body = build_multipart(
                filename=upload_name, content_type=content_type, file_bytes=blob, metadata=metadata
            )
            url = f"{cfg.base_url.rstrip('/')}/clients/{urllib.parse.quote(str(cfg.client_id), safe='')}/documents"
            headers = {"Authorization": f"Bearer {token}", "Content-Type": content_type_header}
            try:
                code, resp_body = _http_request(
                    "POST", url, headers=headers, body=body, timeout=cfg.timeout,
                    allow_insecure=allow_insecure,
                )
                status, detail = _classify(code, resp_body)
            except Exception as exc:  # noqa: BLE001 — Netz-/Timeout-/DNS-Fehler je Datei sichtbar machen
                status, detail = "error", f"{type(exc).__name__}: {exc}"[:200]
            item.status = status
            item.detail = detail
            report.items.append(item)
            if log_path is not None:
                _append_push_log(
                    log_path,
                    {
                        "ts": _now(),
                        "doc_id": e.doc_id,
                        "sha256": sha,
                        "kind": kind,
                        "status": status,
                        "detail": detail,
                    },
                )
    return report
