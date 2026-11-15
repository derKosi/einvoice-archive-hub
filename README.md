# einvoice-archive-hub

**XML-natives E-Rechnungsarchiv** für XRechnung / EN16931 — validiert nach der
offiziellen KoSIT-Pipeline, archiviert mit GoBD-Hash-Chain, abfragbar über
Strukturdaten und anzeigbar mit dem eingebetteten offiziellen
XRechnung-Viewer.

Die Kernthese: Ab der E-Rechnungspflicht (Ausstellungspflicht generell ab
2028, Vorläuferstufen 2025/2027) geht das Finanzamt strukturiert gegen
Archivdaten vor. Wer seine B2B-E-Rechnungen nur als PDF archiviert, verliert
die maschinenlesbare Datenlage. Dieses Modul archiviert das **Original-XML**
als primären Beweisträger — das PDF ist bei XRechnung ohnehin nicht Teil der
Rechnung.

## Was drin ist

| Komponente | Beschreibung |
|---|---|
| **Validierungs-Engine** | Routing über CustomizationID/Guideline-ID (identisch zur KoSIT `scenarios.xml` v2026-01-31, XRechnung 3.0.2) → XSD-Validierung (lxml) → Schematron EN16931 + XRechnung (SaxonC-HE, XSLT 2.0, **kein Java nötig**) |
| **Severity-Modell** | Muss-Regeln = Fehler, Soll-/Info-Regeln (`flag="warning"`/`"information"`) = Warnung — wie der KoSIT-Validator |
| **ZUGFeRD-Ingest** | PDF/A-3-Container annehmen: eingebettete E-Rechnungs-XML (factur-x.xml/u.ä.) extrahieren, durch die KoSIT-Pipeline validieren, PDF als Leseträger mitarchivieren |
| **RFC-3161-Zeitstempel** | Opt-in je Dokument: TSA-Anfrage (Default: freetsa.org, HTTPS), Token wird in `timestamps/` abgelegt; offline geprüft werden Imprint-Abgleich gegen Dokument-Hash **und** die CMS-Signatur gegen das im Token enthaltene TSA-Zertifikat (opt-in: Kette gegen Trust-Anker via `eah archive verify --tsa --tsa-trust-roots …`, CRL/OCSP-Widerruf via `--tsa-revocation`); Quote + Signaturquote + Prüfk-Konfiguration in der Verfahrensdoku |
| **Auto-Verfahrensdokumentation** | `eah archive … vdoku`: GoBD-VD wird aus dem Live-Systemzustand generiert (Referenz-Ressourcen mit SHA-256, Integritätsstatus, Zeitraum, Zeitstempel-Quote inkl. Signaturquote) — nicht als leeres Formular |
| **GoBD-Archiv-Store** | Content-addressed Blobs (SHA-256), append-only JSONL-Index, **Tamper-evidente Hash-Chain** (Genesis → jeder Eintrag verknüpft den vorherigen), idempotente Aufnahme |
| **Struktur-Index** | Extraktion von BT-Kernfeldern aus UBL *und* UN/CEFACT CII (Nummer, Datum, Lieferant, Käufer, Leitweg-ID, Netto/USt/Brutto, Währung) → abfragbar & aggregierbar |
| **Viewer** | Offizieller KoSIT XRechnung-Viewer (Apache-2.0) als eingebettete HTML-Ansicht jedes archivierten Dokuments |
| **CLI** (`eah`) | `validate`, `archive put/list/verify/query/explain/audit/vdoku/export-z7/export-datev/ers`, `watch`, `tenants`, `webhooks replay`, `license install/status/show`, `serve` |
| **Advisor & Klartext-Erklärung** | `advisor.py` / `eah archive explain <doc_id>` + Detailseite `/entry/<doc_id>`: übersetzt technische Findings, erkennt Praxisfallstricke (z. B. fehlende Positionsbeträge, mehrere Skonti) und erzeugt eine Rückmelde-Vorlage für den Rechnungssteller |
| **Web-UI & Betrieb** | Multithreaded Stdlib-Server (`ThreadingHTTPServer`): Suche/Datums-/Statusfilter, Upload-Formular (XML & ZUGFeRD-PDF), Detailseiten, dynamisches Multi-Tenant-Routing (`/t/<tenant>/…`), Prometheus `/metrics`, `--log-format json`, `--async-webhooks`, optionale Bearer-Auth (`--token`/`EAH_TOKEN`), Body-Limit 25 MB |
| **Integrationen & Demos** | `examples/`: GitHub Actions CI/CD-Gate, `curl`, Node.js (`>=18`), Go, PHP sowie `.NET`-Bindings (`dotnet/`, `docs/dotnet-integration.md`) |
| **Z7/GDPdU-Export** | `eah … export-z7`: index.xml (dokumentierte Felder, Encoding, Trennzeichen) + rechnungen.csv + Original-XML-Belege + SHA256SUMS + chain-report |
| **DATEV-Weiterleitung** | `eah … export-datev`: Bundle valider Belege (Original-XML + Manifest + Prüfsummen) für die Kanzlei; opt-in `--push` an DATEV accounting:documents — siehe Abschnitt „DATEV (accounting:documents)" |
| **Webhooks** | Bei erfolgreichem Ingest (CLI `put` & `POST /api/ingest`) POST an konfigurierte Ziele — HMAC-SHA256-signiert, fail-open, Konfiguration je (Mandanten-)Root: siehe Abschnitt „Webhooks“ |
| **E-Mail-Eingang (IMAP)** | `eah watch`: Postfach pollen, XML/PDF-Anhänge automatisch archivieren — gleiche Pipeline wie `put` (ZUGFeRD, Webhooks, Lizenz-Gate je Mandant); `\Seen` als Fortschrittszeiger, `--once` für Cron, stdlib-only |
| **Evidence Records** | `eah archive ers`: periodische Merkle-Bäume über die Beleg-Hashes, Root ‖ Vorgänger-Record per RFC-3161 zeitgestempelt — append-only Records, verkettet und mit dem Hash-Chain-Tip verankert; `verify --ers` prüft Records gegen den Live-Index, `--expect-head` gegen Löschen (Tail-Deletion) — siehe Abschnitt „Evidence Records: Head extern ablegen" |
| **OpenAPI-Spec + SDK** | `openapi.json` (3.1) + `client.py`: Zero-Dependency-Python-Client (ingest/entries/download) |
| **Lizenzierung** | On-Prem-Lizenzschlüssel: Ed25519-signierte Lizenzdatei, offline prüfbar (kein Telefon-Home); ohne Lizenz Evaluationsmodus (volle Funktion, 1 Mandant); bewusst nicht-brickend — siehe `docs/licensing.md` |
| **Docker** | On-Prem-Image (python:3.12-slim) + **Docker Compose-Paket** (`.env.example`), Volume für Archiv, Healthcheck — siehe `docs/deploy-docker.md` |
| **Benchmark** | `python -m einvoice_archive_hub.benchmark` — gemessen: ~6.800–7.200 Belege/min (Stand 2026-09-01) bei voller Pipeline (Ergebnisse in `docs/benchmark-results.md`) |

## Quickstart

```bash
python3 -m venv .venv && ./.venv/bin/pip install -e '.[dev]'
# Contributors alternativ mit Lockfile (reproduzierbare Pins, Runtime + dev):
# python3 -m venv .venv && ./.venv/bin/pip install -r requirements-dev-lock.txt -e . --no-deps

# Referenz-Ressourcen vendor'n (einmalig; Quellen siehe NOTICE.md)
python3 scripts/vendor_resources.py

# Validieren
./.venv/bin/eah validate data/kosuit-testsuite/01.01a-INVOICE_ubl.xml

# Archivieren (validiert, extrahiert Strukturdaten, rendert Viewer-HTML)
# Exit-Code als CI-Gate: 0 = alle Belege valide, 1 = mindestens ein Beleg invalid
# (invalide Belege werden dennoch append-only archiviert)
./.venv/bin/eah archive --root ./archives/demo put data/kosuit-testsuite/*.xml

# ZUGFeRD-PDF ingstieren + RFC-3161-Zeitstempel je Dokument
./.venv/bin/eah archive --root ./archives/demo put --timestamp ./rechnung-zugferd.pdf

# Verfahrensdokumentation (GoBD) aus dem Live-Systemzustand generieren
./.venv/bin/eah archive --root ./archives/demo vdoku

# Strukturdaten-Abfrage: USt-Summen je Lieferant
./.venv/bin/eah archive --root ./archives/demo query tax_amount --by supplier_name

# Integrität / Prüfungs-Bundle
./.venv/bin/eah archive --root ./archives/demo verify
./.venv/bin/eah archive --root ./archives/demo audit

# Web-UI
./.venv/bin/eah serve --root ./archives/demo --port 8731
# -> http://127.0.0.1:8731  (Upload-Formular, Filter, Detailseiten)

# Z7/GDPdU-Export für die Betriebsprüfung
./.venv/bin/eah archive --root ./archives/demo export-z7

# DATEV-Weiterleitung: Bundle valider Belege (ohne Zugangsdaten)
./.venv/bin/eah archive --root ./archives/demo export-datev
# -> datev-export/ (belege/, manifest.csv, SHA256SUMS, chain-report.json)

# Optional: an DATEV accounting:documents übertragen (Token nötig, docs/datev-export.md)
./.venv/bin/eah archive --root ./archives/demo export-datev --push --dry-run   # Plan ohne Netz
./.venv/bin/eah archive --root ./archives/demo export-datev --push --token-file ~/.datev-token

# Tests
./.venv/bin/python -m pytest
```

### Mehrmandantenfähigkeit (Archiv-Roots je Mandant)

`--tenant NAME` (oder `EAH_TENANT`; das Flag hat Vorrang) löst das Archiv
unter `<root>/tenants/<NAME>` auf — jeder Mandant erhält ein vollständig
isoliertes Archiv (eigene Blobs, eigener Index, eigene Hash-Chain; kein
gemeinsamer Index). Gilt für alle `eah archive`-Subkommandos und `serve`:

```bash
./.venv/bin/eah archive --root ./archives --tenant kunterbunt put rechnung.xml
./.venv/bin/eah archive --root ./archives --tenant kunterbunt verify
./.venv/bin/eah serve --root ./archives --tenant kunterbunt --port 8731
```

Hinweise: Der Bestands-Root ohne `--tenant` bleibt unverändert gültig
(keine Migration nötig). Mandanten-Namen: Buchstaben/Ziffern/`.`/`_`/`-`,
keine Pfad-Trenner. Ein fehlender Mandanten-Root ist bei Lese-Operationen
ein klarer Fehler statt eines still leeren Archivs. Die Mandanten-Isolation
ist eine Root-Trennung — Authentifizierung je Mandant lief der Web-UI
weiterhin über den globalen Bearer-Token (`--token`/`EAH_TOKEN`).

### Webhooks (Fachsoftware anbinden)

Bei jedem **neu** archivierten Beleg (CLI `put` und `POST /api/ingest`)
POSTet eah ein JSON-Event an konfigurierte Ziele. Konfiguration liegt je
Archiv-Root — und damit je Mandant — in `webhooks.json`:

```json
{"targets": [
  {"url": "https://fibu.example/hook", "secret": "…", "timeout": 10}
]}
```

- **Event**: `invoice.archived` mit `doc_id`, `sha256`, `entry_hash`
  (Verkettungsnachweis), `received_at`, `valid`, `scenario` und den
  Strukturdaten (`business`) inkl. `view_url`.
- **Signatur** (optional, bei `secret`): HMAC-SHA256 über
  `"<timestamp>.<body>"`, Header `X-EAH-Signature: sha256=<hex>` +
  `X-EAH-Timestamp` (UNIX-Sekunden, für Replay-Altersprüfung) sowie
  `X-EAH-Event` / `X-EAH-Doc-Id`.
- **Fail-open**: Der Versand läuft nach dem append-only Index-Append und
  kann den Ingest nie scheitern lassen. Fehler werden sichtbar ausgewiesen
  (CLI-Zeile `webhook [FEHLER] …`, API-Feld `webhooks` im Ingest-Response,
  stderr im Server) — niemals still.
- **Latenzmodell**: Der Versand je Ingest-Batch läuft parallel über einen
  begrenzten ThreadPool (**5 Worker**); das Ziel-Timeout beträgt Default
  **5 s** (`timeout` in `webhooks.json`, je Ziel konfigurierbar). Die
  Batch-Latenz ist damit das Maximum der Ziel-Latenzen, nicht deren Summe —
  worst case `ceil(Ziele / 5) × Timeout`. Ein hängendes Ziel blockiert die
  anderen Ziele und den Ingest nicht.
- **Idempotenz**: Ein Dedup-Treffer (bereits archivierter Beleg) löst kein
  Event aus.
- **Zustell-Journal (kein verlorenes Event)**: Jeder Versand je Ziel wird im
  append-only `webhook-delivery-log.jsonl` im Archiv-Root protokolliert —
  `attempt` (Zeitstempel, Ziel, `doc_sha`, `event_key` = `doc_sha|target`,
  Status ok/error, Versuch-Nummer, Kurzinfo), bei Fehlversuch zusätzlich ein
  `pending`-Eintrag, bei erfolgreichem Nachversand ein `resolved`-Eintrag.
  Nur Metadaten, **keine Payloads**; halbe/kaputte Zeilen werden beim Lesen
  übersprungen, Einträge werden nie gelöscht.
- **Replay & Auto-Retry**: `eah webhooks replay [--limit N] [--target URL]
  [--all]` versendet offene pending-Einträge erneut — die Payload wird
  deterministisch aus dem Archiv-Entry rekonstruiert (nicht aus dem Journal),
  signiert frisch (neuer Zeitstempel, unverändertes HMAC-Schema). Default
  `--limit 50`, `--all` ohne Limit; Exit 0, wenn jeder bearbeitete Eintrag
  resolved ist, Exit 1 als Alert-Signal, wenn ein bearbeiteter Eintrag
  weiterhin pending bleibt. Zusätzlich versendet jeder Ingest zu Beginn
  bis zu **10** älteste pending-Einträge opportunistisch mit (gleicher
  ThreadPool, Ingest bleibt führend). Empfänger sollten idempotent
  verarbeiten (z. B. über `event_key`/`sha256`) — Zustellung ist
  at-least-once.

Payload-Beispiel:

```json
{
  "event": "invoice.archived",
  "doc_id": "74fb09c609d5fba1",
  "sha256": "74fb09c609d5fba1…",
  "entry_hash": "…",
  "received_at": "2026-09-01T21:40:11.482Z",
  "filename": "rechnung.xml",
  "valid": true,
  "scenario": "XRechnung 3.0.2 (UBL)",
  "business": {"supplier_name": "…", "total_amount": 119.0},
  "view_url": "http://127.0.0.1:8731/views/74fb09c609d5fba1.html"
}
```

Keine neuen Abhängigkeiten (stdlib `urllib`/`hmac`); nur http/https-Ziele.
Zustellung ist **at-least-once** (Journal + Replay/Auto-Retry, s. o.) —
Fachsoftware verarbeitet Events idempotent (z. B. über `event_key`/`sha256`)
oder pollt (`GET /api/entries`) statt zu lauschen.

### DATEV (accounting:documents)

Validierte Belege an die Kanzlei weiterleiten — offline oder direkt in den
Belege-online-Posteingang (DATEV Unternehmen online). Details: `docs/datev-export.md`.

```bash
# 1) Bundle valider Belege (keine Zugangsdaten nötig)
./.venv/bin/eah archive --root ./archives/demo export-datev
# -> datev-export/: belege/<sha256>.xml, manifest.csv, SHA256SUMS, chain-report.json

# 2) Optional: live an accounting:documents übertragen
./.venv/bin/eah archive --root ./archives/demo export-datev --push --dry-run  # Plan ohne Netz
./.venv/bin/eah archive --root ./archives/demo export-datev --push --token-file ~/.datev-token
```

- **Nur valide Belege**: `valid=True` ist die Schwelle für Export und Push.
- **Konfiguration** je (Mandanten-)Root in `datev.json` (Flags haben Vorrang):
  `client_id` (`<BeraterNr>-<MandantNr>`), `document_types` (Zuordnung
  `Invoice`/`CreditNote`/`CII-Invoice` → DATEV-Belegtyp) oder
  `default_document_type`, optional `category`/`folder`/`register`/`note_prefix`.
- **Token nie argv**: `--token-file` (erste nicht-leere Zeile, hat Vorrang)
  oder `EAH_DATEV_TOKEN` — bewusst kein `--token`-Flag (Prozesslisten).
- **base_url-Gate**: Der Push läuft nur gegen HTTPS; eine Nicht-HTTPS-
  `base_url` (Sandbox/Test/Mock) muss explizit freigegeben werden
  (`--insecure-base-url` bzw. `EAH_DATEV_INSECURE_BASE_URL=1`) und läuft dann
  mit lauter stderr-WARNUNG. Ohne Freigabe wie bei offensichtlich kaputten
  URLs: Preflight-Fehler (Exit 2) vor dem ersten Netzaufruf.
- **Upload-Namen = SHA-256**: DATEVs Duplikatprüfung (#DCO01253, gleicher Name +
  Belegtyp) bedeutet damit exakt „bytengleiche Datei bereits übertragen" und
  wird als `duplicate` gemeldet, nicht als Fehler — der nächste Lauf skippt
  Bekanntes gemäß `datev-push-log.jsonl` (append-only, ohne Zugangsdaten);
  `--all` überträgt erneut.
- **Exit-Codes**: `0` = übertragen/duplikat/übersprungen, `1` = mindestens ein
  echter Übertragungsfehler, `2` = Konfigurationslücke (vor dem ersten
  Netzaufruf — kein Teil-Push unter falschem Belegtyp). `--dry-run` zeigt den
  Plan (`PLAN`/`SKIP`) ohne Netz und ohne Log.
- Dateigrößenlimit 20 MB je Datei; kein OAuth-Ablauf in eah — der
  Authorization-Code-Flow (DATEVIdent) läuft beim Steuerberater/DATEV, das
  resultierende Access-Token wird hier nur verwendet (siehe `docs/datev-export.md`).

### Web-UI-Server absichern (optional)

Ohne weitere Konfiguration verhält sich der Server exakt wie bisher
(loopback, keine Auth-Pflicht). Für On-Prem-Deployments:

```bash
# Bearer-Auth: ALLE Endpunkte (/, /doc, /entry, /blob, /api/*) verlangen
# dann `Authorization: Bearer <token>`; ohne/falsches Token → 401
./.venv/bin/eah serve --root ./archives/demo --token "$MEIN_TOKEN"
#    alternativ: Umgebungsvariable EAH_TOKEN (das Flag hat Vorrang)

# Access-Log (opt-in): append-only JSONL access-log.jsonl im Archiv-Root
./.venv/bin/eah serve --root ./archives/demo --access-log
#    alternativ: EAH_ACCESS_LOG=1
```

- **Auth**: Tokenvergleich konstantzeitig (`hmac.compare_digest`); 401 mit
  `WWW-Authenticate: Bearer` und JSON-Fehlerkörper.
- **Body-Limit**: Request-Bodies sind auf **25 MB** begrenzt
  (Content-Length wird früh geprüft, das Lesen zusätzlich gekappt) → 413.
- **Access-Log-Felder**: `ts` (ISO-8601 UTC), `method`, `path`, `status`,
  `bytes_out`, `remote`, `auth`. GET `/healthz` (Liveness-Probe) wird
  vollständig nicht protokolliert — Abweichungen (POST, Trailing-Slash)
  und alle anderen Pfade erscheinen. Schreibfehler im Log stoppen den
  Server nicht.

### Evidence Records: Head extern ablegen

Evidence Records belegen den Archivstand periodisch kryptografisch — aber die
interne Record-Kette allein kann das **Löschen des jüngsten Records** nicht
sehen (alle verbleibenden bleiben untereinander konsistent). Deshalb wird der
**ERS-Head** (SHA-256 des jüngsten Records) bei jedem `ers`- und
`verify --ers`-Lauf ausgegeben und muss **extern** abgelegt werden
(Tresor/Druck/Anlage zur Verfahrensdokumentation — steht auch in der
Verfahrensdoku und im Z7-`chain-report.json`):

```bash
./.venv/bin/eah archive --root ./archives/demo ers
# -> … ERS-Head: <64 Hexzeichen> — extern ablegen (Tresor/Druck/Anlage zur VDoku)

# Gegen späteres Löschen/Ergänzen prüfen (Head aus dem Tresor):
./.venv/bin/eah archive --root ./archives/demo verify --ers --expect-head <ERS-Head>
# Abweichung → Exit 1; Leer-Head (keine Records) = 64×'0'
```

Zweck: **Tail-Deletion-Erkennung** — `--expect-head` vergleicht den externen
Vergleichswert mit dem Live-Stand (Exit 1 bei Abweichung). Zusätzlich imprinieren
neue Records den TSA-Imprint über `Root ‖ Vorgänger-Record` (imprint_version 2):
jeder Folgerecord ist damit token-evident an seinen Vorgänger gebunden; Bestands-
Records (Imprint nur Root) verifizieren weiter („legacy-imprint"). Korrupte
Alt-Records werden als Lücke behandelt und ausgewiesen — niemals still mitgezählt.

## E-Mail-Eingang als Ingest-Quelle (IMAP)

`eah watch` pollt ein Postfach und archiviert XML-/PDF-Anhänge automatisch —
mit derselben Semantik wie `eah archive put` (Validierung, append-only Store,
ZUGFeRD-PDF-Retention, Webhooks, Mandanten-Lizenz-Gate).

```bash
# Dauerbetrieb (Poll alle 300 s):
EAH_IMAP_HOST=imap.mandant.de EAH_IMAP_USER=archiv@mandant.de \
EAH_IMAP_PASSWORD=… ./.venv/bin/eah watch --root ./archives/mandant1

# Cron: genau ein Durchlauf, Exit 1 bei Fehlern (Alert-Signal):
*/5 * * * * eah watch --root /data/archive --once
```

- **Fortschritt über `\Seen`**: nur ungelesene Mails; nach der Verarbeitung
  (auch bei Fehlern — Log bleibt sichtbar) wird gelesen markiert, nichts
  wird endlos wiederholt. Mails ohne passende Anhänge gelten als bearbeitet.
- **Konfiguration**: `--imap-host/--imap-user` oder `EAH_IMAP_*`-Env-Variablen;
  Passwort bewusst nur per `EAH_IMAP_PASSWORD` oder `--imap-password-file`
  (nicht als CLI-Flag — ps-Auslesung). Default Port 993/TLS,
  `--imap-no-tls` für lokale Server. Socket-Timeout gegen Black-Hole-TCP
  (`--imap-socket-timeout`, Default 60 s; ein Timeout ist ein normaler
  Poll-Fehler — fail-open) und Anhangs-Größenlimit
  (`--imap-max-attachment-mb`, Default 25 MB wie das API-Body-Limit;
  größere Anhänge werden übersprungen und geloggt). `--tenant`/`EAH_TENANT`
  wirkt wie bei `put` (isoliertes Mandanten-Archiv).
- **Fail-open**: Netz-/IMAP-Störungen beenden den Dauerbetrieb nicht
  (Log + nächster Poll).

## Lizenzierung (On-Prem, optional)

Offline-verifizierbare, Ed25519-signierte Lizenzdatei — kein Telefon-Home.
Ohne Lizenz läuft alles im **Evaluationsmodus** (volle Funktion, 1 Mandant);
die Lizenz setzt Mandanten-Limit/Ablauf und den sichtbaren Status. Bewusst
nicht-brickend: Archivzugriff scheitert nie an einer Lizenzprüfung.

```bash
./.venv/bin/eah license show kunde-license.txt      # nur prüfen
./.venv/bin/eah license install kunde-license.txt   # → <root>/license.txt
./.venv/bin/eah license status                      # Quelle, Ablauf, Mandanten-Limit
#    Ablageorte: EAH_LICENSE (Pfad, Compose-Default) → <root>/license.txt
```

Details (Modell, Tiers, Signier-Workflow des Lizenzgebers, Key-Rotation):
`docs/licensing.md`. On-Prem-Paket: `docker compose up` siehe
`docs/deploy-docker.md`.

## Architektur

```
XML (UBL Invoice/CreditNote | UN/CEFACT CII)
  │
  ├─ specs.py      Routing: Root-NS + Spec-ID → Szenario (KoSIT-äquivalent)
  ├─ engine.py     XSD (lxml) → Schematron-Kette (SaxonC): EN16931 → XRechnung
  │                SVRL-Parsing → Findings (error/warning/fatal)
  ├─ indexer.py    Strukturdaten: BT-Kernfelder → dict (UBL & CII)
  ├─ gobd.py       Append-only Store: Blob(sha256) + Index-Hash-Chain + Audit-Bundle
  ├─ viewer.py     UBL/CII → XR-Zwischenformat → HTML (offizieller KoSIT-Viewer)
  ├─ licensing.py  Ed25519-Lizenzprüfung (On-Prem; fail-open, docs/licensing.md)
  └─ webui.py      HTTP: Übersicht, Ingest-API, Viewer, Blobs
```

## Warum SaxonC und nicht lxml fürs Schematron?

Die KoSIT-Schematrons nutzen `queryBinding="xslt2"` — lxml beherrscht nur
XSLT 1.0. Mit `saxonche` (SaxonC-HE 13, MPL-2.0) laufen die **originalen,
unkompilierten KoSIT-Pipelines** im selben Python-Prozess, ohne JVM. Das
macht das Modul als embeddbares White-Label-Bauteil für Fachsoftware
praktikabel (ein `pip install`, keine Java-Installation beim Kunden).

## Rechtliche Einordnung (bewusst nüchtern)

- Die Hash-Chain beweist Integrität **ab Aufnahmezeit** und ersetzt keine
  qualifizierten elektronischen Zeitstempel (RFC 3161 / eIDAS).
- TR-ESOR-konforme Langzeitarchivierung (Evidence-Records, Kryptosuites)
  ist Erweiterungsziel (siehe `ROADMAP.md`), kein Bestandteil von v0.1.
- GoBD-Konformität entsteht aus dem Zusammenspiel von Unveränderbarkeit,
  Verfahrensdokumentation und Nachverfolgbarkeit — dieses Modul liefert die
  technischen Bausteine, keine Rechtsberatung.

## Lizenzen

Eigener Code: MIT (siehe `LICENSE`). Gebündelte offizielle Referenz-Artefakte
(XSDs, Schematron-XSLTs, Viewer, Testdaten): EUPL-1.2 bzw. Apache-2.0 der
Ursprungsprojekte — Details in `NOTICE.md`.

## Status

v0.5.0 — Alle Kernbausteine bis v1.0 sind umgesetzt (296 `pytest`-Tests grün): XML-native KoSIT-Validierung ohne Java (~6.800–7.200 Belege/min, `docs/benchmark-results.md`), append-only GoBD-Store mit SQLite-Read-Cache (`index.cache.sqlite`), ZUGFeRD-Ingest, RFC-3161-TSA inkl. OCSP/CRL, TR-ESOR-inspirierte Evidence Records inkl. externem Head-Anchoring (`--anchor-file`/`--anchor-webhook`), Z7/GDPdU- & DATEV-Export, IMAP-Watch (Polling & IDLE), Multi-Tenant-Web-UI, Prometheus `/metrics`, JSON-Logging, Advisor/Klartext-Erklärungen (`eah archive explain`), Ed25519-Lizenzierung (`docs/licensing.md`) sowie Docker-Compose-Paket (`docs/deploy-docker.md`).

### Dokumentation, Beispiele & Blog

- **Landing-Page:** `docs/index.html` (statische Übersicht ohne externe Abhängigkeiten)
- **Blog-Writeups (4 Sprachen):** `docs/blog/de.md`, `docs/blog/de-einfach.md`, `docs/blog/en.md`, `docs/blog/en-simple.md`
- **CI/CD & Sprachbeispiele:** `examples/README.md` (GitHub Actions, `curl`, Node.js, Go, PHP) und `.NET` (`docs/dotnet-integration.md`)

### Ausblick (nach v1.0)

- **E2E-Integrationstests für `examples/`:** Automatisierte CI-Prüfung der Node-/Go-/PHP-/`curl`-Clients gegen einen laufenden `eah serve`-Container
- **Erweiterte API & Batch-Ingest:** Synchronisierte `openapi.json` für alle neueren Endpunkte (`/metrics`, `/t/<tenant>/…`, Explain/Advisor) sowie optionaler Batch-Ingest-Endpunkt
- **Prüfbericht als PDF/A:** Optionaler maschinell + visuell archivierbarer Validierungs-/Übergabebericht neben dem Original-XML
- **TR-ESOR-Vertiefung:** Optionale vollständige RFC-4998-/TR-ESOR-LZA-Ausbaustufen gemäß `docs/tr-esor-roadmap.md` (Optionen B/C)

Details und Historie: `ROADMAP.md`.
