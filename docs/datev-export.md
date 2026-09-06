# DATEV-Weiterleitung (`export-datev`)

Valide archivierte E-Rechnungen an die Kanzlei weiterleiten — als
**Export-Bundle** (offline, ohne Zugangsdaten) oder als **Live-Push** an die
DATEV-API **accounting:documents** (Belege-online-Posteingang in DATEV
Unternehmen online). Grundlage: nur Belege mit `valid=True` — invalide Belege
gehören nicht in die Finanzbuchhaltung der Kanzlei.

```bash
./.venv/bin/eah archive --root ./archives/demo export-datev              # Bundle
./.venv/bin/eah archive --root ./archives/demo export-datev --push --dry-run   # Plan anzeigen
./.venv/bin/eah archive --root ./archives/demo export-datev --push --token-file ~/.datev-token
```

## Betrieb & Berechtigungen

- **accounting:documents** liefert in den Posteingang von *Belege online*
  (DATEV Unternehmen online); Zugriff setzt eine Kanzlei-Freischaltung und
  eine API-Registrierung im DATEV-Entwicklerportal voraus.
- **Authentifizierung** läuft über OAuth 2.0 (Authorization-Code-Flow mit
  DATEVIdent, Consent der Kanzlei). eah implementiert diesen Ablauf **bewusst
  nicht** — typischerweise beschafft der Steuerberater/die Kanzlei das Token
  (oder eine zwischengeschaltete Fachsoftware) und legt es als Datei ab.
  eah verwendet das resultierende Access-Token als reinen Bearer.
- **Token-Handhabung**: `--token-file PFAD` (erste nicht-leere Zeile, hat
  Vorrang) oder `EAH_DATEV_TOKEN`. Es gibt bewusst **kein `--token`-Flag** —
  Kommandozeilen-Argumente erscheinen in Prozesslisten (`ps`). Token gehören
  niemals in `datev.json` und niemals ins Push-Log.

## Konfiguration: `datev.json` im (Mandanten-)Root

Wie `webhooks.json` je Archiv-Root — und damit je Mandant. Fehlende/kaputte
Datei ist kein harter Fehler (Defaults); die Push-Pflichtfelder prüft der
Preflight mit klaren Meldungen. Flags (`--client-id`, `--document-type`,
`--base-url`) haben Vorrang. Nicht-HTTPS-`base_url` (z. B. Sandbox/Mock)
muss zusätzlich mit `--insecure-base-url` bzw. `EAH_DATEV_INSECURE_BASE_URL=1`
freigegeben werden (siehe „base_url-Gate“).

```json
{
  "client_id": "455148-1",
  "document_types": {
    "Invoice": "Rechnungseingang",
    "CreditNote": "Rechnungsausgang",
    "CII-Invoice": "Rechnungseingang"
  },
  "default_document_type": "Rechnungseingang",
  "category": "ERP",
  "folder": "2026",
  "register": "01",
  "note_prefix": "EAH",
  "base_url": "https://accounting-documents.api.datev.de/platform/v2",
  "timeout": 30
}
```

| Feld | Bedeutung |
|---|---|
| `client_id` | DATEV-Klient als `<BeraterNr>-<MandantNr>` (auch via `GET /clients` ermittelbar) |
| `document_types` | Zuordnung Archiv-`doc_type` (`Invoice`/`CreditNote`/`CII-Invoice`) → DATEV-Belegtyp; explizites Mapping schlägt den Default |
| `default_document_type` | Fallback (Pflicht, wenn Belege ohne erkennbaren `doc_type` vorliegen — möglich bei Belegen ohne auswertbare Strukturdaten) |
| `category`/`folder`/`register` | Optionale Ablage-Hierarchie in Belege online; **nur vollständig** — unvollständige Ebenen werden verworfen, nicht invalid |
| `note_prefix` | Präfix für das DATEV-`note` (ergänzt um Rechnungsnummer, Lieferant, Datum — Kompensation für den SHA-256-Dateinamen) |
| `base_url` | Abweichende API-Basis (Sandbox/Test/Mock); Default: Produktionsendpunkt. Nur HTTPS — Nicht-HTTPS erfordert die explizite Freigabe `--insecure-base-url` bzw. `EAH_DATEV_INSECURE_BASE_URL=1`; offensichtlich kaputte URLs (kein http(s)-Schema, kein Host) sind immer ein Preflight-Fehler |
| `timeout` | Je-Datei-Timeout in Sekunden (Default 30) |

## Das Bundle (`<root>/datev-export/`)

| Datei | Inhalt |
|---|---|
| `belege/<sha256>.xml` | Unveränderte Kopien der Original-XML **valider** Belege (primärer Beweisträger) |
| `belege/<pdf_sha256>.pdf` | Optional (`--include-pdf`): mitarchivierter PDF-Leseträger (ZUGFeRD), falls vorhanden (`business["pdf_blob"]`) |
| `manifest.csv` | Semikolon/UTF-8: doc_id, sha256, doc_type, document_type-Vorschlag, Rechnungsnummer, Daten/Beträge, Parteien, USt-IDs, Bundle-Pfade |
| `SHA256SUMS` | Prüfsummen über alle Bundle-Belege (`sha256sum -c` aus `belege/` heraus) |
| `chain-report.json` | `chain_ok`, `valid_count`, `pdf_count`, `missing_blobs` (fehlende Blobs sind sichtbare Lücken, keine stillen Übersprünge) |

Das Bundle wird überschneidend statt löschend erzeugt (append-only-Spirit,
wie das Prüfungs-Bundle). Dateinamen sind inhalts-adressiert — alte Durchläufe
verifizieren also weiterhin; für ein inhaltlich frisches Bundle einen neuen
`--out`-Pfad verwenden.

## Push-Semantik

- **Upload-Name = SHA-256** (`<sha256>.xml` / `<pdf_sha256>.pdf`): Original-
  dateinamen kollidieren im Accounting regelmäßig und würden DATEVs
  Duplikatprüfung auf legitime, verschiedene Belege auslösen. Mit SHA-256-Namen
  bedeutet **#DCO01253 (DuplicateFileFault: gleicher Name + Belegtyp)** exakt
  „dieser Bytestrom wurde bereits übertragen“ — Status `duplicate`, **kein
  Fehler**. Damit ist auch der Halbfehler-Fall sauber: bricht ein Lauf nach
  serverseitigem 201 ab (z. B. Read-Timeout), meldet der nächste Lauf
  `duplicate` und der Exit bleibt 0 — das ist korrekt und sollte nicht in
  einen Fehler „verbessert“ werden.
- **base_url-Gate**: Der Push startet nur gegen HTTPS. Abweichende API-Basen
  für Sandbox/Test/Mock sind häufig plain HTTP — sie laufen nur mit
  **expliziter Freigabe** (`--insecure-base-url` für den CLI-Pfad,
  `EAH_DATEV_INSECURE_BASE_URL=1` für den `datev.json`-Pfad; beide wirken
  gleich) und dann mit lauter stderr-WARNUNG. Ohne Freigabe bricht der
  Preflight vor dem ersten Netzaufruf ab (Exit 2); offensichtlich kaputte
  URLs (kein http(s)-Schema, kein Host) sind trotz Freigabe Preflight-Fehler.
  Das Gate gilt für den ganzen Push-Auftrag inklusive `--dry-run` — der Plan
  entsteht nicht aus einer Konfiguration, die der echte Lauf zurückweisen
  würde.
- **Idempotenz**: `datev-push-log.jsonl` (append-only, im Archiv-Root) hält je
  Versuch `{ts, doc_id, sha256, kind, status, detail}` — niemals Zugangsdaten.
  Bereits Übertragenes (pushed/duplicate) skippt der nächste Lauf; `--all`
  überträgt erneut. Ein Skip schreibt keine Log-Zeile (kein Versuch). Ist das
  Log nicht beschreibbar (z. B. Dateirechte), läuft die Übertragung weiter
  (best-effort), aber mit lauter stderr-WARNUNG — ohne Log-Eintrag fehlt die
  Idempotenz-Basis (Doppel-Push beim nächsten Lauf möglich).
- **Per-Datei, nicht per-Entry**: XML und (bei `--include-pdf`) PDF sind
  getrennte Übertragungen mit eigenem Log-Eintrag — ein PDF-only-Fehler ist
  einzeln wiederholbar.
- **Kein automatischer Retry-Queue** (bewusst anders als Webhooks mit deren
  Journal/Replay): ein Lauf, sichtbare Status je Datei, der nächste Lauf
  überspringt per Push-Log Bekanntes — Wiederholung ist einfach ein erneuter
  Lauf. Das Log wächst append-only — Rotation durch Archivieren, nie mitten
  im Lauf kürzen.
- **Größenlimit**: 20 MB je Datei (`MAX_DOCUMENT_BYTES` in `datevexport.py`);
  größere Dateien sind ein je-Datei-Fehler.

### Status & Exit-Codes

| Status | Bedeutung | CLI-Marke |
|---|---|---|
| `pushed` | Übertragen (2xx) | `OK` |
| `duplicate` | #DCO01253 — bereits vorhanden (Body-Marker, statuscode-unabhängig) | `DUP` |
| `skipped` | Gemäß Push-Log bereits erledigt (`--all` zum Erzwingen) | `SKIP` |
| `error` | Netz-/HTTP-Fehler, fehlender Blob, > 20 MB, fehlender Belegtyp | `FEHLER` |
| `would-push` / `would-skip` | `--dry-run`: Plan ohne Netz, ohne Log, ohne Schreiben | `PLAN`/`SKIP` |

Exit: `0` = alles übertragen/duplikat/übersprungen · `1` = mindestens ein
echter Fehler (Rest des Laufs läuft weiter) · `2` = Konfigurationslücke —
erkannt vom **Preflight vor dem ersten Netzaufruf** (fehlende `client_id`,
fehlende Belegtyp-Zuordnung, kaputte oder nicht freigegebene Nicht-HTTPS-
`base_url`), damit nie ein Teil-Push unter falschem Belegtyp oder gegen ein
unerwünschtes Ziel entsteht.

## Freigabe-Hinweis (Referenz-Verifikation)

Endpunkte, Multipart-Form (`file` + `metadata`), Duplikat-Fehlercode und
Größenlimit sind gegen öffentlich zugängliche Quellen (DATEV-Entwicklerportal,
Produktdoku) implementiert; die offizielle API-Referenz ist nur eingeschränkt
abrufbar und kann sich je API-Version unterscheiden. **Vor dem Produktivbetrieb
Zuordnung der Belegtypen, Endpunkte und Limits gegen die offizielle
accounting:documents-Referenz (developer.datev.de) verifizieren** — `base_url`
und `timeout` sind dafür konfigurierbar, `MAX_DOCUMENT_BYTES`/
`DUPLICATE_MARKERS` als Konstanten im Modul.
