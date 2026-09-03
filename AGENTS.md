# AGENTS.md — Hinweise für Agent-Sessions

## Projektprofil

XML-natives E-Rechnungsarchiv für XRechnung 3.0.2 / EN16931. Kernthese: Ab der
E-Rechnungspflicht (Ausstellungspflicht generell ab 2028) archiviert das Finanzamt
gegen Strukturdaten — PDF-only-Archivierung verliert die maschinenlesbare Datenlage.
Dieses Modul archiviert das **Original-XML** als primären Beweisträger (GoBD-konform).

Komponenten: KoSIT-äquivalente Validierung (XSD via lxml + Schematron via SaxonC-HE,
**ohne Java**), ZUGFeRD-Ingest (PDF/A-3), RFC-3161-Zeitstempel, GoBD-Hash-Chain-Store,
Struktur-Index (UBL & CII), offizieller KoSIT-Viewer, Web-UI, CLI (`eah`), Python-SDK,
Z7/GDPdU-Export, Benchmark, Lizenzprüfung (On-Prem) + Docker-Compose-Paket.

## Struktur

- `src/einvoice_archive_hub/` — Kern: `engine.py` (Validierung), `gobd.py` (Store),
  `timestamping.py` (TSA/OCSP/CRL), `indexer.py`, `z7export.py`, `datevexport.py`
  (DATEV accounting:documents-Weiterleitung, `docs/datev-export.md`), `zugferd.py`,
  `webhooks.py`, `verfahrensdoku.py`, `webui.py`, `cli.py`, `client.py` (SDK), `benchmark.py`,
  `licensing.py` (Ed25519-Lizenzprüfung, nicht-brickend), `imapwatch.py`
  (E-Mail-Ingest: Polling, `\Seen` als Fortschrittszeiger, fail-open),
  `evidencerecords.py` (TR-ESOR-Anlehnung: Merkle-Roots + TSA, append-only,
  Verifikation gegen Live-Index — Bewusst vereinfacht gegenüber RFC 4998,
  Vereinfachungen im Modul-Docstring dokumentiert)
- `dotnet/` — .NET-Bindung (Multi-Targeting)
- `tests/` — pytest; TSA-Kette testet offline gegen eine Mini-PKI;
  `licensing_testkit.py` = geteilte Signatur-Infrastruktur für Lizenz-Tenancy-Tests
- `scripts/vendor_resources.py` — **muss einmalig laufen**: vendor't die offiziellen
  KoSIT/XRechnung-Referenz-Ressourcen (Quellen & Lizenzen: `NOTICE.md`)
- `scripts/license-keygen.py` / `scripts/license-sign.py` — Lizenz-Signing
  (nur Lizenzgeber; privater Key unter `~/.eah-licenses/`, NIEMALS im Repo)
- `docker-compose.yml` + `.env.example` — On-Prem-Paket (v1.0);
  Lizenzordner-Default `./.eah-license` (NICHT `./license` — kollidiert auf
  macOS mit der `LICENSE`-Datei)
- `data/kosuit-testsuite/` — Testbelege; `docs/` — u. a. Benchmark-Ergebnisse,
  `docs/deploy-docker.md`, `docs/licensing.md`

## Setup / Test

```bash
python3 -m venv .venv && ./.venv/bin/pip install -e '.[dev]'
python3 scripts/vendor_resources.py          # einmalig, vor ersten Tests
./.venv/bin/python -m pytest                 # 175+ Tests
./.venv/bin/ruff check src tests scripts     # Lint
./.venv/bin/python -m mypy src               # Typen (wie CI)
```

Python ≥ 3.9 (`pyproject.toml`). CLI-Beispiele siehe README-Quickstart
(`eah validate / archive put / query / verify / audit / vdoku / export-z7 /
export-datev / serve`).

## Kritische Regeln

- **Hash-Chain ist append-only**: Blobs (SHA-256) und JSONL-Index niemals manuell
  editieren, nachträglich sortieren oder Zeilen löschen — das zerstört die
  Tamper-Evidenz. Invalide Belege werden dennoch archiviert (Idempotenz per Key).
- **Vendor'd Referenz-Ressourcen**: `scripts/vendor_resources.py` lädt externe
  Ressourcen; Lizenzen/Quellen zwingend in `NOTICE.md` pflegen, nichts hand-editieren.
- **Severity-Modell wie KoSIT**: Muss-Regeln = Fehler, Soll-/Info-Regeln = Warnung —
  nicht "verbessern".
- `eah archive … put` gibt Exit 1 zurück, wenn mindestens ein Beleg invalid ist
  (CI-Gate-Signal) — Verhalten nicht ändern.
- Benchmark-Zahlen in `docs/benchmark-results.md` halten (aktuell: ~7.000 Belege/min nach Doppel-Parse-Fix, siehe docs/benchmark-results.md).
- Revocation-Prüfung (OCSP/CRL) ist worst-of-Aggregation; Fehler → "unbekannt",
  niemals still "ok" (siehe Commit d8e8e39).
- **Mandanten** (`--tenant`/`EAH_TENANT`): Mandanten-Roots sind vollständig
  isolierte Archive (eigene Blobs/Index/Chain) — niemals einen gemeinsamen
  Index einführen. Bestands-Root ohne Tenant bleibt gültig (keine Migration).
- **Webhooks** (`webhooks.py`, Config `webhooks.json` im Root): strikt
  fail-open — Versandfehler dürfen den Ingest NIEMALS scheitern lassen, müssen
  aber sichtbar bleiben (CLI-Zeile, `webhooks`-Feld im Ingest-Response).
  Signatur: HMAC-SHA256 über `<ts>.<body>`; Dedup-Treffer lösen kein Event aus.
- **Lizenzierung** (`licensing.py`, `docs/licensing.md`): strikt
  nicht-brickend — fehlende/abgelaufene/ungültige Lizenzen dürfen Archiv-
  Zugriff NIEMALS blockieren (GoBD-Verfügbarkeit); Limit trifft nur die
  NEUANLAGE von Mandanten, Bestandsmandanten bleiben immer nutzbar.
  Privater Signing-Key (`~/.eah-licenses/`) und Kunden-Lizenzdateien nie
  committen (`.gitignore` deckt `*.pem`/`license/`/`.env` ab).
- **DATEV-Weiterleitung** (`datevexport.py`, `docs/datev-export.md`): strikt
  valid-only (nur `valid=True` wird exportiert/übertragen). Upload-Namen sind
  SHA-256-basiert — DATEV #DCO01253 ist damit ein Idempotenz-Signal
  (Status `duplicate`), niemals in einen Fehler "verbessern". Push-Ergebnisse
  stehen AUSSCHLIESSLICH im append-only `datev-push-log.jsonl` (niemals Token
  hinein; niemals in `entry.business` zurückschreiben — `business` ist Teil
  des Entry-Hash, jede Nachbearbeitung bricht `verify` rückwirkend fürs ganze
  Archiv). Token nur via `--token-file`/`EAH_DATEV_TOKEN` (nie argv, nie
  Repo/`datev.json`). Preflight (Exit 2) läuft vor dem ersten Netzaufruf.
- Keine neuen Third-Party-Dependencies ohne Absprache (Webhooks/Benchmark
  laufen bewusst stdlib-only).
