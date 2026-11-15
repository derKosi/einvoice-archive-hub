# ROADMAP

## v0.1 — Vertical Slice (done)
- [x] KoSIT-äquivalentes Szenario-Routing (XRechnung 3.0.2 UBL/CII + EN16931)
- [x] XSD + Schematron (SaxonC, ohne Java), SVRL → Findings mit korrektem Severity-Modell
- [x] GoBD-Archiv: SHA-256-Blobs, append-only Index, Hash-Chain, Idempotenz
- [x] Struktur-Index (UBL & CII), Query/Aggregation per CLI
- [x] Offizieller XRechnung-Viewer eingebettet + Web-UI + Ingest-API
- [x] CI (GitHub Actions)

## v0.2 — Compliance-Tiefe (done)
- [x] ZUGFeRD 2.x / Factur-X-Ingest: XML aus PDF/A-3 extrahieren, validieren, PDF als Leseträger mitspeichern
- [x] RFC 3161 Zeitstempel (TSA-Anbindung, Default freetsa.org via HTTPS; Token-Ablage, Imprint-Prüfung und CMS-Signaturprüfung gegen das im Token enthaltene TSA-Zertifikat)
- [x] TSA-Zertifikatskette bis zur Vertrauenswurzel + OCSP/CRL-Revokationsprüfung (Kernlogik M3a in `timestamping.verify_token`, Wiring M3b: `eah archive verify --tsa [--tsa-trust-roots …] [--tsa-revocation]`, worst-of-Aggregation, VDoku-Dokumentation der Konfiguration)
- [x] Verfahrensdokumentation automatisch generiert aus Store-Metadaten (`eah … vdoku`)
- [x] TR-ESOR ARS/Evidence-Records (X-ArchivE-Rechnung-**Anlehnung**, bewusst vereinfacht: periodische Merkle-Bäume über Beleg-Hashes, Root per RFC-3161 zeitgestempelt, append-only Records mit Kette + chain_tip-Verankerung in der GoBD-Hash-Chain, Verifikation gegen Live-Index; `eah archive ers` / `verify --ers`)
- [x] Z7-Datenzugriff-Export (GDPdU-konformes CSV/DSC-Format; ausgeliefert in v0.3, siehe unten)

## v0.3 — Connector-Layer & Operationalisierung (teilweise done)
- [x] Z7/GDPdU-Export (`eah … export-z7`: index.xml + CSV + Belege + SHA256SUMS)
- [x] OpenAPI-Spec (3.1) + Zero-Dependency-Python-SDK (`client.py`)
- [x] Docker/On-Prem-Paket (`Dockerfile`, `docs/deploy-docker.md`)
- [x] Bulk-Benchmark: ~6.800–7.200 Belege/min bei voller Pipeline (nach SaxonC-Pooling, Stand 2026-09-01; `docs/benchmark-results.md`)
- [x] Webhooks für Fachsoftware (JTL/Handwerk/awork-Klasse) — `webhooks.json` je (Mandanten-)Root, HMAC-SHA256-signiert (`X-EAH-Signature`), fail-open mit sichtbarem Status (CLI/`webhooks`-API-Feld), Idempotenz (Dedup löst kein Event aus)
- [x] Mehrmandantenfähigkeit (Archiv-Roots je Mandant: `--tenant NAME` / `EAH_TENANT` → isoliertes Archiv unter `<root>/tenants/<NAME>`)
- [x] Eingangsordner/E-Mail-Watchers (IMAP) als Ingest-Quellen (`eah watch`: Polling statt IDLE, `\Seen` als Fortschrittszeiger, XML/PDF-Anhänge durch dieselbe Pipeline wie `put`, `--once` cron-tauglich mit Alert-Exit-Code, stdlib-only)
- [x] DATEV accounting:documents-Weiterleitung valider Belege (`eah … export-datev`: Bundle `datev-export/` mit Original-XML/manifest.csv/SHA256SUMS/chain-report — ohne Zugangsdaten; opt-in `--push` an accounting:documents mit Bearer-Token via `--token-file`/`EAH_DATEV_TOKEN` (nie argv), append-only `datev-push-log.jsonl` als Idempotenzbasis, #DCO01253 = duplicate statt Fehler (SHA-256-Upload-Namen), Preflight vor dem ersten Netzaufruf, stdlib-only; siehe docs/datev-export.md)

## v0.4 — Härtung & Ingest-Robustheit (done)
- [x] PDF-Retention über alle Ingest-Pfade (CLI + Web-API) inkl. `verify --deep`
- [x] Tolerantes Laden + Quarantäne für korrupte Index-Zeilen, Dateisperre gegen parallele Schreiber
- [x] API-Härtung: optionale Bearer-Auth (`--token`/`EAH_TOKEN`), Request-Body-Limit 25 MB (HTTP 413), opt-in Access-Log (JSONL im Archiv-Root)
- [x] SDK: Content-Disposition mit Dateinamen (pdf_filename beim PDF-, Entry-Dateiname beim XML-Ingest)

## v1.0 — White-Label-Embedding (done)
- [x] Python-SDK + OpenAPI-Spec der Web-API (v0.3 ausgeliefert: client.py, openapi.json)
- [x] On-Prem-Paketierung (Docker Compose + `.env.example`), Lizenzschlüssel (Ed25519-signierte Lizenzdateien, offline prüfbar; Evaluationsmodus ohne Lizenz; bewusst nicht-brickend — nur Mandanten-Neuanlage wird begrenzt, siehe docs/licensing.md)
- [x] Performance: SaxonC-Pooling (Processor + kompilierte XSLTs pro Engine gecacht, Dokument wird einmal statt je Schematron geparst) — Bulk 6.800–7.200 Belege/min, siehe docs/benchmark-results.md
- [x] Betrieb, Advisor & Integrationen: `ThreadingHTTPServer`, SQLite-Read-Cache (`index.cache.sqlite`), `/metrics`, `--log-format json`, dynamisches `/t/<tenant>/…`-Routing, IMAP `IDLE`, externes ERS-Anchoring, `advisor.py` (`eah archive explain`), `examples/` (CI/CD, Node, Go, PHP, curl), Hero-Page (`docs/index.html`) & 4-sprachige Blog-Writeups (`docs/blog/`)

## Ausblick (Post-v1.0)
- [ ] **E2E-Tests für `examples/` in CI:** Node-, Go-, PHP- und `curl`-Beispiele automatisiert gegen `eah serve` testen
- [ ] **Erweiterte OpenAPI-Spec & Batch-Ingest:** `openapi.json` um Multi-Tenant-, `/metrics`- und Advisor-Endpunkte erweitern; optionalen Batch-Ingest-Endpunkt prüfen
- [ ] **PDF/A-Prüfbericht:** Optionaler visuell archivierbarer Validierungsbericht zusätzlich zum Original-XML
- [ ] **TR-ESOR-Ausbaustufen (Optionen B/C):** Vollständige RFC-4998-/TR-ESOR-Konformität bei Bedarf nachziehen (`docs/tr-esor-roadmap.md`)
