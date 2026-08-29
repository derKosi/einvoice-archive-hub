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
- [x] RFC 3161 Zeitstempel (TSA-Anbindung, Default freetsa.org; Token-Ablage + Imprint-Prüfung)
- [x] Verfahrensdokumentation automatisch generiert aus Store-Metadaten (`eah … vdoku`)
- [ ] TR-ESOR ARS/Evidence-Records (X-ArchivE-Rechnung-Anlehnung)
- [ ] Z7-Datenzugriff-Export (GDPdU-konformes CSV/DSC-Format)

## v0.3 — Connector-Layer & Operationalisierung (teilweise done)
- [x] Z7/GDPdU-Export (`eah … export-z7`: index.xml + CSV + Belege + SHA256SUMS)
- [x] OpenAPI-Spec (3.1) + Zero-Dependency-Python-SDK (`client.py`)
- [x] Docker/On-Prem-Paket (`Dockerfile`, `docs/deploy-docker.md`)
- [x] Bulk-Benchmark: 1.354 Belege/min bei voller Pipeline (`docs/benchmark-results.md`)
- [ ] Webhooks für Fachsoftware (JTL/Handwerk/awork-Klasse)
- [ ] Mehrmandantenfähigkeit (Archiv-Roots je Mandant)
- [ ] Eingangsordner/E-Mail-Watchers (IMAP) als Ingest-Quellen
- [ ] DATEV accounting:documents-Weiterleitung valider Belege

## v1.0 — White-Label-Embedding
- [ ] Python-SDK + OpenAPI-Spec der Web-API
- [ ] On-Prem-Paketierung (Docker Compose), Lizenzschlüssel
- [ ] Performance: SaxonC-Pooling, Bulk-Ingest ≥ 100 Belege/min
