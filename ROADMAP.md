# ROADMAP

## v0.1 — Vertical Slice (done)
- [x] KoSIT-äquivalentes Szenario-Routing (XRechnung 3.0.2 UBL/CII + EN16931)
- [x] XSD + Schematron (SaxonC, ohne Java), SVRL → Findings mit korrektem Severity-Modell
- [x] GoBD-Archiv: SHA-256-Blobs, append-only Index, Hash-Chain, Idempotenz
- [x] Struktur-Index (UBL & CII), Query/Aggregation per CLI
- [x] Offizieller XRechnung-Viewer eingebettet + Web-UI + Ingest-API
- [x] CI (GitHub Actions)

## v0.2 — Compliance-Tiefe
- [ ] RFC 3161 Zeitstempel (TSA-Anbindung) pro archiviertem Dokument
- [ ] TR-ESOR ARS/Evidence-Records (X-ArchivE-Rechnung-Anlehnung)
- [ ] Verfahrensdokumentations-Export (maschinell generiert aus Store-Metadaten)
- [ ] Z7-Datenzugriff-Export (GDPdU-konformes CSV/DSC-Format)
- [ ] ZUGFeRD 2.x (PDF/A-3-Container) annehmen, XML extrahieren, PDF beweiskräftig mitspeichern

## v0.3 — Connector-Layer (Hypothese aus dem Market Research)
- [ ] Eingangsordner/E-Mail-Watchers (IMAP) als Ingest-Quellen
- [ ] DATEV accounting:documents-Weiterleitung valider Belege
- [ ] Webhooks für Fachsoftware (JTL/Handwerk/awork-Klasse)
- [ ] Mehrmandantenfähigkeit (Archiv-Roots je Mandant)

## v1.0 — White-Label-Embedding
- [ ] Python-SDK + OpenAPI-Spec der Web-API
- [ ] On-Prem-Paketierung (Docker Compose), Lizenzschlüssel
- [ ] Performance: SaxonC-Pooling, Bulk-Ingest ≥ 100 Belege/min
