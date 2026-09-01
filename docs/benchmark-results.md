# Benchmark: Bulk-Ingest & Query

Korpus: 100 synthetische XRechnung-UBL-Varianten (basierend auf KoSIT-Testsuite 01.01a),
jeweils vollständige Pipeline: Profil-Routing → XSD → 2× Schematron → Struktur-Extraktion → Store.
Ohne View-Rendering, ohne TSA (reine Validierungs-/Archivlast).

## Aktuell (2026-09-01, macOS Ventura 13.7, Intel MacBook Pro, SaxonC-HE via saxonche)

`python -m einvoice_archive_hub.benchmark --n 100`, zwei Messläufe nach dem
SaxonC-Pooling-Audit (Doppel-Parse je Schematron entfernt: das Dokument wird
jetzt einmal geparst und an alle Schematron-Läufe übergeben):

| Metrik | Lauf 1 | Lauf 2 |
|---|---|---|
| n | 100 | 100 |
| compile_ms_cold (einmalig, pro Prozess) | 611 | 625 |
| ingest_total_s | 0.88 | 0.83 |
| ingest_per_doc_ms_median | 7.7 | 7.2 |
| ingest_per_doc_ms_p95 | 9.3 | 8.9 |
| throughput_docs_per_min | **6809** | **7224** |
| query_ms_all | 1.8 | 1.9 |
| chain_verify_ms | 3.6 | 4.1 |
| chain_ok | True | True |

Vorher (gleiche Maschine, gleicher Tag, vor der Optimierung): 9,4 ms Median,
5882 Belege/min — die Entfernung des Doppel-Parsens spart ~20 % pro Beleg.

## Phasenprofil pro Beleg (warm, n=100)

Routing 0,1 ms · XSD-Validierung 0,1 ms · SaxonC `parse_xml` 0,4 ms ·
2× Schematron-Transform 4,4 ms · Rest (Struktur-Extraktion, Store,
SVRL-Parsing) ~2 ms. Die kompilierten Schematron-XSLTs (611–631 ms einmalig)
werden pro Engine gecacht (`ValidationEngine._xslt_cache`), ebenso XSDs und
der `PySaxonProcessor`; alle Einstiegspunkte (CLI, Benchmark, Web-UI-Server)
erzeugen die Engine einmal und nutzen sie wiederverwendet.

## Historisch (ältere Messung, Vor-Pooling-Audit)

| Metrik | Wert |
|---|---|
| n | 100 |
| compile_ms_cold | 3216 |
| ingest_total_s | 4.43 |
| ingest_per_doc_ms_median | 31.2 |
| ingest_per_doc_ms_p95 | 109.0 |
| throughput_docs_per_min | 1354 |
| query_ms_all | 9.2 |
| chain_verify_ms | 13.2 |
| chain_ok | True |
