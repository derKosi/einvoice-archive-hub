# Benchmark: Bulk-Ingest & Query

Korpus: 100 synthetische XRechnung-UBL-Varianten (basierend auf KoSIT-Testsuite 01.01a),
jeweils vollständige Pipeline: Profil-Routing → XSD → 2× Schematron → Struktur-Extraktion → Store.
Ohne View-Rendering, ohne TSA (reine Validierungs-/Archivlast).

| Metrik | Wert |
|---|---|
| n | 100 |
| compile_ms_cold | 3216 |
| ingest_total_s | 4.43 |
| ingest_per_doc_ms_median | 31.2 |
| ingest_per_doc_ms_p95 | 109.0 |
| throughput_docs_per_min | 1354 |
| query_ms_all | 9.2 |
| query_hits | 100 |
| chain_verify_ms | 13.2 |
| chain_ok | True |
