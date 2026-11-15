# Building an XML-Native E-Invoice Archive Without Java: Architecture, GoBD Hash Chains, and CI/CD

As mandatory B2B e-invoicing rolls out in Germany (with general issuance obligations starting in 2028), a subtle compliance shift catches many teams off guard: tax audits validate against **structured XML data** (EN16931 / XRechnung 3.0.2), not a rendered PDF. Archiving PDFs alone discards the machine-readable legal original.

**einvoice-archive-hub** (`eah`) was built to close that gap: an XML-native, deterministic archive and validation hub written in Python, delivering KoSIT-equivalent validation without a JVM, append-only GoBD tamper-evidence, RFC-3161 timestamps, and clean integrations from CI/CD gates to DATEV and GDPdU/Z7 exports.

---

## 1. KoSIT-Equivalent Validation Without the JVM (~7,000 Invoices/min)

Many teams rely on the Java-based KoSIT validator, which works well locally but feels heavy in lightweight containers or CI runners.

`einvoice-archive-hub` implements the two-stage validation pipeline natively:

1. **XSD schema validation** via `lxml`
2. **Schematron business rules** via **SaxonC-HE** (`saxonche`) using thread-local processor instances
3. **Exact KoSIT severity mapping:** mandatory rules fail validation (`valid=False`), while recommendations remain warnings.

In repository benchmarks, a single process validates roughly **7,000 invoices per minute** (~6,800–7,200 XMLs/min) with zero Java dependency.

---

## 2. Append-Only GoBD Storage and Evidence Preservation

A core design rule in `einvoice-archive-hub` is that **invalid invoices are still archived**. Instead of silently dropping bad inputs, the store assigns a `doc_id`, writes the raw XML blob addressed by SHA-256, and appends an entry to a hash-chained JSONL index.

Optional integrity layers build on top of that foundation:

- **RFC-3161 Timestamping (TSA)** with OCSP/CRL revocation checking (strict worst-of aggregation: check failures report "unknown", never silently "ok").
- **TR-ESOR-inspired Evidence Records** using Merkle roots over archive slices, plus automated external head anchoring (`--anchor-file` / `--anchor-webhook`).
- **Audit & Tax Exports:** Z7/GDPdU export (`eah archive export-z7`), generated procedural documentation (`eah archive vdoku`), and valid-only forwarding to DATEV (`accounting:documents`).

For fast queries, the store maintains a derived SQLite read cache (`index.cache.sqlite`) while keeping the append-only hash chain as the sole source of truth.

---

## 3. Turning Cryptic Validation Codes Into Actionable Supplier Feedback

Validation errors like `BR-CO-10` or ambiguous free-text payment terms (such as multiple cash-discount dates in unstructured text) are hard for accounting teams to act on.

`advisor.py` (`eah archive explain <doc_id>` and the `/entry/<doc_id>` web view) inspects invoices for common real-world pitfalls and generates a ready-to-send explanation template so recipients can tell issuers exactly what needs fixing.

---

## 4. CI/CD Gates, HTTP APIs, and Multi-Tenancy

`einvoice-archive-hub` works both as a build-time gate and as a production service:

- **CI/CD Gate:** `eah validate fixtures/*.xml --json` exits `0` when all invoices pass and `1` if any invoice is invalid.
- **HTTP Service:** `eah serve` exposes `/api/validate`, `/api/ingest`, `/api/entries`, `/healthz`, Prometheus `/metrics`, and optional isolated multi-tenant routing under `/t/<tenant>/...`.
- **Ecosystem Support:** ZUGFeRD PDF/A-3 XML extraction, IMAP mailbox ingestion (polling and IDLE), fail-open HMAC webhooks, a zero-dependency Python SDK (`ArchiveClient`), `.NET` bindings, and examples for Node.js, Go, PHP, and GitHub Actions.

---

## 5. Does the EU AI Act Apply Here?

No. `einvoice-archive-hub` contains **zero AI, machine learning, or LLM components**. Every validation, hash, timestamp, and export is **100% deterministic**. For financial compliance and tax audits, determinism is a feature: identical input always produces the exact same auditable result.
