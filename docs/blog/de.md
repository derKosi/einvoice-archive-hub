# XML-natives E-Rechnungsarchiv ohne Java: Architektur, GoBD-Hash-Chain und Praxisbetrieb

Mit der schrittweisen E-Rechnungspflicht (Ausstellungspflicht generell ab 2028) verschiebt sich ein zentrales Detail der Buchhaltungs-IT: Das Finanzamt prüft künftig gegen **strukturierte XML-Daten** nach EN16931 / XRechnung 3.0.2 — nicht gegen eine visuell gerenderte PDF-Kopie. Wer nur PDFs archiviert, verliert den maschinenlesbaren Beweisträger.

Genau für diese Lücke entstand **einvoice-archive-hub** (`eah`): ein schlankes, XML-natives E-Rechnungsarchiv auf Python-Basis, das KoSIT-äquivalente Validierung, GoBD-konforme Hash-Chain-Speicherung, Zeitstempel, DATEV-/GDPdU-Exporte und einen HTTP-Service ohne JVM-Overhead vereint.

---

## 1. Validierung ohne Java-Stack (~7.000 Belege/min)

Viele Organisationen betreiben den offiziellen Java-basierten KoSIT-Validator. Für Container-Umgebungen, CI/CD-Runner oder schlanke On-Prem-VMs ist eine JVM jedoch oft schwergewichtig.

`einvoice-archive-hub` bildet die zweistufige Prüflogik nativ ab:

1. **XSD-Schemaprüfung** mit `lxml`
2. **Schematron-Geschäftsregeln** über **SaxonC-HE** (`saxonche`) mit thread-lokaler Prozessor-Wiederverwendung
3. **Identisches Severity-Modell:** Muss-Regeln führen zu `valid=False` (Error), Soll-/Info-Regeln bleiben Warnungen.

Im Benchmark erreicht diese Pipeline rund **7.000 Belege pro Minute** (ca. 6.800–7.200 XMLs/min) auf einem einzelnen Prozess ohne Java-Runtime.

---

## 2. Append-only GoBD-Archiv & Beweiswerterhalt

Ein zentrales Prinzip des Projekts: **Auch invalide Rechnungen werden archiviert.** Ein fehlerhafter Beleg darf nicht still verworfen werden; stattdessen erhält er seinen Prüfstatus, wird per SHA-256 inhaltsadressiert gespeichert und idempotent über eine **append-only JSONL-Hash-Chain** verkettet.

Darauf setzen optionale Nachweisschichten auf:

- **RFC-3161-Zeitstempel (TSA)** inklusive OCSP/CRL-Revocation-Prüfung (mit strikter Worst-of-Aggregation: Prüfungsfehler ergeben „unbekannt“, niemals still „ok“).
- **TR-ESOR-inspirierte Evidence Records** mit Merkle-Tree-Wurzeln und optionaler externer Anker-Sicherung (`--anchor-file` / `--anchor-webhook`).
- **Z7 / GDPdU-Export** sowie **Verfahrensdokumentation** direkt per CLI (`eah archive vdoku`, `eah archive export-z7`).

Für schnelle Abfragen pflegt der Store zusätzlich einen abgeleiteten SQLite-Read-Cache (`index.cache.sqlite`), während die Hash-Chain die alleinige Quelle der Wahrheit bleibt.

---

## 3. Vom kryptischen Schematron-Code zum konkreten Lieferanten-Feedback

Ein häufiges Praxisproblem: Ein technischer Fehler wie `BR-CO-10` oder unklare Angaben wie mehrere Skonto-Fristen im Freitext helfen der Buchhaltung allein wenig.

Deshalb analysiert `advisor.py` (`eah archive explain <doc_id>` sowie direkt in der Web-UI) Belege zusätzlich auf Praxisfallstricke (z. B. fehlende Positionsbeträge oder mehrere Skonti) und generiert eine **fertige Rückmelde-Vorlage für den Rechnungssteller**.

---

## 4. CI/CD, APIs & Multi-Mandanten-Betrieb

`einvoice-archive-hub` eignet sich sowohl als Gate in Entwicklungs-Pipelines als auch als dauerhafter Service:

- **CI/CD-Gate:** `eah validate fixtures/*.xml --json` liefert Exit-Code `0`, wenn alle Belege gültig sind, und `1`, sobald mindestens ein Beleg durchfällt.
- **HTTP-API & Web-UI:** `eah serve` bietet `/api/validate`, `/api/ingest`, `/api/entries`, `/healthz`, Prometheus `/metrics` und optionales Multi-Tenant-Routing unter `/t/<tenant>/...` mit vollständig isolierten Mandanten-Roots.
- **Integrationen:** ZUGFeRD PDF/A-3-Extraktion, IMAP-Postfach-Watcher (`imapwatch`), fail-open HMAC-Webhooks, valid-only DATEV-Export (`accounting:documents`) sowie offizielle Python- und .NET-Bindings.

---

## 5. Und was ist mit dem EU AI Act?

Kurz gesagt: **Er greift hier nicht als KI-System.** `einvoice-archive-hub` verwendet weder LLMs noch Machine Learning oder probabilistische Klassifikation. Alle Prüfungen beruhen zu **100 % auf deterministischen Regeln** (XSD, Schematron, kryptografische Hashes, RFC-3161-Signaturen).

Gerade in steuerlichen und GoBD-relevanten Prozessen ist das ein bewusstes Architekturmerkmal: Gleicher Input liefert jederzeit reproduzierbar denselben Befund — ohne Halluzinationen und ohne KI-Compliance-Risiko.
