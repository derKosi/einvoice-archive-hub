# OEM-Integrations-Guide: Was Softwarehersteller wirklich brauchen

*Zielgruppe: CTO/Produktverantwortliche von Fachsoftware-Herstellern (Handwerk, Bau,
Energie, Kanzleien), die bis 2027 E-Rechnungs-Ausstellung anbieten müssen und den
Compliance-/Archiv-Teil kaufen wollen, statt ihn zu bauen.*

## 1. Die ehrliche Aufteilung des Problems

E-Rechnungspflicht für einen Hersteller ist **drei verschiedene Probleme**:

| Problem | Wer bietet das schon? | Unser Fokus |
|---|---|---|
| **A. XML erzeugen** (Rechnungsdaten → valides XRechnung/ZUGFeRD-XML) | Soft-Xpansion-SDK, B2Brouter eDocSync, QuoteCash-API, ERP-Baukästen (Telerik, TextControl) — **belegt commodity** | ❌ nicht unser Feld |
| **B. Transport/Format-Detail** (Access Points, Leitweg-ID-Routing, PDF/A-3-Wrapping) | Peppol-APs (Dutzende), EDI-Anbieter — commodity | ❌ nicht unser Feld |
| **C. Compliance-Dauerzustand** (validieren, GoBD-archivieren, beweisen, abfragen, prüfungsfertig exportieren) | **Niemand als einbettbares Modul** — nur als DMS-Großlösung (d.velop/ELO/DocuWare) mit DMS-Einführungsprojekt | ✅ **unser Produkt** |

Hersteller sparen genau bei C die meisten Dev-Wochen — dort, wo der Markt nichts
Fertiges bietet. A können sie für klein Geld zukaufen oder (bei Vorhandensein von
Rechnungsdaten ohnehin) selbst generieren. C ist der Teil, der bei Selbstbau
Monate frisst und bei Prüfungen kompliziert scheitert.

## 2. Was wir liefern (und was das spart)

### Die 5-API-Oberfläche — alles, was eine Integration braucht

| Endpoint | Zweck | Typische Aufrufe/Monat |
|---|---|---|
| `POST /api/validate` | Prüfung **ohne Archivierung**: „Darf diese Rechnung raus?" — Sende-Preview, CI-Gate, Inline-Fehler für den User | hoch (pro Rechnungserstellung) |
| `POST /api/ingest` | Validieren **und** archivieren: XML oder ZUGFeRD-PDF; liefert doc_id + Viewer-Link | mittel (pro versendeter/gekaufter Rechnung) |
| `GET /api/entries` | Strukturdaten-Abfrage mit Filtern (Kunde, Datum, Betrag, Status) | niedrig (Reportings, Such-UI) |
| `GET /doc/{id}` | **Offizieller KoSIT-Viewer** als Link/eingebettet — Hersteller baut keinen Rechnungs-Viewer | hoch (jeder Belegklick im Support/Service) |
| `GET /blob/{sha}.xml` | Original-XML je Beleg (Weiterleitung an Steuerberater, DATEV-Kanäle) | niedrig |

Dazu: Hash-Chain-Verify + Z7-Export + Verfahrensdoku als **CLI/On-Prem-Pflicht im
Betriebsfall** — kein Bestandteil des Produkt-APIs, aber vom Hersteller versprechbar.

### Konkrete Ersparnis (Selbstbau-Schätzung, in Entwickler-Wochen)

| Selbstbau-Block | Wochen | Warum teuer |
|---|---|---|
| Schematron-Pipeline betreiben (KoSIT-Kompilierung, Versionierung je XRechnung-Release) | 4–6 | Java-Toolchain, Update-Zyklen, Korrektheit beweisen |
| GoBD-Archivkern (unveränderbar, Verfahrensdoku, Verzeichnis-, Lösch- und Versionsvermeidung) | 6–10 | Fachwissen; Fehler fallen erst bei der Betriebsprüfung auf |
| Z7/GDPdU-Export + Index-XML korrekt | 3–5 | Domänenspezifisch, wenig Copy-Paste-Quellen |
| Zeitstempel-Anbindung (RFC 3161, Token-Ablage, Imprint-Prüfung) | 2–3 | ASN.1-Wüste |
| Rechnungs-Viewer (lesbare Darstellung von XML ohne eigenes UI-Team) | 4–8 | XSLT-Viewer sind schwer richtig zu machen |
| Testing/Verifikation (offizielle Testsuite als Regression) | 2–3 | KoSIT-Testsuite korrekt anbinden |
| **Summe Selbstbau** | **21–35** | ≈ 6–9 Monate für 1–2 Entwickler |
| **Unsere Integration** | **2–6** | API-Spec + SDK + Docker-Image vorhanden |

**Die Aussage für den Sales-Call ist also nicht „Wir sparen Ihnen 90 %", sondern:
„Ihr Team baut in 2–6 Wochen die Integration, die es sonst in 6–9 Monaten selbst
bauen würde — und die Erste Betriebsprüfung ist dann ein Export-Klick, kein Projekt."**

## 3. Was wir NICHT liefern (und warum das ehrlich wichtig ist)

- **XML-Generierung aus Rechnungsdaten** — der Hersteller hat seine Rechnungsdaten
  ohnehin; er braucht einen Generator (soft-xpansion SDK etc., Fremdkosten) oder
  generiert selbst. Wir sind die *Post-Box und Beweiskette*, nicht die Druckerei.
- **Peppol-Access-Point / Leitweg-Routing** — commodity, Fremd-Anbieter.
- **DATEV-Kanzlei-Export** — möglich via accounting:documents-API, aber das ist eine
  Partner-Entscheidung (DATEV-Marktplatz), kein Bestandteil von v0.3.
  (Stand heute: generischer Weiterleitungspfad existiert — `eah … export-datev`
  als Bundle und opt-in `--push` mit Bearer-Token, `docs/datev-export.md`;
  Marktplatz-/Partner-Anbindung bleibt separates Thema.)
- **eIDAS-qualifizierte Zeitstempel / TR-ESOR** — Architektur vorbereitet (TSA-URL
  konfigurierbar, Token-Ablage vorhanden), Ausbau bei Kundennachfrage.

## 4. Integrationsrezept (der eigentliche Deal)

**Stufe 1 — Senden (Woche 1):** Beim Rechnungsversand `POST /api/validate` mit
generiertem XML. Antwort zeigt Fehler inline im eigenen UI (Felder aus `findings`
mit `rule` und `location`). Fertig: „XRechnung-tauglich"-Badge in der Software.

**Stufe 2 — Archivieren (Woche 2–3):** Nach Versand `POST /api/ingest`; doc_id im
eigenen Vorgangsdatensatz speichern. Belegklick öffnet `GET /doc/{id}` (KoSIT-Viewer,
Brand-fähig via iframe). Fertig: GoBD-Archiv ohne eigene Archivlogik.

**Stufe 3 — Abfragen (Woche 3–4):** `GET /api/entries` für Listenseiten, Reportings,
Steuerberater-Exporte im eigenen UI. Original-XML via `GET /blob/{sha}.xml` für
Weiterleitung an Kanzleien.

**Stufe 4 — Prüfung (ab sofort vorhanden):** Z7-Export + Verfahrensdoku + Chain-Report
per CLI — der Hersteller vermarktet das als eigenes Feature („Betriebsprüfung auf
Knopfdruck") unter seinem Brand. White-Label-ready.

## 5. Öffnungs-Typen je Herstellertyp

| Herstellertyp | Typische Integration | Was er hören will |
|---|---|---|
| Handwerks-/Bau-Suite (HERO/WinWorker-Klasse) | Stufe 1–2, Viewer-iframe | „Deadline 2027 halten ohne R&D-Stopp" |
| Kanzlei-/Verwaltungssoftware | Stufe 2–3, Z7-Export | „Prüfungssicherheit als Verkaufsargument gegenüber Mandanten" |
| B2G-Lieferanten-ERP | Stufe 1 + Leitweg-ID-Checks (aus Struktur-Index) | „Keine bouncten B2G-Rechnungen" |
| On-Prem-ERP (KMU) | Docker-Image + alle Stufen | „Daten bleiben im Haus" |

## 6. Was jetzt konkret zu tun ist (nächste Schritte)

1. **Demo-Video/Screencast** (5 min): `POST /api/validate` → `POST /api/ingest` →
   Viewer → Z7-Export. Auf Landing Page einbetten (BOFU-Treiber).
2. **Self-Service-Demo** aufsetzen (Docker auf kleinem VPS, Upload gegen AGB).
3. **Build-vs-Buy-1-Pager** aus diesem Dokument destillieren (für CTO-Calls).
4. **OpenAPI-Spec live verlinken** (`openapi.json`) — Entwickler vertrauen Specs.
5. **Erstgespräche** (wenn bereit): Ziel = 2 Design-Partner für Stufe-1-Integration.
