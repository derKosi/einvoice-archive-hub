# TR-ESOR-Vollausbau — Entscheidungsvorlage

Stand: 2026-09-06 · Ausgangsbasis: ERS-Anlehnung (Merkle-Bäume RFC-6962-Stil,
RFC-3161-Ankerung, chain_tip-Verankerung in der GoBD-Hash-Chain, v0.5.0).

## Warum überhaupt TR-ESOR?

Die ERS-Anlehnung liefert **technische** Beweisrecords. BSI TR-03125 definiert
darüber hinaus ein **erkennbares Verfahren**: Prüfbehörden und Auditoren kennen
die Begriffe ARS (Archive Submission/Receipt), Katalog (zulässige Algorithmen/
Policies, Übergangsfristen) und die Profilierung für XRechnung-Belege. Ein
TR-ESOR-konformes Modul ist ein härteres Verkaufsargument als eine Eigenkonstruktion.

## Was der Vollausbau zusätzlich bringt

1. **ARS-Protokoll**: Submission/Receipt als definierte Austeinheit (statt
   rein dateisystembasierter Records) — API-Konformität, die ein Auditor abprüfen kann.
2. **Katalog**: dynamische Gültigkeitsbewertung der verwendeten Algorithmen
   (Hash-/Signaturalgorithmen mit Übergangsfristen), nicht statisch gepinnt.
3. **ER-Rechnung-Profil**: Profilierung der Evidence Records auf E-Rechnungs-
   Belege inkl. Metadatenbindung (Business-Felder ↔ Beleg-Hashes).
4. **Zeitstempel-Qualität**: qualifizierte Zeitstempel (QtST) von akkreditierten
   TSAs statt freetsa — erfordert fremde Dienste/Verträge (Fremddaten!).

## Optionen

| Option | Inhalt | Aufwand | Ohne dich machbar? |
|---|---|---|---|
| A | Status quo (ERS-Anlehnung) + Audit-Vorbereitungsdoku | — | ✅ erledigt |
| B | **ARS/Katalog/ER-Profil als Konformitäts-Subset** (weiche TR-ESOR-Nähe, Selbstdeklaration „TR-ESOR-inspiriert") | groß (2–3 Wochen Teilzeit) | ⚠️ technisch ja, Zielbild sollte abgestimmt sein |
| C | Vollkonformität inkl. qualifizierter Komponenten | sehr groß + externe Verträge (QtST-Dienst, ggf. Zertifizierung) | ❌ braucht dich (Dienste, ggf. Zertifizierungsverfahren) |

## Offene Entscheidungen (du)

1. Ziel: B-Subset als „TR-ESOR-inspiriert" oder echte Konformitätserklärung?
2. Zertifizierung anstreben (formales Verfahren, nicht nur Code) oder
   Selbstdeklaration + Auditor-Gespräch?
3. Qualifizierte TSA: welcher Anbieter/Vertrag?
4. ARS als Dateiformat weiter (aktuell) oder als HTTP-API (Mandanten-/OEM-Fall)?

## Empfehlung

B als nächster Meilenstein (v0.6): ARS-Datei-/API-Form + Katalog-Modul +
ER-Rechnung-Profil, beiweiterhin offline testbar. C erst mit einem Design-
Partner/Pilotkunden (der Drift-und-Aufwand-Risiko trägt).

## Grenzen

Kein Bestandteil dieses Repos: Rechtsberatung, Zertifizierungsverfahren,
Verträge mit akkreditierten Diensten. Der Code kann Konformität *vorbereiten*,
Erklärungen und Prüfungen passieren extern.
