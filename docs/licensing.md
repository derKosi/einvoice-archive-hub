# Lizenzierung (On-Prem / White-Label)

Stand: v1.0 (ROADMAP). Modell: **offline-verifizierbare, Ed25519-signierte
Lizenzdatei** — kein Telefon-Home, kein Key-Server, prüfbar ohne Netz.

## Betriebsmodell (bewusst nicht-brickend)

GoBD-Verfügbarkeit geht vor: Eine fehlende, abgelaufene oder ungültige
Lizenz **blockiert niemals** Zugriff auf das Archiv (Lese- wie Schreib-
wege). Die Lizenz steuert:

| Aspekt | Ohne Lizenz (Evaluation) | Mit Lizenz |
|---|---|---|
| Funktion | **vollständig** | vollständig |
| Mandanten (Neuanlage) | max. **1** | `max_tenants` (null = unbegrenzt) |
| Ablaufdatum | – | `expires_at` (null = unbefristet); danach weiter betreibbar, neues Mandanten-Limit wie Evaluation |
| Sichtbarkeit | Banner „Evaluationsmodus" | Lizenznehmer + Tier im Banner/UI-Fußzeile |

Bestehende Mandanten-Archive bleiben nach Ablauf/Limit vollständig nutzbar —
begrenzt wird ausschließlich die **Neuanlage** weiterer Mandanten
(`eah archive put --tenant …`, Exit 2 mit klarer Meldung). `/healthz`
meldet den Lizenzstatus als `license: ok | expired | unbekannt | none`
(ohne PII; `unbekannt` = `expires_at` ist kein gültiges ISO-Datum —
fail-open, Betrieb und Mandanten-Limit laufen unverändert weiter, beim
Laden wird einmalig eine stderr-Warnung ausgegeben).

Damit ist die Lizenz ein **Honesty-/Support-Gate** (Docker-Image, Support,
Update-Anspruch, OEM-Rechte per Vertrag), kein technischer Archiv-Lock.
Das ist gewollt: Die Compliance-Beweiskette (Hash-Chain, append-only) darf
nie an einer Lizenzprüfung scheitern.

## Limitierungen des Mandanten-Limits (bewusst weiche Umsatzsteuerung)

Das Mandanten-Limit ist eine **weiche Umsatzsteuerung, keine Sicherheits-
grenze** — wie im Design vorgesehen (nicht-brickend geht vor). Technisch
wird die Neuanlage als exklusiver Verzeichnis-Claim realisiert: Das Gate
legt `tenants/<Name>` atomar per `os.mkdir` an (FileExistsError =
Bestandsmandant → nie begrenzt); nur der Anleger prüft das Limit gegen die
Bestandsmenge vor seinem Claim. Daraus folgen die Grenzen:

- **Verzeichnis-Bypass**: Wer Dateisystem-Zugriff auf das Archiv-Root hat,
  kann `tenants/<Name>` manuell anlegen (z. B. `mkdir -p`). Der Ordner zählt
  dann als Bestandsmandant und umgeht das Limit. Schutz ausschließlich per
  Betriebsumgebung (Dateisystem-Rechte, Compose-User) — nicht per Lizenz.
  Bewusst weiche Semantik: **Ein existierender Ordner gilt immer als
  Bestandsmandant und ist nie begrenzt** — auch wenn er unbeabsichtigt
  entstanden ist. Beliebige Junk-Ordner unter `tenants/` „verbrennen"
  Limit-Slots damit dauerhaft (`count_tenants` zählt jedes Unterverzeichnis).
  Über die CLI angelegte Namen sind gegen Pfad-Traversale validiert
  (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` — kein Trenner, kein führender
  Punkt, keine `..`-Sequenz); manuell angelegte Ordner umgehen diese
  Validierung und zählen trotzdem.
- **Dateisystem-Semantik statt zentralem Lock**: Der Claim linearisiert die
  Neuanlage ohne globale Sperre. Rest-Risiko im Mikrosekunden-Fenster:
  Racen zwei Prozesse um *denselben* Namen, während das Limit bereits
  erreicht ist, kann der Verlierer (FileExistsError → "Bestandsmandant")
  den kurzzeitig existierenden Ordner des Siegers beschreiben, bevor der
  Rollback greift — Worst Case ein Mandant über Limit, nie Datenverlust.
  Racen um *verschiedene* Namen am Limit scheitern ggf. alle (sichere
  Richtung: nichts überschreitet das Limit, Rollback ist sauber).
- **Nicht brickend by design**: Das Limit trifft nur die Neuanlage; fehlende
  Lizenz, Ablauf oder 'unbekannt'-Status blockieren Lese-/Schreibzugriff
  niemals (GoBD-Verfügbarkeit).

## Lizenzdatei

Textdatei, PEM-artig:

```
-----BEGIN EAH LICENSE-----
<base64url(payload-JSON)>.<base64url(Ed25519-Signatur über die Payload-Bytes)>
-----END EAH LICENSE-----
```

Payload (JSON, sortierte Keys, UTF-8):

```json
{"expires_at": "2027-09-01", "issued_at": "2026-09-02",
 "license_id": "EAH-7DBD3A35", "licensee": "Muster GmbH",
 "max_tenants": 1, "product": "einvoice-archive-hub", "tier": "standard"}
```

- `product` muss exakt `einvoice-archive-hub` sein (fremde Lizenzen → ungültig).
- Signaturprüfung über die exakten Payload-Bytes (keine Kanonisierung).
- Public Key ist in `licensing.py` (`PUBLIC_KEY_PEM`) eingebettet;
  der private Signing-Key liegt **ausschließlich** beim Lizenzgeber
  (Default `~/.eah-licenses/eah-license-signing.pem`, 0600, niemals im Repo).

## Ablageorte / Auflösung

`eah` löst die Lizenz in dieser Reihenfolge auf (fail-open, siehe
`licensing.find_license`):

1. `EAH_LICENSE` — Pfad zur Datei (Compose setzt diesen; Datei fehlt →
   Evaluationsmodus, *nicht* als Fehler gewertet)
2. `<root>/license.txt` — im Archiv-Root (dorthin installiert)

## Kommandos

```bash
# Vom Lizenzgeber erhaltene Datei prüfen (ohne sie zu installieren):
eah license show muster-gmbh-license.txt

# Installieren (landet als <root>/license.txt; --force zum Ersetzen):
eah license install muster-gmbh-license.txt

# Status: gefundene Quelle, Lizenznehmer, Ablauf, Mandanten aktiv/Limit:
eah license --root /data/archive status
```

## Lizenzgeber-Workflow (interner Ablauf)

```bash
# 1) Einmalig: Signing-Key erzeugen (Private Key nach ~/.eah-licenses/)
python3 scripts/license-keygen.py

# 2) Je Kunde: Lizenz signieren + Selbst-Verifikation läuft mit
python3 scripts/license-sign.py \
  --licensee "Muster GmbH" --tier standard --max-tenants 1 \
  --expires 2027-09-01 --out muster-gmbh-license.txt
# OEM: --tier oem --max-tenants unlimited (ohne --expires = unbefristet)

# 3) Der Kunde installiert (s. o.) oder mountet via EAH_LICENSE.
```

Key-Rotation: neuen Key mit `license-keygen.py` erzeugen, neuen Public Key
ins nächste Release (`PUBLIC_KEY_PEM`) nehmen; Alt-Lizenzen bleiben solange
gültig, wie ihr Public Key eingebettet ist. `verify_license_bytes(…,
public_key_pem=…)` erlaubt einen Fallback-Chain späterer Versionen.

## Tiers

| Tier | `max_tenants` | Typischer Einsatz |
|---|---|---|
| `standard` | 1 (mehr gegen Aufpreis) | Einzelbetrieb On-Prem |
| `oem` | unbegrenzt (`null`) | White-Label durch Fachsoftware-Hersteller |
| Evaluation | 1 | ohne Lizenzdatei, volle Funktion |
