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
meldet den Lizenzstatus als `license: ok | expired | none` (ohne PII).

Damit ist die Lizenz ein **Honesty-/Support-Gate** (Docker-Image, Support,
Update-Anspruch, OEM-Rechte per Vertrag), kein technischer Archiv-Lock.
Das ist gewollt: Die Compliance-Beweiskette (Hash-Chain, append-only) darf
nie an einer Lizenzprüfung scheitern.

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
