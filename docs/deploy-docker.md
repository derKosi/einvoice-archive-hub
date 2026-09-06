# On-Prem-Docker-Deployment (einvoice-archive-hub)

## Schnellstart (Docker Compose, v1.0-Paket)

```bash
cp .env.example .env        # optional: Port/Token/Mandant setzen
docker compose up -d --build
# -> http://localhost:8731   (Health: docker compose ps)

# Lizenz einspielen (optional; ohne Lizenz: Evaluationsmodus, s. docs/licensing.md):
cp muster-gmbh-license.txt .eah-license/license.txt   # Ordner wird von Compose angelegt
docker compose restart eah
# Status im Container:
docker compose exec eah eah license --root /data/archive status
```

Konfiguration über `.env` (Vorlage `.env.example`): `EAH_PORT`, `EAH_TOKEN`
(Bearer-Auth), `EAH_TENANT`, `EAH_ACCESS_LOG`, `EAH_DATA_DIR`
(Archivdaten, Default `./data-archive`), `EAH_LICENSE_DIR` (Lizenzordner,
Default `./.eah-license` — bewusst nicht `./license`, das kollidiert auf
macOS mit der `LICENSE`-Datei im Repo-Root).

## Schnellstart (ohne Compose)

```bash
docker build -t einvoice-archive-hub .
docker run -d --name eah \
  -p 8731:8731 \
  -v "$HOME/eah-archive:/data/archive" \
  einvoice-archive-hub
# -> http://localhost:8731
```

## Was der Container macht

- Startet die Web-UI + API (`eah serve`) auf Port 8731
- Archivdaten liegen im Volume `/data/archive` (Blobs, Index, Views, Timestamps)
- Validierungs-Ressourcen (KoSIT-XSDs/Schematrons, Viewer) sind im Image gebündelt

## Konfiguration

| Variable | Default | Bedeutung |
|---|---|---|
| `EAH_ROOT` | `/data/archive` | Archivverzeichnis im Container |
| `EAH_TENANT` | – | Mandant: Archiv unter `$(EAH_ROOT)/tenants/<NAME>` (isolierte Blobs/Index/Chain je Mandant); Backup je Mandant-Verzeichnis |
| `EAH_TOKEN` | – | Bearer-Auth auf allen Endpunkten außer `/healthz` |
| `EAH_ACCESS_LOG` | – | `1` → access-log.jsonl im Archiv-Root |
| `EAH_LICENSE` | – | Pfad zur Lizenzdatei (Compose: `/data/license/license.txt`); fehlt → Evaluationsmodus, siehe `docs/licensing.md` |

Webhooks: Ziele je (Mandanten-)Archiv in `<root>/webhooks.json` konfigurieren
(siehe README-Abschnitt „Webhooks"); die Datei liegt auf dem Volume und wird
je Versand frisch gelesen — kein Neustart nötig. Das Zustell-Journal
`webhook-delivery-log.jsonl` (Retry-Basis für `eah webhooks replay`) liegt
ebenfalls im (Mandanten-)Root auf dem Volume — nicht löschen/kürzen, sonst
sind fehlgeschlagene Events nicht mehr nachsendbar.

## Volume-Berechtigungen (non-root)

Der Container läuft als unprivilegierter User `eah` (UID/GID 1000). Das Image
bereitet `/data/archive` mit passender Ownership vor — Named/Anonymous-Volumes
erben diese bei der Erstanlage. Bei **Bind-Mounts** gilt dagegen die Ownership
des Host-Verzeichnisses; bei Bedarf vor dem Start anpassen:

```bash
sudo chown -R 1000:1000 "$HOME/eah-archive"
# oder dem Prozess die Host-UID geben:
docker run --user "$(id -u):$(id -g)" …
```

Unter Docker Desktop (macOS/Windows) entfällt das (File-Sharing mappet die
Rechte). Die Lizenzdatei (Compose: `:ro`-Mount nach `/data/license`) wird nur
gelesen und muss für UID 1000 lesbar sein — Standard bei `cp`/`chmod 644`.

## Betriebshinweise (GoBD-Bezug)

- Das Volume ist der einzige schreibbare Pfad — Blobs/Indizes außerhalb nicht anfassen (append-only)
- Volume-Backups = vollständige Archivsicherung (Blobs + `index.jsonl` + `timestamps/`)
- Nach Container-Neustart wird die Chain automatisch weitergeschrieben; Integrität prüfen: `eah archive --root /data/archive verify` (im Container: `docker exec -it eah eah archive --root /data/archive verify`)
- Verfahrensdokumentation regenerieren: `docker exec -it eah eah archive --root /data/archive vdoku`
- Z7-Export für die Betriebsprüfung: `docker exec -it eah eah archive --root /data/archive export-z7 --out /data/archive/z7-export`
