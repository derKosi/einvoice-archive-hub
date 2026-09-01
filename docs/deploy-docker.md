# On-Prem-Docker-Deployment (einvoice-archive-hub)

## Schnellstart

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

Webhooks: Ziele je (Mandanten-)Archiv in `<root>/webhooks.json` konfigurieren
(siehe README-Abschnitt „Webhooks"); die Datei liegt auf dem Volume und wird
je Versand frisch gelesen — kein Neustart nötig.

## Betriebshinweise (GoBD-Bezug)

- Das Volume ist der einzige schreibbare Pfad — Blobs/Indizes außerhalb nicht anfassen (append-only)
- Volume-Backups = vollständige Archivsicherung (Blobs + `index.jsonl` + `timestamps/`)
- Nach Container-Neustart wird die Chain automatisch weitergeschrieben; Integrität prüfen: `eah archive --root /data/archive verify` (im Container: `docker exec -it eah eah archive --root /data/archive verify`)
- Verfahrensdokumentation regenerieren: `docker exec -it eah eah archive --root /data/archive vdoku`
- Z7-Export für die Betriebsprüfung: `docker exec -it eah eah archive --root /data/archive export-z7 --out /data/archive/z7-export`
