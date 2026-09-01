# .NET-Integration (DLL / NuGet)

`EInvoiceArchiveHub` ist der offizielle .NET-Client für die einvoice-archive-hub API
und die empfohlene Anbindungsform für C#-Fachsoftware (Handwerk, Kanzlei, ERP).

## Architektur-Entscheidung (wichtig)

Die Compliance-Engine selbst läuft **nicht in der DLL** — die DLL ist der Client,
der Hub ist die Engine:

```
┌─────────────────────────────┐        ┌──────────────────────────────────┐
│  Fachsoftware des Kunden    │        │  einvoice-archive-hub (On-Prem)  │
│  (C#, WinWorker-Klasse)     │        │  Docker oder Systemd             │
│                             │  HTTPS │                                  │
│  ┌───────────────────────┐  │ ─────► │  XSD + 2× Schematron (KoSIT)     │
│  │ EInvoiceArchiveHub    │  │        │  GoBD-Hash-Chain + TSA           │
│  │ (.dll via NuGet)      │  │ ◄───── │  Struktur-Index, Z7-Export       │
│  └───────────────────────┘  │  JSON  │  KoSIT-Viewer (iframe)           │
└─────────────────────────────┘        └──────────────────────────────────┘
```

Warum so und nicht Engine-in-DLL?

1. **Engine-Stack ist Python/XSLT 2.0** (SaxonC, KoSIT-Schematrons). Eine echte
   In-Process-DLL müsste die komplette Pipeline nach C# portieren — jede
   KoSIT-Version würde dann doppelt gepflegt. Genau das machen wir nicht,
   weil Versionstreue zur KoSIT-Pipeline der ganze Wert ist.
2. **On-Prem bleibt on-prem:** Der Hub läuft als Docker-Container im Netz des
   Kunden (Windows-Host mit Docker Desktop / WSL2, oder Linux-Server). Die DLL
   spricht localhost/Intranet — Belegdaten verlassen das Haus nicht.
3. **Update-Entkopplung:** XRechnung-3.x-Updates → Hub-Image aktualisieren,
   DLL bleibt stabil. Kein Kunde-Rollout für Regelwerk-Änderungen.

## Installation

```bash
dotnet add package EInvoiceArchiveHub
```

Der Client Multi-Targets **net8.0 + net9.0 + net10.0** — NuGet wählt beim
Installieren automatisch das passende Ziel-Framework. Support-Zeitpunkte lt.
Microsoft: net8.0 und net9.0 enden am 10.11.2026, net10.0 (LTS) wird bis
November 2028 unterstützt.

(Vor erstem öffentlichen Release: `dotnet add package` aus lokalem Pfad oder
private NuGet-Feed — siehe unten.)

## Quickstart

```csharp
using EInvoiceArchiveHub;

var hub = new ArchiveHubClient("http://localhost:8731"); // On-Prem-Hub

// 1) Senden-Preview: darf diese Rechnung raus?
var report = await hub.ValidateFileAsync("rechnung.xml");
if (!report.Valid)
{
    foreach (var f in report.Findings.Where(f => f.Severity is "error" or "fatal"))
        Console.WriteLine($"{f.Rule}: {f.Text}");   // inline im eigenen UI anzeigen
}

// 2) GoBD-archivieren
var result = await hub.IngestFileAsync("rechnung.xml");
Console.WriteLine($"archiviert: {result.DocId} → {result.ViewUrl}");

// 3) Beleg im eigenen UI anzeigen (offizieller KoSIT-Viewer, iframe-fähig)
browser.Navigate(hub.ViewerUrl(result.DocId).ToString());

// 4) Reportings über Strukturdaten
var offen = await hub.EntriesAsync(valid: true, dateFrom: "2026-01-01");
```

Fehler (422 PDF ohne XML etc.) werfen `ArchiveApiException` mit Statuscode und
Servermeldung.

## Deployment des Hubs beim Kunden

Siehe [docs/deploy-docker.md](deploy-docker.md). Kurzform (Windows-Host):

```powershell
docker run -d --name eah -p 8731:8731 -v C:\eah-archive:/data/archive einvoice-archive-hub
```

Betriebsausdrücke (verify/vdoku/export-z7) laufen im Container:
`docker exec eah eah archive --root /data/archive export-z7`

## NuGet-Bezug vor öffentlichem Release

Der GitHub-Workflow `.github/workflows/dotnet.yml` baut bei jedem Tag-Lauf die
DLL, testet sie und hängt das `.nupkg` als Artifact an. Bezugsoptionen:

1. **Artifact-Download** aus dem GitHub-Run → eigener Datei-Share/Feed
2. **Privater Feed** (Azure Artifacts / GitHub Packages): `dotnet nuget push`
3. **nuget.org** bei `vars.NUGET_PUBLISH == 'true'` + Secret `NUGET_API_KEY`

## Testabdeckung des Clients

`dotnet test` verifiziert offline (Stub-Handler) für alle Ziel-Frameworks
(net8.0 + net9.0 + net10.0, ebenfalls so in CI): Content-Type-Routing XML/PDF,
Report-Parsing inkl. Findings, `ArchiveApiException` bei 4xx, Filter-Query-Bau,
URL-Helfer, invalide Basis-URL.
