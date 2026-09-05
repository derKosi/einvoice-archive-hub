# EInvoiceArchiveHub (.NET-Client)

Zero-Dependency-freundlicher HTTP-Client für die einvoice-archive-hub Web-API
(validate / ingest / entries / blob) — Multi-Target `net8.0;net9.0;net10.0`.

## Quickstart

```csharp
using EInvoiceArchiveHub;

using var client = new ArchiveHubClient("http://127.0.0.1:8731");
var result = await client.IngestFileAsync("/pfad/zur/xrechnung.xml");

Console.WriteLine($"doc_id={result.DocId} valid={result.Valid}");
foreach (var f in result.Findings)
    Console.WriteLine($"  {f.Flag} {f.Text}");
```

## Authentifizierung

Läuft der Hub mit `EAH_TOKEN`/`--token`, setzt der Client das Bearer-Token
automatisch aus `EAH_TOKEN` oder dem Konstruktor-Parameter.

## Weitere Infos

- Repo: https://github.com/derKosi/einvoice-archive-hub
- Integration: `docs/dotnet-integration.md`
- API: `openapi.json`
