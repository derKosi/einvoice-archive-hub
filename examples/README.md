# Integration Examples (`einvoice-archive-hub`)

Minimal, zero-dependency examples showing how to integrate **`eah`** (CLI) and the **`eah serve`** HTTP API into CI/CD pipelines and backend services.

All HTTP examples talk to a local or Dockerized `eah serve` instance:

```bash
eah serve --root ./archive --host 127.0.0.1 --port 8731
# Optional bearer auth:
# EAH_TOKEN=secret-dev-token eah serve --root ./archive --token "$EAH_TOKEN"
```

## Available Examples

| Example | Use Case | Requirements |
| --- | --- | --- |
| [`cicd/github-actions-xrechnung.yml`](cicd/github-actions-xrechnung.yml) | CI/CD gate validating generated XRechnung XMLs on every PR/push | GitHub Actions, Python >= 3.9 |
| [`curl/demo.sh`](curl/demo.sh) | Healthcheck, validate, ingest, and query via `curl` | `bash`, `curl` |
| [`node/ingest.mjs`](node/ingest.mjs) | Validate, ingest, and query invoices using native `fetch` | Node.js >= 18 |
| [`go/main.go`](go/main.go) | Validate and ingest invoices using Go stdlib `net/http` | Go >= 1.20 |
| [`php/ingest.php`](php/ingest.php) | Validate and ingest invoices using PHP `ext-curl` | PHP >= 8.0 with `curl` |

> **Python & .NET SDKs:** For Python, use `einvoice_archive_hub.client.ArchiveClient` directly (stdlib-only). For .NET, see [`docs/dotnet-integration.md`](../docs/dotnet-integration.md) and [`dotnet/`](../dotnet/).

## Environment Variables Used by Examples

- `EAH_URL` — Base URL of the `eah serve` instance (default: `http://127.0.0.1:8731`)
- `EAH_TOKEN` — Optional Bearer token if `--token` / `EAH_TOKEN` is enabled on the server
- `EAH_TENANT` — Optional tenant slug for `--multi-tenant` mode (routes to `/t/<tenant>/api/...`)

## API Endpoints Demonstrated

- `GET /healthz` — Liveness & license status
- `POST /api/validate` — Validate XML (`application/xml`) or ZUGFeRD PDF (`application/pdf`) without archiving
- `POST /api/ingest` — Validate and archive into the append-only GoBD store (returns `doc_id`, `valid`, `findings`, `business`, `view_url`, `webhooks`)
- `GET /api/entries?q=...&valid=1` — Query archived entries
