import { readFile } from "node:fs/promises";
import { basename } from "node:path";

const baseUrl = (process.env.EAH_URL ?? "http://127.0.0.1:8731").replace(/\/$/, "");
const token = process.env.EAH_TOKEN ?? "";
const tenant = process.env.EAH_TENANT ?? "";
const prefix = tenant ? `/t/${encodeURIComponent(tenant)}` : "";

const invoicePath =
  process.argv[2] ?? "../../data/kosuit-testsuite/01.01a-INVOICE_uncefact.xml";

function authHeaders(extra = {}) {
  const headers = { ...extra };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

async function main() {
  const payload = await readFile(invoicePath);
  const contentType = invoicePath.toLowerCase().endsWith(".pdf")
    ? "application/pdf"
    : "application/xml";

  // 1. Validate first (does not write to the archive)
  const valRes = await fetch(`${baseUrl}/api/validate`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": contentType }),
    body: payload,
  });
  if (!valRes.ok) {
    throw new Error(`Validate failed: HTTP ${valRes.status} ${await valRes.text()}`);
  }
  const validation = await valRes.json();
  console.log("Validation:", {
    valid: validation.valid,
    scenario: validation.scenario,
    findings: validation.findings?.length ?? 0,
  });

  // 2. Ingest into the append-only GoBD archive (invalid invoices are archived too)
  const ingRes = await fetch(`${baseUrl}${prefix}/api/ingest`, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": contentType,
      "Content-Disposition": `attachment; filename="${basename(invoicePath)}"`,
    }),
    body: payload,
  });
  if (!ingRes.ok) {
    throw new Error(`Ingest failed: HTTP ${ingRes.status} ${await ingRes.text()}`);
  }
  const ingested = await ingRes.json();
  console.log("Ingested:", {
    doc_id: ingested.doc_id,
    valid: ingested.valid,
    view_url: `${baseUrl}${ingested.view_url}`,
  });

  // 3. Query archived entries
  const listRes = await fetch(`${baseUrl}${prefix}/api/entries?valid=1`, {
    headers: authHeaders(),
  });
  if (!listRes.ok) {
    throw new Error(`Query failed: HTTP ${listRes.status} ${await listRes.text()}`);
  }
  const entries = await listRes.json();
  console.log(`Archived valid entries: ${entries.length}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
