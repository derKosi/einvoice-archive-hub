#!/usr/bin/env bash
set -euo pipefail

EAH_URL="${EAH_URL:-http://127.0.0.1:8731}"
INVOICE_FILE="${1:-data/kosuit-testsuite/01.01a-INVOICE_uncefact.xml}"

if [ ! -f "$INVOICE_FILE" ]; then
  echo "Invoice file not found: $INVOICE_FILE" >&2
  exit 1
fi

AUTH_ARGS=()
if [ -n "${EAH_TOKEN:-}" ]; then
  AUTH_ARGS=(-H "Authorization: Bearer ${EAH_TOKEN}")
fi

PREFIX=""
if [ -n "${EAH_TENANT:-}" ]; then
  PREFIX="/t/${EAH_TENANT}"
fi

echo "==> 1. Healthcheck (${EAH_URL}/healthz)"
curl -fsS "${EAH_URL}/healthz"
echo

echo "==> 2. Validate without archiving (${EAH_URL}/api/validate)"
curl -fsS -X POST "${EAH_URL}/api/validate" \
  "${AUTH_ARGS[@]}" \
  -H "Content-Type: application/xml" \
  --data-binary "@${INVOICE_FILE}"
echo

echo "==> 3. Ingest into GoBD archive (${EAH_URL}${PREFIX}/api/ingest)"
FILENAME="$(basename "$INVOICE_FILE")"
curl -fsS -X POST "${EAH_URL}${PREFIX}/api/ingest" \
  "${AUTH_ARGS[@]}" \
  -H "Content-Type: application/xml" \
  -H "Content-Disposition: attachment; filename=\"${FILENAME}\"" \
  --data-binary "@${INVOICE_FILE}"
echo

echo "==> 4. Query valid entries (${EAH_URL}${PREFIX}/api/entries?valid=1)"
curl -fsS "${EAH_URL}${PREFIX}/api/entries?valid=1" "${AUTH_ARGS[@]}"
echo
