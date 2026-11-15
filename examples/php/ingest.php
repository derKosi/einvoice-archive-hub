<?php

declare(strict_types=1);

$baseUrl = rtrim(getenv('EAH_URL') ?: 'http://127.0.0.1:8731', '/');
$token   = getenv('EAH_TOKEN') ?: '';
$tenant  = trim(getenv('EAH_TENANT') ?: '');
$prefix  = $tenant !== '' ? '/t/' . rawurlencode($tenant) : '';

$invoicePath = $argv[1] ?? __DIR__ . '/../../data/kosuit-testsuite/01.01a-INVOICE_uncefact.xml';
if (!is_file($invoicePath)) {
    fwrite(STDERR, "Invoice file not found: {$invoicePath}\n");
    exit(1);
}

$payload = file_get_contents($invoicePath);
if ($payload === false) {
    fwrite(STDERR, "Failed to read file: {$invoicePath}\n");
    exit(1);
}

$contentType = str_ends_with(strtolower($invoicePath), '.pdf')
    ? 'application/pdf'
    : 'application/xml';

function postInvoice(string $url, string $token, string $contentType, string $payload, ?string $filename = null): array
{
    $headers = ["Content-Type: {$contentType}"];
    if ($filename !== null) {
        $headers[] = 'Content-Disposition: attachment; filename="' . basename($filename) . '"';
    }
    if ($token !== '') {
        $headers[] = "Authorization: Bearer {$token}";
    }

    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $payload,
        CURLOPT_HTTPHEADER     => $headers,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 30,
    ]);

    $body = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $error = curl_error($ch);
    curl_close($ch);

    if ($body === false || $status < 200 || $status >= 300) {
        throw new RuntimeException("HTTP {$status} from {$url}: {$error} {$body}");
    }

    return json_decode($body, true, 512, JSON_THROW_ON_ERROR);
}

$validation = postInvoice("{$baseUrl}/api/validate", $token, $contentType, $payload);
printf(
    "Validated: valid=%s scenario=%s findings=%d\n",
    $validation['valid'] ? 'true' : 'false',
    $validation['scenario'] ?? '-',
    count($validation['findings'] ?? [])
);

$ingested = postInvoice("{$baseUrl}{$prefix}/api/ingest", $token, $contentType, $payload, $invoicePath);
printf(
    "Archived: doc_id=%s valid=%s view_url=%s%s\n",
    $ingested['doc_id'],
    $ingested['valid'] ? 'true' : 'false',
    $baseUrl,
    $ingested['view_url']
);
