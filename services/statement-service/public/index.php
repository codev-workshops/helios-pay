<?php

declare(strict_types=1);

require __DIR__ . '/../src/Version.php';
require __DIR__ . '/../src/RemittanceStore.php';
require __DIR__ . '/../src/PartnerAuth.php';
require __DIR__ . '/../src/ImportRateLimiter.php';

use Helios\StatementService\ImportRateLimiter;
use Helios\StatementService\PartnerAuth;
use Helios\StatementService\RemittanceStore;
use Helios\StatementService\Version;

/*
 * Helios Pay — Remittance Statement service.
 *
 * A PHP/Apache (mod_php) microservice that lets partners upload remittance
 * advice files. The multipart upload endpoint is a real RFC1867 surface, which
 * is exactly the request path the PHP2Shell vulnerabilities abuse. The service
 * ships an affected PHP runtime and the configuration the advisories call out,
 * so the demo is honestly vulnerable rather than a simulation.
 *
 * INTENTIONALLY VULNERABLE — demo use only. Never deploy to the internet.
 */

function sendJson(int $status, array $payload): void
{
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($payload, JSON_PRETTY_PRINT);
}

function authorizationHeader(): ?string
{
    if (isset($_SERVER['HTTP_AUTHORIZATION'])) {
        return (string) $_SERVER['HTTP_AUTHORIZATION'];
    }
    if (isset($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        return (string) $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
    }
    foreach (function_exists('getallheaders') ? (getallheaders() ?: []) : [] as $name => $value) {
        if (strcasecmp((string) $name, 'Authorization') === 0) {
            return (string) $value;
        }
    }

    return null;
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($method === 'GET' && $path === '/healthz') {
    sendJson(200, ['status' => 'ok']);
    return;
}

if ($method === 'GET' && ($path === '/' || $path === '/version')) {
    // Affected-version detection surface used by the runtime validation harness.
    sendJson(200, [
        'service' => 'statement-service',
        'sapi' => PHP_SAPI,
        'runtime' => Version::report(),
    ]);
    return;
}

if ($path === '/remittances' || $path === '/remittances/import') {
    $partnerRef = (new PartnerAuth())->partnerFromAuthorization(authorizationHeader());
    if ($partnerRef === null) {
        header('WWW-Authenticate: Bearer realm="statement-service"');
        sendJson(401, ['error' => 'partner authentication required']);
        return;
    }
}

if ($method === 'GET' && $path === '/remittances') {
    sendJson(200, ['remittances' => (new RemittanceStore())->list($partnerRef)]);
    return;
}

if ($method === 'POST' && $path === '/remittances/import') {
    // The partner comes from the verified token; a conflicting form value is rejected.
    if (isset($_POST['partnerRef']) && $_POST['partnerRef'] !== $partnerRef) {
        sendJson(403, ['error' => 'partnerRef does not match the authenticated partner']);
        return;
    }

    $retryAfter = (new ImportRateLimiter())->hit($partnerRef);
    if ($retryAfter > 0) {
        header('Retry-After: ' . $retryAfter);
        sendJson(429, ['error' => 'import rate limit exceeded']);
        return;
    }

    if (!isset($_FILES['remittance']) || ($_FILES['remittance']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        sendJson(400, ['error' => 'remittance file upload is required']);
        return;
    }

    $csvBody = (string) file_get_contents($_FILES['remittance']['tmp_name']);
    $record = (new RemittanceStore())->importCsv($partnerRef, $csvBody);

    // Sentinel the runtime-validation harness checks for: it proves application
    // code ran. Under a PHP2Shell OOM the request aborts before this point.
    sendJson(201, ['imported' => true, 'remittance' => $record]);
    return;
}

sendJson(404, ['error' => 'not found', 'path' => $path]);
