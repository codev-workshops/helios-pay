<?php

declare(strict_types=1);

require __DIR__ . '/../src/ImportAuth.php';
require __DIR__ . '/../src/RemittanceStore.php';

use Helios\StatementService\ImportAuth;
use Helios\StatementService\RemittanceStore;

/*
 * Helios Pay — Remittance Statement service.
 *
 * A PHP/Apache (mod_php) microservice that lets partners upload remittance
 * advice files. Apache requires the import bearer token on every non-GET/HEAD
 * request before PHP parses the body (see conf/remittance.conf).
 */

function sendJson(int $status, array $payload): void
{
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($payload, JSON_PRETTY_PRINT);
}

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($method === 'GET' && $path === '/healthz') {
    sendJson(200, ['status' => 'ok']);
    return;
}

if ($method === 'GET' && $path === '/remittances') {
    sendJson(200, ['remittances' => (new RemittanceStore())->list()]);
    return;
}

if ($method === 'POST' && $path === '/remittances/import') {
    $authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? (getallheaders()['Authorization'] ?? null);
    if (!ImportAuth::isAuthorized($authorization, getenv('STATEMENT_IMPORT_TOKEN'))) {
        header('WWW-Authenticate: Bearer');
        sendJson(401, ['error' => 'unauthorized']);
        return;
    }

    $partnerRef = $_POST['partnerRef'] ?? 'unknown-partner';

    if (!isset($_FILES['remittance']) || ($_FILES['remittance']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        sendJson(400, ['error' => 'remittance file upload is required']);
        return;
    }

    $csvBody = (string) file_get_contents($_FILES['remittance']['tmp_name']);
    $record = (new RemittanceStore())->importCsv((string) $partnerRef, $csvBody);

    sendJson(201, ['imported' => true, 'remittance' => $record]);
    return;
}

sendJson(404, ['error' => 'not found', 'path' => $path]);
