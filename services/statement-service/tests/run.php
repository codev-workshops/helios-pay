<?php

declare(strict_types=1);

/*
 * Static regression tests for the statement-service PHP2Shell demo.
 *
 * These run in CI on the service's own (affected) PHP runtime. They assert the
 * runtime ships below the patched floor, so bumping PHP to a fixed release
 * correctly breaks this test — the intended "the vulnerability is gone" signal
 * for an intentionally-vulnerable demo.
 */

require __DIR__ . '/../src/Version.php';
require __DIR__ . '/../src/RemittanceStore.php';

use Helios\StatementService\RemittanceStore;
use Helios\StatementService\Version;

$failures = 0;

function check(string $name, bool $ok): void
{
    global $failures;
    if ($ok) {
        echo "PASS  $name\n";
        return;
    }
    echo "FAIL  $name\n";
    $failures++;
}

// Affected-version detection logic.
check('8.5.11 is affected', Version::isAffected('8.5.11'));
check('8.5.12 is patched', !Version::isAffected('8.5.12'));
check('8.4.26 is affected', Version::isAffected('8.4.26'));
check('8.4.27 is patched', !Version::isAffected('8.4.27'));
check('7.4.33 is affected', Version::isAffected('7.4.33'));
check('patched floor for 8.5.x', Version::patchedFloorFor('8.5.11') === '8.5.12');

// Runtime-bound checks: only meaningful on the service's own affected image, so
// they are gated behind STATEMENT_RUNTIME_CHECKS (set in the Dockerfile). Generic
// CI runs the portable logic above against whatever PHP it has.
if (getenv('STATEMENT_RUNTIME_CHECKS') === '1') {
    // The service runtime must itself be an affected build (the demo precondition).
    check('runtime ' . PHP_VERSION . ' is an affected PHP build', Version::isAffected(PHP_VERSION));

    // The exploitation preconditions from the advisories must be configured.
    check('memory_limit is finite (controllable OOM)', (string) ini_get('memory_limit') !== '-1');
    check('session.upload_progress.enabled is on', (bool) ini_get('session.upload_progress.enabled'));
    check('session.upload_progress.cleanup is off', !((bool) ini_get('session.upload_progress.cleanup')));
} else {
    echo "SKIP  runtime/ini preconditions (set STATEMENT_RUNTIME_CHECKS=1 on the affected image)\n";
}

// The remittance capability parses an advice CSV.
$record = (new RemittanceStore(sys_get_temp_dir() . '/stmt-test-' . bin2hex(random_bytes(4))))
    ->importCsv('partner-acme', "invoiceRef,amountCents,currency\nINV-1,1000,USD\nINV-2,2500,USD\n");
check('CSV import parses line items', $record['lineItemCount'] === 2);
check('CSV import totals amounts', $record['totalCents'] === 3500);

// Remittance listing is scoped to one partner.
$scopedStore = new RemittanceStore(sys_get_temp_dir() . '/stmt-test-' . bin2hex(random_bytes(4)));
$scopedStore->importCsv('acme', "INV-A,100,USD\n");
$scopedStore->importCsv('globex', "INV-G,200,USD\n");
$acmeList = $scopedStore->list('acme');
check('list() returns only the requested partner', count($acmeList) === 1 && $acmeList[0]['partnerRef'] === 'acme');

// HTTP regression: the remittance routes require a partner token and are
// scoped to the partner in it. Runs index.php under the built-in server.
function testToken(string $secret, array $claims, string $alg = 'HS256'): string
{
    $b64 = static fn (string $d): string => rtrim(strtr(base64_encode($d), '+/', '-_'), '=');
    $head = $b64((string) json_encode(['alg' => $alg, 'typ' => 'JWT']));
    $body = $b64((string) json_encode($claims));
    $sig = $alg === 'none' ? '' : $b64(hash_hmac('sha256', "$head.$body", $secret, true));

    return "$head.$body.$sig";
}

function httpRequest(string $base, string $method, string $path, ?string $token = null, ?array $form = null): array
{
    $headers = [];
    $content = '';
    if ($token !== null) {
        $headers[] = "Authorization: Bearer $token";
    }
    if ($form !== null) {
        $boundary = 'stmt' . bin2hex(random_bytes(8));
        $headers[] = "Content-Type: multipart/form-data; boundary=$boundary";
        foreach ($form['fields'] ?? [] as $name => $value) {
            $content .= "--$boundary\r\nContent-Disposition: form-data; name=\"$name\"\r\n\r\n$value\r\n";
        }
        if (isset($form['csv'])) {
            $content .= "--$boundary\r\nContent-Disposition: form-data; name=\"remittance\"; filename=\"r.csv\"\r\n"
                . "Content-Type: text/csv\r\n\r\n{$form['csv']}\r\n";
        }
        $content .= "--$boundary--\r\n";
    }
    $context = stream_context_create(['http' => [
        'method' => $method,
        'header' => implode("\r\n", $headers),
        'content' => $content,
        'ignore_errors' => true,
        'timeout' => 10,
    ]]);
    $body = @file_get_contents($base . $path, false, $context);
    $responseHeaders = function_exists('http_get_last_response_headers')
        ? (http_get_last_response_headers() ?? [])
        : ($http_response_header ?? []);
    preg_match('/^HTTP\/\S+\s+(\d{3})/', $responseHeaders[0] ?? '', $m);

    return [(int) ($m[1] ?? 0), json_decode((string) $body, true)];
}

$secret = 'stmt-test-secret';
$port = 18000 + random_int(0, 999);
$base = "http://127.0.0.1:$port";
$serverDataDir = sys_get_temp_dir() . '/stmt-http-' . bin2hex(random_bytes(4));
$server = proc_open(
    [PHP_BINARY, '-S', "127.0.0.1:$port", __DIR__ . '/../public/index.php'],
    [0 => ['pipe', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
    $pipes,
    null,
    array_merge(getenv(), [
        'HELIOS_JWT_SECRET' => $secret,
        'STATEMENT_DATA_DIR' => $serverDataDir,
        'STATEMENT_IMPORT_LIMIT' => '3',
        'STATEMENT_IMPORT_WINDOW_SECONDS' => '3600',
    ])
);
for ($i = 0; $i < 50 && !@fsockopen('127.0.0.1', $port); $i++) {
    usleep(100000);
}

$aud = 'helios-statement';
$acme = testToken($secret, ['partner' => 'acme', 'aud' => $aud, 'exp' => time() + 600]);
$globex = testToken($secret, ['partner' => 'globex', 'aud' => $aud, 'exp' => time() + 600]);
$csv = "invoiceRef,amountCents,currency\nINV-1,1000,USD\n";

[$status] = httpRequest($base, 'GET', '/remittances');
check('GET /remittances without a token is 401', $status === 401);
[$status] = httpRequest($base, 'POST', '/remittances/import', null, ['fields' => ['partnerRef' => 'globex'], 'csv' => $csv]);
check('POST /remittances/import without a token is 401', $status === 401);
[$status] = httpRequest($base, 'GET', '/remittances', testToken('wrong-secret', ['partner' => 'acme', 'aud' => $aud, 'exp' => time() + 600]));
check('token signed with another key is 401', $status === 401);
[$status] = httpRequest($base, 'GET', '/remittances', testToken($secret, ['partner' => 'acme', 'aud' => $aud, 'exp' => time() + 600], 'none'));
check('alg=none token is 401', $status === 401);
[$status] = httpRequest($base, 'GET', '/remittances', testToken($secret, ['partner' => 'acme', 'aud' => $aud, 'exp' => time() - 1]));
check('expired token is 401', $status === 401);
[$status] = httpRequest($base, 'GET', '/remittances', testToken($secret, ['partner' => 'acme', 'aud' => 'helios', 'exp' => time() + 600]));
check('token for another audience is 401', $status === 401);

[$status, $body] = httpRequest($base, 'POST', '/remittances/import', $acme, ['csv' => $csv]);
check('acme import with token is 201 under acme', $status === 201 && ($body['remittance']['partnerRef'] ?? null) === 'acme');
[$status] = httpRequest($base, 'POST', '/remittances/import', $globex, ['fields' => ['partnerRef' => 'acme'], 'csv' => $csv]);
check('globex cannot import under partnerRef=acme', $status === 403);
[$status, $body] = httpRequest($base, 'POST', '/remittances/import', $globex, ['csv' => $csv]);
check('globex import with token is 201 under globex', $status === 201 && ($body['remittance']['partnerRef'] ?? null) === 'globex');

[$status, $body] = httpRequest($base, 'GET', '/remittances', $acme);
$refs = array_unique(array_column($body['remittances'] ?? [], 'partnerRef'));
check('acme lists only its own remittances', $status === 200 && $refs === ['acme']);

httpRequest($base, 'POST', '/remittances/import', $acme, ['csv' => $csv]);
httpRequest($base, 'POST', '/remittances/import', $acme, ['csv' => $csv]);
[$status] = httpRequest($base, 'POST', '/remittances/import', $acme, ['csv' => $csv]);
check('acme imports beyond the limit are 429', $status === 429);
[$status] = httpRequest($base, 'POST', '/remittances/import', $globex, ['csv' => $csv]);
check('rate limit is per partner', $status === 201);

proc_terminate($server);
proc_close($server);

echo "\n";
if ($failures > 0) {
    echo "$failures check(s) failed\n";
    exit(1);
}
echo "all checks passed\n";
