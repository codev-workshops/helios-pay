<?php

declare(strict_types=1);

/*
 * Regression tests for the statement-service, including the PHP2Shell
 * (CVE-2026-109618, CVE-2026-109619) remediation: patched runtime, hardened
 * php.ini, authentication before PHP parses request bodies, and no version
 * disclosure.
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

// PHP2Shell remediation: the shipped image must be on a patched runtime.
$serviceDir = dirname(__DIR__);
$dockerfile = (string) file_get_contents($serviceDir . '/Dockerfile');
preg_match('/^FROM\s+php:(\d+\.\d+\.\d+)-/m', $dockerfile, $m);
$imageVersion = $m[1] ?? '';
check("Dockerfile pins an exact PHP version ($imageVersion)", $imageVersion !== '');
check("Dockerfile PHP $imageVersion is not affected by PHP2Shell", $imageVersion !== '' && !Version::isAffected($imageVersion));

// The shipped php.ini must not enable the advisory's exploitation preconditions.
$ini = parse_ini_file($serviceDir . '/conf/php-hardened.ini', false, INI_SCANNER_TYPED) ?: [];
check('Dockerfile installs conf/php-hardened.ini', str_contains($dockerfile, 'COPY conf/php-hardened.ini '));
check('ini: session.upload_progress.enabled is off', ($ini['session.upload_progress.enabled'] ?? true) === false);
check('ini: session.upload_progress.cleanup is on', ($ini['session.upload_progress.cleanup'] ?? false) === true);
check('ini: fatal_error_backtraces is off', ($ini['fatal_error_backtraces'] ?? true) === false);
check('ini: display_errors is off', ($ini['display_errors'] ?? true) === false);
check('ini: expose_php is off', ($ini['expose_php'] ?? true) === false);

// Apache must stop anonymous request bodies before mod_php parses them: only
// GET/HEAD and a bearer-token POST /remittances/import may reach PHP.
$vhost = (string) file_get_contents($serviceDir . '/conf/remittance.conf');
check('apache: only GET/HEAD are anonymous', (bool) preg_match('/^\s*Require method GET HEAD\s*$/m', $vhost));
check('apache: no blanket "Require all granted"', !str_contains($vhost, 'Require all granted'));
check('apache: request bodies are capped', (bool) preg_match('/^\s*LimitRequestBody\s+[1-9]\d*\s*$/m', $vhost));
preg_match('/^\s*Require expr "(.*)"\s*$/m', $vhost, $rule);
$rule = $rule[1] ?? '';
check('apache: body requests limited to POST /remittances/import', str_contains($rule, "%{REQUEST_METHOD} == 'POST'")
    && str_contains($rule, "%{REQUEST_URI} == '/remittances/import'"));
preg_match('/%\{HTTP:Authorization\} =~ m#(.*?)#/', $rule, $bearer);
$bearerPattern = isset($bearer[1]) ? '#' . $bearer[1] . '#' : '';
$jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJwYXJ0bmVyIjoicGFydG5lci1hY21lIn0.c2lnbmF0dXJl';
check('apache: partner JWT bearer passes the gate', $bearerPattern !== '' && preg_match($bearerPattern, "Bearer $jwt") === 1);
foreach (['' => 'missing', 'Bearer ' => 'empty', 'Basic dXNlcjpwYXNz' => 'non-bearer', 'Bearer not-a-jwt' => 'non-JWT'] as $header => $label) {
    check("apache: $label Authorization is rejected", $bearerPattern !== '' && preg_match($bearerPattern, $header) !== 1);
}

// The container must not run as root.
check('Dockerfile runs as www-data', (bool) preg_match('/^USER\s+www-data\s*$/m', $dockerfile));
$ports = (string) file_get_contents($serviceDir . '/conf/ports.conf');
check('apache listens on unprivileged 8080', (bool) preg_match('/^Listen 8080$/m', $ports)
    && str_contains($dockerfile, 'COPY conf/ports.conf /etc/apache2/ports.conf'));

// The front controller must not disclose the runtime version.
$front = (string) file_get_contents($serviceDir . '/public/index.php');
check('no /version disclosure route', !str_contains($front, "'/version'") && !str_contains($front, 'Version::report'));

// Runtime-bound checks against the service image itself (STATEMENT_RUNTIME_CHECKS
// is set in the Dockerfile). Generic CI runs the portable checks above.
if (getenv('STATEMENT_RUNTIME_CHECKS') === '1') {
    check('runtime ' . PHP_VERSION . ' is a patched PHP build', !Version::isAffected(PHP_VERSION));
    check('runtime: session.upload_progress.enabled is off', !((bool) ini_get('session.upload_progress.enabled')));
    check('runtime: fatal_error_backtraces is off', !((bool) ini_get('fatal_error_backtraces')));
    check('runtime: display_errors is off', !((bool) ini_get('display_errors')));
    check('runtime: not running as root', function_exists('posix_geteuid') ? posix_geteuid() !== 0 : true);
} else {
    echo "SKIP  runtime checks (set STATEMENT_RUNTIME_CHECKS=1 on the service image)\n";
}

// The remittance capability parses an advice CSV.
$record = (new RemittanceStore(sys_get_temp_dir() . '/stmt-test-' . bin2hex(random_bytes(4))))
    ->importCsv('partner-acme', "invoiceRef,amountCents,currency\nINV-1,1000,USD\nINV-2,2500,USD\n");
check('CSV import parses line items', $record['lineItemCount'] === 2);
check('CSV import totals amounts', $record['totalCents'] === 3500);

echo "\n";
if ($failures > 0) {
    echo "$failures check(s) failed\n";
    exit(1);
}
echo "all checks passed\n";
