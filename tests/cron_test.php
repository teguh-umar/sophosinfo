<?php

use GlpiPlugin\Sophosinfo\Cron;
use GlpiPlugin\Sophosinfo\Sophos\Client;
use GlpiPlugin\Sophosinfo\Sophos\SophosException;

require __DIR__ . '/bootstrap.php';
load_src(
    'Config',
    'Sophos/Shape', 'Sophos/SophosException', 'Sophos/Client', 'Sophos/EndpointMapper', 'Sophos/AlertMapper', 'Sophos/LicenseMapper',
    'Cron'
);

// Fictitious values only.
const C_TENANT = '11111111-2222-4333-8444-555555555555';
const C_REGION = 'https://api-xx01.central.sophos.com';
const C_SECRET = 'fake-secret-for-tests';

check('cronInfo names the Sync task', isset(Cron::cronInfo('Sync')['description']) && Cron::cronInfo('Other') === []);

// mapAll
$m = Cron::mapAll([
    'endpoints' => [['id' => 'e1', 'type' => 'computer'], ['hostname' => 'no id'], 'junk'],
    'alerts'    => [['id' => 'a1']],
    'licenses'  => [['id' => 'l1'], ['id' => '../x']],
]);
check('mapAll maps usable records and counts the rest', count($m['endpoints']) === 1 && count($m['alerts']) === 1 && count($m['licenses']) === 1 && $m['skipped'] === 3);
check('mapAll on nothing', Cron::mapAll([]) === ['endpoints' => [], 'alerts' => [], 'licenses' => [], 'skipped' => 0]);

// refuseEmpty
check('empty onto full is refused', throws(fn () => Cron::refuseEmpty('endpoints', 0, 5), SophosException::class, 'Refused'));
check('empty onto empty is fine', !throws(fn () => Cron::refuseEmpty('endpoints', 0, 0)));
check('a non-empty list is fine', !throws(fn () => Cron::refuseEmpty('endpoints', 3, 5)));

// reasonOf / countLine
check('reasonOf prefixes the reason key', Cron::reasonOf(new SophosException('Sophos answered HTTP 401', 401, 'auth')) === 'auth: Sophos answered HTTP 401');
check('reasonOf caps the length', strlen(Cron::reasonOf(new RuntimeException(str_repeat('x', 900)))) === 500);
check('countLine', Cron::countLine(['endpoints' => 3, 'alerts' => 0]) === 'endpoints=3 alerts=0');

// pull with a scripted transport: order of calls, whoami facts recorded only when they change
$log = [];
$answers = [
    ['status' => 200, 'body' => json_encode(['access_token' => 'tok']), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['id' => C_TENANT, 'idType' => 'tenant', 'apiHosts' => ['dataRegion' => C_REGION]]), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['items' => [['id' => 'e1']], 'pages' => []]), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['items' => [], 'pages' => []]), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['licenses' => [['id' => 'l1']]]), 'error' => ''],
];
$transport = static function (string $method, string $url) use (&$answers, &$log): array {
    $log[] = $method . ' ' . $url;
    return array_shift($answers);
};
$recorded = [];
$conn = ['id' => 7, 'client_id' => '00000000-0000-4000-8000-000000000001', 'tenant_id' => '', 'id_type' => '', 'region_host' => ''];
$data = Cron::pull($conn, new Client($transport), C_SECRET, static function (...$a) use (&$recorded) { $recorded[] = $a; });
check('pull reads token, whoami, endpoints, alerts, licences in that order', $log === [
    'POST ' . Client::TOKEN_URL,
    'GET ' . Client::GLOBAL_HOST . '/whoami/v1',
    'GET ' . C_REGION . '/endpoint/v1/endpoints?view=full&pageSize=500',
    'GET ' . C_REGION . '/common/v1/alerts?pageSize=1000',
    'GET ' . Client::GLOBAL_HOST . '/licenses/v1/licenses',
]);
check('pull returns the three lists', count($data['endpoints']) === 1 && $data['alerts'] === [] && count($data['licenses']) === 1);
check('new whoami facts are recorded', $recorded === [[7, C_TENANT, 'tenant', C_REGION]]);

$answers = [
    ['status' => 200, 'body' => json_encode(['access_token' => 'tok']), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['id' => C_TENANT, 'idType' => 'tenant', 'apiHosts' => ['dataRegion' => C_REGION]]), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['items' => [], 'pages' => []]), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['items' => [], 'pages' => []]), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['licenses' => []]), 'error' => ''],
];
$recorded = [];
Cron::pull(['tenant_id' => C_TENANT, 'id_type' => 'tenant', 'region_host' => C_REGION] + $conn, new Client($transport), C_SECRET, static function (...$a) use (&$recorded) { $recorded[] = $a; });
check('unchanged whoami facts are not rewritten', $recorded === []);

$answers = [['status' => 401, 'body' => '{"message":"Invalid client"}', 'error' => '']];
check('a failed token stops the pull before any list is read', throws(fn () => Cron::pull($conn, new Client($transport), C_SECRET), SophosException::class, 'Invalid client'));

// Source rules (DB-bound parts)
$src = (string) file_get_contents(SOPHOS_ROOT . '/src/Cron.php');
check('each connection has its own try/catch', preg_match('~foreach \(\$connections as \$conn\) \{.*?try \{.*?catch \(\\\\Throwable \$e\)~s', $src) === 1);
check('only active connections are synced', str_contains($src, "'WHERE' => ['is_active' => 1]"));
check('failure recorded after the transaction (outside syncOne)', str_contains($src, "Connection::recordSync(\$id, 'failed', \$reason")
    && !preg_match('~function syncOne.*recordSync\(\$id, \'failed\'~s', $src));
check('empty endpoints and licences refused before any write',
    strpos($src, "self::refuseEmpty('endpoints'") < strpos($src, 'Store::transaction(') && strpos($src, "self::refuseEmpty('licences'") < strpos($src, 'Store::transaction('));
check('four cache tables written in one transaction', substr_count($src, 'Store::transaction(') === 1);
check('antivirus pass runs once, after the loop', strpos($src, '$avPass ?? [AvWriter::class') > strpos($src, 'foreach ($connections as $conn)'));
check('licence coverage choice preserved', str_contains($src, "[MatchService::class, 'preserveCovers']"));
check('the log never prints an exception from the Antivirus pass unbounded', str_contains($src, "'Antivirus rows: FAILED - ' . substr("));
check('Sync now only queues (lastrun = null), never pulls', preg_match('~function queueNow\(\).*?\'lastrun\' => null~s', $src) === 1
    && !preg_match('~function queueNow\(\).*?(syncOne|fetchFromSophos)~s', $src));

// 0.3.1: date_mod refresh only for connections that synced ok in this run (the user's decision).
check('0.3.1: a connection counts as synced only after its ok record', strpos($src, '$synced[] = $id;') > strpos($src, 'Connection::recordSync($id, \'ok\'')
    && strpos($src, '$synced[] = $id;') < strpos($src, 'catch (\Throwable $e)'));
check('0.3.1: the Antivirus pass receives the synced connections', str_contains($src, '[AvWriter::class, \'run\'])(null, $synced)'));
$w = (string) file_get_contents(SOPHOS_ROOT . '/src/Antivirus/AvWriter.php');
check('0.3.1: the touch writes date_mod only, directly (no history line)', str_contains($w, '$DB->update(\'glpi_itemantiviruses\', [\'date_mod\' => $now], [\'id\' => $ids]);'));

done();
