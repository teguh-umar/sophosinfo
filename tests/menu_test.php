<?php

use GlpiPlugin\Sophosinfo\Manual;
use GlpiPlugin\Sophosinfo\Menu;
use GlpiPlugin\Sophosinfo\SearchOptions;
use GlpiPlugin\Sophosinfo\Sophos\Client;
use GlpiPlugin\Sophosinfo\SuiteConfig;
use GlpiPlugin\Sophosinfo\TestConnection;

require __DIR__ . '/bootstrap.php';

// Minimal Session stub: rights by name.
if (!class_exists('Session')) {
    eval('class Session { public static array $r = []; public static function haveRight($n, $m) { return ((self::$r[$n] ?? 0) & $m) === $m; } }');
}
load_src('RightDefinition', 'Menu', 'SearchOptions', 'Manual', 'Sophos/Shape', 'Sophos/SophosException', 'Sophos/Client', 'Sophos/EndpointMapper', 'Sophos/LicenseMapper', 'SuiteConfig', 'TestConnection');

// ---- Menu
Session::$r = [];
check('no right: no menu entry', Menu::entry() === null && Menu::getMenuContent() === false);
Session::$r = ['plugin_sophosinfo_view' => READ];
$m = Menu::entry();
check('view right: the pages, no Setup', array_keys($m['options']) === ['overview', 'endpoint', 'coverage', 'alert', 'manual'] && $m['page'] === '/plugins/sophosinfo/front/overview.php');
check('menu order 95 (allocated)', $m['order'] === 95 && Menu::ORDER === 95);
Session::$r = ['plugin_sophosinfo_config' => READ];
$m = Menu::entry();
check('config right only: Setup entry only', array_keys($m['options']) === ['connection'] && $m['page'] === '/plugins/sophosinfo/front/config.php');
Session::$r = ['plugin_sophosinfo_view' => READ, 'plugin_sophosinfo_config' => READ | UPDATE];
check('both: pages and Setup', count(Menu::entry()['options']) === 6);
$conn = (string) file_get_contents(SOPHOS_ROOT . '/src/Connection.php');
check('connection option key equals the sectorized detail', str_contains($conn, "'sophosinfo', 'connection']"));
foreach (Menu::entry()['options'] as $key => $o) {
    check("menu page exists: $key", is_file(SOPHOS_ROOT . str_replace('/plugins/sophosinfo', '', $o['page'])));
}

// ---- Search options
$so = SearchOptions::forItemtype('Computer');
check('three search options on Computer, ids in the allocated band', array_column($so, 'id') === [8400, 8401, 8402]
    && min(array_column($so, 'id')) >= 8400 && max(array_column($so, 'id')) <= 8409);
check('joined by itemtype + items_id on the assets table', $so[0]['table'] === 'glpi_plugin_sophosinfo_assets' && $so[0]['joinparams'] === ['jointype' => 'itemtype_item']);
check('fields exist in the assets table', array_column($so, 'field') === ['health', 'last_seen_at', 'match_method']);
check('nothing on other itemtypes (D4)', SearchOptions::forItemtype('Printer') === []);
require_once SOPHOS_ROOT . '/install/install.php';
$assets = plugin_sophosinfo_schema_ddl('utf8mb4', 'utf8mb4_unicode_ci')['glpi_plugin_sophosinfo_assets'];
check('assets table carries the searched columns', str_contains($assets, '`health`') && str_contains($assets, '`last_seen_at`') && str_contains($assets, '`match_method`'));

// ---- Manual
check('manual version read', Manual::versionOf("# Manual\nVersi didokumentasikan: **0.1.0**") === '0.1.0' && Manual::versionOf('none') === '');
check('manual lag only on an older minor', Manual::lags('0.1.0', '0.2.0-rc1') && !Manual::lags('0.1.0', '0.1.3-rc2') && !Manual::lags('', '1.0.0'));
check('manual missing: a notice, not an error', str_contains(Manual::body(null, '0.1.0-rc1'), 'not installed'));
check('manual escapes raw HTML (no commonmark offline)', !str_contains(Manual::render('<script>x</script>'), '<script>'));
check('manual converter forbids raw HTML and unsafe links', Manual::CONVERTER_OPTIONS === ['html_input' => 'escape', 'allow_unsafe_links' => false]);

// ---- Licence coverage choices (C12)
$c = SuiteConfig::coverChoices(['3' => 'server', '4' => 'auto', '5' => 'evil', '9' => 'both', 'x' => 'server', '6' => ['a']], [3, 4, 5, 6]);
check('coverage: known values locked, auto releases, junk and foreign ids dropped', $c === [3 => ['covers' => 'server', 'is_covers_locked' => 1], 4 => ['is_covers_locked' => 0]]);
check('Setup section order 95, own right', SuiteConfig::ORDER === 95 && str_contains((string) file_get_contents(SOPHOS_ROOT . '/src/SuiteConfig.php'), 'Session::haveRight(RightDefinition::CONFIG, READ)'));
$sc = (string) file_get_contents(SOPHOS_ROOT . '/src/SuiteConfig.php');
check('Setup never renders the secret', !str_contains($sc, "['client_secret']") && !str_contains($sc, '->secret()'));
check('Setup licence coverage: empty list blames the entity scope, not the sync (0.1.1)',
    str_contains($sc, 'No licence in the active entities') && !str_contains($sc, 'No licence has been read yet'));

// ---- TestConnection
$answers = [
    ['status' => 200, 'body' => json_encode(['access_token' => 'tok']), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['id' => '11111111-2222-4333-8444-555555555555', 'idType' => 'tenant', 'apiHosts' => ['dataRegion' => 'https://api-xx01.central.sophos.com']]), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['items' => [], 'pages' => []]), 'error' => ''],
];
$urls = [];
$transport = static function (string $m = '', string $u = '') use (&$answers, &$urls): array { $urls[] = $u; return array_shift($answers) ?? ['status' => 0, 'body' => '', 'error' => 'none']; };
$rec = [];
$r = TestConnection::run(3, '00000000-0000-4000-8000-000000000001', 'fake-secret', new Client($transport), static function (...$a) use (&$rec) { $rec[] = $a; });
check('test: ok, says type and region', $r['ok'] && str_contains($r['message'], 'tenant') && str_contains($r['message'], 'api-xx01'));
check('test: records the whoami facts', $rec === [[3, '11111111-2222-4333-8444-555555555555', 'tenant', 'https://api-xx01.central.sophos.com']]);
check('test: never echoes the secret', !str_contains($r['message'], 'fake-secret'));
check('test: reads one endpoint from the region host', ($urls[2] ?? '') === 'https://api-xx01.central.sophos.com/endpoint/v1/endpoints?pageSize=1');
// region host unreachable (the firewall opened only the global hosts): not "Connected", names the host
$answers = [
    ['status' => 200, 'body' => json_encode(['access_token' => 'tok']), 'error' => ''],
    ['status' => 200, 'body' => json_encode(['id' => '11111111-2222-4333-8444-555555555555', 'idType' => 'tenant', 'apiHosts' => ['dataRegion' => 'https://api-xx01.central.sophos.com']]), 'error' => ''],
    ['status' => 0, 'body' => '', 'error' => 'Operation timed out after 120000 milliseconds with 0 bytes received'],
];
$rec = [];
$r = TestConnection::run(3, '00000000-0000-4000-8000-000000000001', 'fake-secret', new Client($transport, 0), static function (...$a) use (&$rec) { $rec[] = $a; });
check('test: region host unreachable is a failure naming the host', !$r['ok'] && str_contains($r['message'], 'api-xx01.central.sophos.com')
    && str_contains($r['message'], 'transport') && !str_contains($r['message'], 'Connected'));
check('test: whoami facts still recorded when the region host fails', count($rec) === 1);
$answers = [['status' => 401, 'body' => '{"message":"Invalid client fake-secret"}', 'error' => '']];
$r = TestConnection::run(3, 'cid-00000001', 'fake-secret', new Client($transport), static fn () => null);
check('test: a refusal is reported, secret redacted', !$r['ok'] && str_contains($r['message'], 'auth') && !str_contains($r['message'], 'fake-secret'));
check('test: no credentials, no request', !TestConnection::run(3, '', '', new Client(static fn () => throw new RuntimeException('called')))['ok']);

done();
