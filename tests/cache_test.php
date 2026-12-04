<?php

use GlpiPlugin\Sophosinfo\Matching\ComputerIndex;
use GlpiPlugin\Sophosinfo\Sync\CacheDiff;
use GlpiPlugin\Sophosinfo\Sync\MatchService;

require __DIR__ . '/bootstrap.php';
load_src('Matching/Normalize', 'Matching/Matcher', 'Matching/ComputerIndex', 'Sync/CacheDiff', 'Sync/MatchService');

// ---- CacheDiff
$existing = [
    'a' => ['id' => '1', 'sophos_id' => 'a', 'hostname' => 'pc-a', 'is_online' => '1', 'tamper_enabled' => null],
    'b' => ['id' => '2', 'sophos_id' => 'b', 'hostname' => 'pc-b', 'is_online' => '0', 'tamper_enabled' => '1'],
    'c' => ['id' => '3', 'sophos_id' => 'c', 'hostname' => 'pc-c', 'is_online' => '1', 'tamper_enabled' => '0'],
];
$incoming = [
    ['sophos_id' => 'a', 'hostname' => 'pc-a', 'is_online' => 1, 'tamper_enabled' => null],      // unchanged (int vs string)
    ['sophos_id' => 'b', 'hostname' => 'pc-b2', 'is_online' => 0, 'tamper_enabled' => null],     // two changes
    ['sophos_id' => 'd', 'hostname' => 'pc-d', 'is_online' => 1, 'tamper_enabled' => 1],          // new
    ['sophos_id' => 'd', 'hostname' => 'dup', 'is_online' => 0, 'tamper_enabled' => 0],          // listed twice
];
$p = CacheDiff::plan($existing, $incoming);
check('insert the new row once (first one wins)', count($p['insert']) === 1 && $p['insert'][0]['hostname'] === 'pc-d');
check('update carries only changed columns', $p['update'] === [2 => ['hostname' => 'pc-b2', 'tamper_enabled' => null]]);
check('row not returned is deleted', $p['delete'] === [3]);
check('unchanged counted', $p['unchanged'] === 1);
check('NULL differs from 0 and from empty', CacheDiff::changes(['x' => null], ['x' => 0]) === ['x' => 0]
    && CacheDiff::changes(['x' => '0'], ['x' => null]) === ['x' => null] && CacheDiff::changes(['x' => ''], ['x' => null]) === ['x' => null]);
check('id is never an update column', CacheDiff::changes(['id' => '1'], ['id' => 2]) === []);
check('empty pull against a full cache deletes everything (the cron refuses it before this)', CacheDiff::plan($existing, [])['delete'] === [1, 2, 3]);
$keep = CacheDiff::plan(['L' => ['id' => '9', 'sophos_id' => 'L', 'covers' => 'both', 'is_covers_locked' => '1']],
    [['sophos_id' => 'L', 'covers' => 'workstation']], [MatchService::class, 'preserveCovers']);
check('an admin coverage choice survives the sync (C12)', $keep['update'] === [] && $keep['unchanged'] === 1);
$free = CacheDiff::plan(['L' => ['id' => '9', 'sophos_id' => 'L', 'covers' => 'both', 'is_covers_locked' => '0']],
    [['sophos_id' => 'L', 'covers' => 'server']], [MatchService::class, 'preserveCovers']);
check('an unlocked coverage follows the default', $free['update'] === [9 => ['covers' => 'server']]);

// ---- ComputerIndex (pure builder)
$computers = [
    ['id' => '11', 'name' => 'PC-001', 'serial' => 'SER-11', 'entities_id' => '2'],
    ['id' => '12', 'name' => 'pc-001.example.org', 'serial' => 'To be filled by O.E.M.', 'entities_id' => '3'],
    ['id' => '13', 'name' => null, 'serial' => null, 'entities_id' => '2'],
];
$macs = [
    ['items_id' => '11', 'mac' => '00:00:5E:00:53:01'],
    ['items_id' => '11', 'mac' => '00:00:5e:00:53:01'],   // same port listed twice
    ['items_id' => '12', 'mac' => '00:00:00:00:00:00'],
    ['items_id' => '99', 'mac' => '00:00:5e:00:53:09'],   // not a Computer in scope
];
$ips = [['mainitems_id' => '13', 'name' => '192.0.2.13'], ['mainitems_id' => '13', 'name' => '127.0.0.1'], ['mainitems_id' => '99', 'name' => '192.0.2.99']];
$ci = ComputerIndex::fromRows($computers, $macs, $ips);
check('names normalised; both spellings of one name collide', $ci['index']['name'] === ['pc-001' => [11, 12]]);
check('placeholder serials not indexed', $ci['index']['serial'] === ['SER-11' => [11]]);
check('MACs normalised and de-duplicated; zero MAC and out-of-scope ports dropped', $ci['index']['mac'] === ['00:00:5e:00:53:01' => [11]]);
check('IPs: loopback and out-of-scope dropped', $ci['index']['ip'] === ['192.0.2.13' => [13]]);
check('entity of each Computer', $ci['entities'] === [11 => 2, 12 => 3, 13 => 2]);
$src = (string) file_get_contents(SOPHOS_ROOT . '/src/Matching/ComputerIndex.php');
check('index load excludes deleted and template Computers', str_contains($src, "'is_deleted' => 0, 'is_template' => 0, 'entities_id' => \$entities"));
check('index load never reads the session', !str_contains($src, 'Session::') && !str_contains($src, 'getEntitiesRestrictCriteria'));
check('MAC query does not use NOT IN with NULL', !str_contains($src, "['', null]"));

// ---- MatchService
$index = ['index' => [
    'name'   => ['pc-a' => [11], 'dup' => [21, 22]],
    'serial' => [],
    'mac'    => [],
    'ip'     => ['192.0.2.31' => [31]],
], 'entities' => [11 => 5, 21 => 5, 22 => 6, 31 => 7, 41 => 8]];
$endpoints = [
    ['sophos_id' => 'e1', 'hostname' => 'PC-A'],
    ['sophos_id' => 'e2', 'hostname' => 'dup'],
    ['sophos_id' => 'e3', 'hostname' => 'x', 'ipv4' => '192.0.2.31'],
    ['sophos_id' => 'e4', 'hostname' => 'nothing'],
    ['sophos_id' => 'e5', 'hostname' => 'pc-a'],
];
$stored = [
    'e5'   => ['id' => '50', 'sophos_id' => 'e5', 'computers_id' => '41', 'match_method' => 'manual', 'status' => 'manual', 'is_locked' => '1', 'entities_id' => '8', 'candidates' => '', 'is_contradicted' => '0'],
    'gone' => ['id' => '60', 'sophos_id' => 'gone', 'computers_id' => '11', 'match_method' => 'manual', 'status' => 'manual', 'is_locked' => '1', 'entities_id' => '5', 'candidates' => '', 'is_contradicted' => '0'],
    'old'  => ['id' => '70', 'sophos_id' => 'old', 'computers_id' => '11', 'match_method' => 'hostname', 'status' => 'linked', 'is_locked' => '0', 'entities_id' => '5', 'candidates' => '11', 'is_contradicted' => '0'],
];
$plan = MatchService::plan($endpoints, $stored, $index, 1, true);
$byId = array_column($plan['matches'], null, 'sophos_id');
check('linked endpoint takes the Computer entity', $byId['e1']['entities_id'] === 5 && $byId['e1']['computers_id'] === 11 && $byId['e1']['status'] === 'linked');
check('ambiguous stays with the connection, candidates listed', $byId['e2']['entities_id'] === 1 && $byId['e2']['candidates'] === '21,22');
check('proposal stays with the connection', $byId['e3']['status'] === 'proposed' && $byId['e3']['entities_id'] === 1);
check('unmatched stays with the connection', $byId['e4']['status'] === 'none' && $byId['e4']['entities_id'] === 1);
check('locked manual link kept, takes its Computer entity, flagged as contradicted',
    $byId['e5']['computers_id'] === 41 && $byId['e5']['entities_id'] === 8 && $byId['e5']['is_locked'] === 1 && $byId['e5']['is_contradicted'] === 1);
check('locked decision of a vanished endpoint is carried (survives)', isset($byId['gone']) && $byId['gone']['computers_id'] === '11');
check('unlocked row of a vanished endpoint is not carried (deleted by the diff)', !isset($byId['old']));
$ep = array_column($plan['endpoints'], 'entities_id', 'sophos_id');
check('endpoint rows stamped with their match entity', $ep === ['e1' => 5, 'e2' => 1, 'e3' => 1, 'e4' => 1, 'e5' => 8]);
check('entity_of map for alerts', $plan['entity_of']['e1'] === 5);
$diff = CacheDiff::plan($stored, $plan['matches']);
check('the diff deletes only the unlocked vanished row', $diff['delete'] === [70]);
check('a computer no longer in scope falls back to the connection entity', MatchService::entityFor(999, 'linked', $index['entities'], 1) === 1);

$alerts = MatchService::stampAlerts([['sophos_id' => 'x', 'endpoint_sophos_id' => 'e1'], ['sophos_id' => 'y', 'endpoint_sophos_id' => ''], ['sophos_id' => 'z', 'endpoint_sophos_id' => 'unknown']], $plan['entity_of'], 1);
check('alerts take their endpoint entity, else the connection', array_column($alerts, 'entities_id') === [5, 1, 1]);
check('licences take the connection entity', MatchService::stampLicenses([['sophos_id' => 'L']], 4)[0]['entities_id'] === 4);

done();
