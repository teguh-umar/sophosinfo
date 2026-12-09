<?php

use GlpiPlugin\Sophosinfo\Api;

require __DIR__ . '/bootstrap.php';
load_src('Kind', 'Antivirus/AvPlan', 'Api');

// Public read API v1 (0.2.0), contract agreed with grcbridge. Fictitious rows only.
$now = strtotime('2026-12-09 10:00:00');
$ok  = ['is_active' => 1, 'last_sync_status' => 'ok', 'last_sync_end' => '2026-12-09 09:00:00'];

check('contract version 1', Api::VERSION === 1);

// ---- syncState
check('sync: no active connection is not ok, no time', Api::syncState([]) === [null, false]
    && Api::syncState([['is_active' => 0, 'last_sync_status' => 'ok', 'last_sync_end' => '2026-12-09 09:00:00']]) === [null, false]);
check('sync: all ok gives the oldest end', Api::syncState([$ok, ['last_sync_end' => '2026-12-09 08:00:00'] + $ok]) === ['2026-12-09 08:00:00', true]);
check('sync: one failed makes it not ok', Api::syncState([$ok, ['last_sync_status' => 'failed'] + $ok])[1] === false);
check('sync: never finished is not ok', Api::syncState([['last_sync_end' => null] + $ok]) === [null, false]);

// ---- summarize
$e = static fn (int $id, int $cid, string $health, ?string $seen, array $extra = []): array => $extra + [
    'id' => $id, 'computers_id' => $cid, 'connections_id' => 1, 'health_overall' => $health, 'last_seen_at' => $seen,
    'tamper_enabled' => 1, 'package_status' => 'assigned',
];
$linked = [
    $e(1, 10, 'good', '2026-12-09 08:00:00'),
    $e(2, 11, 'bad', '2026-12-08 08:00:00'),
    $e(3, 12, '', '2026-11-01 08:00:00', ['package_status' => 'unassigned', 'tamper_enabled' => 0]),   // unknown, stale
    $e(4, 13, 'suspicious', null),                                                                       // never seen = stale
    // Computer 10 has an older second endpoint (re-imaged): counted once, through the newest
    $e(5, 10, 'bad', '2026-10-01 08:00:00'),
];
$s = Api::summarize($linked, 6, ['high' => 2, 'low' => 1, 'odd' => 9], [$ok], $now, 7);
check('summary: a Computer is counted once (several endpoints)', $s['linked'] === 4 && $s['endpoints'] === 5);
check('summary: health by the newest endpoint, unknown kept apart', $s['health'] === ['good' => 1, 'suspicious' => 1, 'bad' => 1, 'unknown' => 1]);
check('summary: stale includes never seen', $s['stale'] === 2 && $s['stale_days'] === 7);
check('summary: no package and tamper off', $s['no_package'] === 1 && $s['tamper_off'] === 1);
check('summary: computers without Sophos passed through', $s['computers_without_sophos'] === 6);
check('summary: excepted Computers counted apart (REVISION 3)', $s['computers_excepted'] === 0 && Api::summarize([], 4, [], [], $now, 7, 3)['computers_excepted'] === 3);
check('summary: alerts on the three severities only', $s['open_alerts'] === ['high' => 2, 'medium' => 0, 'low' => 1]);
check('summary: sync state and version on top', $s['synced_at'] === '2026-12-09 09:00:00' && $s['sync_ok'] === true && $s['version'] === 1);
check('summary: coverage cannot pass 100% (linked counts Computers)', $s['linked'] / ($s['linked'] + $s['computers_without_sophos']) <= 1);
$z = Api::summarize([], 0, [], [], $now, 7);
check('summary: empty scope gives zeros and sync_ok false', $z['linked'] === 0 && $z['health'] === ['good' => 0, 'suspicious' => 0, 'bad' => 0, 'unknown' => 0]
    && $z['sync_ok'] === false && $z['synced_at'] === null);
check('summary: same keys whatever the input (stable contract)', array_keys($s) === array_keys($z) && array_keys($s) === [
    'version', 'endpoints', 'linked', 'computers_without_sophos', 'computers_excepted', 'health', 'stale', 'stale_days', 'no_package', 'tamper_off', 'open_alerts', 'synced_at', 'sync_ok',
]);
check('summary: no name, address or Sophos id in the answer', !preg_match('~hostname|ipv4|sophos_id|login|serial|mac~', json_encode($s)));

// ---- status (one Computer)
$st = Api::status([$e(5, 10, 'bad', '2026-10-01 08:00:00'), $e(1, 10, 'good', '2026-12-09 08:00:00')], ['high', 'high', 'medium'], [$ok], $now, 7);
check('status: follows the newest endpoint', $st['health'] === 'good' && $st['last_seen_at'] === '2026-12-09 08:00:00' && $st['is_stale'] === false);
check('status: alerts counted per severity', $st['open_alerts'] === ['high' => 2, 'medium' => 1, 'low' => 0]);
check('status: tamper as bool, package allowlisted', $st['tamper_enabled'] === true && $st['package_status'] === 'assigned');
$st2 = Api::status([$e(3, 12, 'weird', null, ['tamper_enabled' => null, 'package_status' => 'x<script>'])], [], [], $now, 7);
check('status: unknown health, never seen is stale, null tamper, junk package dropped, no sync',
    $st2['health'] === 'unknown' && $st2['is_stale'] === true && $st2['tamper_enabled'] === null && $st2['package_status'] === '' && $st2['sync_ok'] === false);

// ---- public surface: the DB methods never throw toward a caller
$src = (string) file_get_contents(SOPHOS_ROOT . '/src/Api.php');
check('computerStatus, coverageSummary and ticketSummary catch every error', substr_count($src, 'catch (Throwable)') === 3);
check('the Api never calls Sophos and never writes', !str_contains($src, 'Client') && !preg_match('~->(insert|update|delete|updateOrInsert)\(~', $src));
check('entity scope is the caller\'s list, not the session', !str_contains($src, 'getEntitiesRestrictCriteria'));

done();
