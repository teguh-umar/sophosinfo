<?php

use GlpiPlugin\Sophosinfo\Antivirus\AvPlan;

require __DIR__ . '/bootstrap.php';
load_src('Antivirus/AvPlan');

$now = strtotime('2026-12-04 12:00:00');
$ep = static fn (array $o) => $o + [
    'computers_id' => 10, 'entities_id' => 2, 'connections_id' => 1, 'id' => 100, 'type' => 'computer',
    'protection_version' => '2024.3.2', 'is_protected' => '1', 'health_services' => 'good', 'health_overall' => 'good',
    'last_seen_at' => '2026-12-04 09:00:00', 'match_method' => 'hostname',
];
$lic = [1 => [['covers' => 'workstation', 'end_at' => '2027-06-30 00:00:00'], ['covers' => 'server', 'end_at' => '2027-03-31 00:00:00']]];

// values()
$v = AvPlan::values($ep([]), $lic[1], $now, 7, 5);
check('fixed name, manufacturer, version, empty signature (C10, C11)', $v['name'] === 'Sophos Central' && $v['manufacturers_id'] === 5
    && $v['antivirus_version'] === '2024.3.2' && $v['signature_version'] === '');
check('active when protected; up to date when services good and seen recently', $v['is_active'] === 1 && $v['is_uptodate'] === 1 && $v['is_dynamic'] === 0);
check('workstation gets the workstation licence end', $v['date_expiration'] === '2027-06-30 00:00:00');
check('server gets the server licence end', AvPlan::values($ep(['type' => 'server']), $lic[1], $now, 7, 0)['date_expiration'] === '2027-03-31 00:00:00');
check('stale endpoint is not up to date', AvPlan::values($ep(['last_seen_at' => '2026-11-20 09:00:00']), [], $now, 7, 0)['is_uptodate'] === 0);
check('a longer stale window accepts it', AvPlan::values($ep(['last_seen_at' => '2026-11-20 09:00:00']), [], $now, 30, 0)['is_uptodate'] === 1);
check('services not good: not up to date', AvPlan::values($ep(['health_services' => 'bad']), [], $now, 7, 0)['is_uptodate'] === 0);
check('never seen: not up to date', AvPlan::values($ep(['last_seen_at' => null]), [], $now, 7, 0)['is_uptodate'] === 0);
check('not protected: inactive', AvPlan::values($ep(['is_protected' => '0']), [], $now, 7, 0)['is_active'] === 0);

// expiration()
check('no covering licence: no expiration', AvPlan::expiration('server', [['covers' => 'workstation', 'end_at' => '2027-01-01 00:00:00']]) === '');
check('"both" covers either kind; the latest end wins', AvPlan::expiration('server', [['covers' => 'both', 'end_at' => '2027-01-01 00:00:00'], ['covers' => 'server', 'end_at' => '2026-12-31 00:00:00']]) === '2027-01-01 00:00:00');
check('a covering licence without end date: no expiration', AvPlan::expiration('workstation', [['covers' => 'workstation', 'end_at' => '2027-01-01 00:00:00'], ['covers' => 'both', 'end_at' => null]]) === '');
check('"none" covers nothing', AvPlan::expiration('workstation', [['covers' => 'none', 'end_at' => '2027-01-01 00:00:00']]) === '');

// chooseEndpoints (C9)
$c = AvPlan::chooseEndpoints([
    $ep(['id' => 101, 'last_seen_at' => '2026-12-01 00:00:00']),
    $ep(['id' => 102, 'last_seen_at' => '2026-12-03 00:00:00']),
    $ep(['id' => 103, 'last_seen_at' => null]),
    $ep(['computers_id' => 20, 'id' => 201, 'last_seen_at' => '2026-12-02 00:00:00']),
    $ep(['computers_id' => 20, 'id' => 200, 'last_seen_at' => '2026-12-02 00:00:00']),
    $ep(['computers_id' => 0, 'id' => 999]),
]);
check('most recently seen endpoint chosen per Computer', $c[10]['id'] === 102);
check('a tie goes to the lowest row id', $c[20]['id'] === 200);
check('no Computer id: ignored', !isset($c[0]) && count($c) === 2);

// plan()
$own = static fn (int $cid, array $o = []) => $o + ['itemtype' => 'Computer', 'items_id' => $cid, 'is_dynamic' => '0', 'is_deleted' => '0',
    'name' => 'Sophos Central', 'manufacturers_id' => '5', 'antivirus_version' => '2024.3.2', 'signature_version' => null,
    'is_active' => '1', 'is_uptodate' => '1', 'date_expiration' => '2027-06-30 00:00:00'];
$linked = [$ep([]), $ep(['computers_id' => 11, 'id' => 110]), $ep(['computers_id' => 12, 'id' => 120]), $ep(['computers_id' => 13, 'id' => 130]),
    $ep(['computers_id' => 14, 'id' => 140, 'protection_version' => '2025.1'])];
$assets = [
    10 => ['id' => '1', 'itemantiviruses_id' => '500'],   // unchanged
    12 => ['id' => '2', 'itemantiviruses_id' => '502'],   // row gone (a person deleted it)
    13 => ['id' => '3', 'itemantiviruses_id' => '503'],   // id now belongs to another Computer
    14 => ['id' => '4', 'itemantiviruses_id' => '504'],   // version changed
    30 => ['id' => '5', 'itemantiviruses_id' => '530'],   // no linked endpoint any more
    31 => ['id' => '6', 'itemantiviruses_id' => '531'],   // no linked endpoint, row became dynamic (not ours)
];
$avRows = [500 => $own(10), 503 => $own(99), 504 => $own(14), 530 => $own(30), 531 => $own(31, ['is_dynamic' => '1'])];
$plan = AvPlan::plan($linked, $lic, $assets, $avRows, $now, 7, 5);
$by = [];
foreach ($plan as $a) {
    $by[$a['items_id']] = $a;
}
check('unchanged row: keep, no write to the Antivirus row', $by[10]['op'] === 'keep' && $by[10]['av_id'] === 500);
check('0.3.1: no synced connection given: nothing touched', $by[10]['touch'] === false);
$t = [];
foreach (AvPlan::plan($linked, $lic, $assets, $avRows, $now, 7, 5, [1]) as $a) {
    $t[$a['items_id']] = $a;
}
check('0.3.1: connection synced ok: the unchanged row is touched (date_mod)', $t[10]['op'] === 'keep' && $t[10]['touch'] === true);
check('0.3.1: touching changes nothing else in the plan', array_column($t, 'op', 'items_id') === array_column($plan, 'op', 'items_id'));
$t2 = [];
foreach (AvPlan::plan($linked, $lic, $assets, $avRows, $now, 7, 5, [2]) as $a) {
    $t2[$a['items_id']] = $a;
}
check('0.3.1: another connection synced, not this one: not touched (a stuck sync shows)', $t2[10]['touch'] === false);
check('new Computer: create, not counted as re-created', $by[11]['op'] === 'create' && $by[11]['recreated'] === false && $by[11]['asset_id'] === null);
check('remembered row gone: create again, counted', $by[12]['op'] === 'create' && $by[12]['recreated'] === true && $by[12]['asset_id'] === 2);
check('remembered id now on another Computer: never touched, a new row is created', $by[13]['op'] === 'create' && $by[13]['recreated'] === true);
check('changed value: update with only that column', $by[14]['op'] === 'update' && $by[14]['changes'] === ['antivirus_version' => '2025.1']);
check('no linked endpoint any more: delete the plugin row', $by[30]['op'] === 'delete' && $by[30]['av_id'] === 530 && $by[30]['asset_id'] === 5);
check('no linked endpoint, row no longer ours: only the bookkeeping goes', $by[31]['op'] === 'delete' && $by[31]['av_id'] === null);
check('asset bookkeeping carries entity, endpoint, health, method', $by[11]['asset']['entities_id'] === 2 && $by[11]['asset']['endpoints_id'] === 110
    && $by[11]['asset']['match_method'] === 'hostname' && strlen($by[11]['asset']['values_hash']) === 64);
check('create carries the values and Computer id', $by[11]['values']['name'] === 'Sophos Central');

// owned() / changes()
check('owned: trashed row is not ours to update', !AvPlan::owned($own(10, ['is_deleted' => '1']), 10));
check('owned: other itemtype is not ours', !AvPlan::owned($own(10, ['itemtype' => 'Printer']), 10));
check('changes: NULL and empty are the same', AvPlan::changes($own(10), AvPlan::values($ep([]), $lic[1], $now, 7, 5)) === []);

// Writer source
$w = (string) file_get_contents(SOPHOS_ROOT . '/src/Antivirus/AvWriter.php');
check('writer goes through ItemAntivirus add/update/delete (history, hooks)', str_contains($w, '(new \ItemAntivirus())->update(') && str_contains($w, '->add([\'itemtype\' => \'Computer\''));
check('writer never finds or deletes Antivirus rows by name', !preg_match("~delete\([^)]*'name'~", $w) && !str_contains($w, "'name' => 'Sophos Central'")
    && !str_contains($w, "'name' => AvPlan::NAME"));
check('writer reads only linked or manual links to live Computers', str_contains($w, "'m.status'       => [Matcher::LINKED, Matcher::MANUAL]")
    && str_contains($w, "'c.is_deleted'   => 0"));
check('writer joins matches on both connection and Sophos id', str_contains($w, "'m.connections_id' => new \\Glpi\\DBAL\\QueryExpression"));
check('purge of a connection removes its rows now', str_contains($w, 'function forgetConnection') && str_contains($w, 'self::run([$connectionId])'));
$conn = (string) file_get_contents(SOPHOS_ROOT . '/src/Connection.php');
check('Connection purge calls the antivirus clean-up directly', str_contains($conn, 'Antivirus\AvWriter::forgetConnection($id);') && !str_contains($conn, 'method_exists'));

done();
