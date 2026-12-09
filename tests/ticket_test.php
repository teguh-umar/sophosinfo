<?php

use GlpiPlugin\Sophosinfo\Api;
use GlpiPlugin\Sophosinfo\Tickets\FindingPlan;
use GlpiPlugin\Sophosinfo\Tickets\FindingView;
use GlpiPlugin\Sophosinfo\Tickets\TicketInput;

require __DIR__ . '/bootstrap.php';
load_src('Kind', 'Antivirus/AvPlan', 'Tickets/FindingPlan', 'Tickets/TicketInput', 'Tickets/FindingView', 'Api');

// Tickets created by hand from a Sophos finding (0.3.0). Fictitious rows only.

// ---- FindingPlan::findings
$cut = '2026-12-02 10:00:00';
$e = static fn (int $id, int $cid, array $extra = []): array => $extra + [
    'id' => $id, 'computers_id' => $cid, 'connections_id' => 1, 'sophos_id' => 'ep-' . $id, 'hostname' => 'pc' . $id . '.example.org',
    'health_overall' => 'good', 'last_seen_at' => '2026-12-09 08:00:00', 'tamper_enabled' => 1, 'package_status' => 'assigned',
];
$linked = [
    $e(1, 10),                                                                   // clean
    $e(2, 11, ['health_overall' => 'bad', 'tamper_enabled' => 0]),
    $e(3, 12, ['package_status' => 'unassigned', 'last_seen_at' => '2026-11-01 08:00:00']),
    $e(4, 13, ['last_seen_at' => null, 'tamper_enabled' => null]),              // never seen; tamper unknown
    $e(5, 14, ['health_overall' => 'bad', 'last_seen_at' => '2026-10-01 08:00:00']),   // older endpoint of 14
    $e(6, 14),                                                                   // newest endpoint of 14 decides
];
$f = FindingPlan::findings($linked, ['1|ep-1' => 2, '1|ep-5' => 1], $cut);
check('one entry per Computer', array_keys($f) === [10, 11, 12, 13, 14]);
check('clean endpoint with a high alert: alert_high only', $f[10]['findings'] === ['alert_high'] && $f[10]['high'] === 2);
check('bad health and tamper off', $f[11]['findings'] === ['health_bad', 'tamper_off'] && $f[11]['high'] === 0);
check('no package and stale', $f[12]['findings'] === ['no_package', 'stale']);
check('never seen is stale; unknown tamper is no finding', $f[13]['findings'] === ['stale']);
check('newest endpoint decides; high alerts of every linked endpoint count', $f[14]['findings'] === ['alert_high'] && $f[14]['endpoint']['id'] === 6 && $f[14]['high'] === 1);
check('findings in FINDINGS order', array_values(array_intersect(FindingPlan::FINDINGS, $f[11]['findings'])) === $f[11]['findings']);
check('every finding has a label', array_keys(FindingPlan::labels()) === FindingPlan::FINDINGS);

// ---- externalId and text
check('externalid', FindingPlan::externalId(14, 'stale', 3) === 'sophosinfo:14:stale:3');
$t = FindingPlan::text('health_bad', 'PC <b>&"x"', $e(2, 11, ['health_overall' => 'bad', 'tamper_enabled' => 0]), 0, 7);
check('title names finding and Computer', $t['name'] === 'Sophos: Health bad - PC <b>&"x"');
check('body escapes every value', !str_contains($t['content'], '<b>&') && str_contains($t['content'], 'PC &lt;b&gt;&amp;&quot;x&quot;'));
check('body: plain markup only (no style, script, link, URL)', !preg_match('~style=|<script|<a\b|https?://~i', $t['content']));
check('body: tamper off and the stale days', str_contains($t['content'], ':</strong> off</li>') && str_contains($t['content'], 'more than 7 days'));
check('body: no Sophos id', !str_contains($t['content'], 'ep-2'));
$t2 = FindingPlan::text('stale', 'PC1', ['last_seen_at' => null, 'tamper_enabled' => null], 0, 7);
check('body: missing values shown as -', substr_count($t2['content'], ':</strong> -</li>') === 4);

// ---- TicketInput
$own = ['name' => 'n', 'content' => 'c', 'type' => 1, 'entities_id' => 3, 'items_id' => ['Computer' => [14]], 'externalid' => 'x'];
$in = TicketInput::build(['itilcategories_id' => 5, 'name' => 'template name', 'externalid' => 'y', 'status' => 6, '_users_id_assign' => [7, 0, '8']], $own);
check('build: own keys win, template keys merged, status never from the template',
    $in['name'] === 'n' && $in['externalid'] === 'x' && $in['itilcategories_id'] === 5 && !isset($in['status']));
[$add, $techs] = TicketInput::split($in);
check('split: technicians out of the add, ids only', $techs === [7, 8] && !isset($add['_users_id_assign']));
check('split: one technician as a scalar', TicketInput::split(['_users_id_assign' => '9'])[1] === [9]);
check('split: none', TicketInput::split(['name' => 'n'])[1] === []);
check('mandatory: filled or items given is fine', TicketInput::missingMandatory($in, ['name' => 1, 'itilcategories_id' => 1, 'items_id' => 1]) === []);
check('mandatory: empty fields reported', TicketInput::missingMandatory($own, ['itilcategories_id' => 1, 'urgency' => 1, 'content' => 1]) === ['itilcategories_id', 'urgency']);

// ---- FindingView
$csrf = 'tok"<en';
$open = FindingView::cell(14, 'stale', 42, true, '/p/ticket.form.php', '/front/ticket.form.php?id=', $csrf);
check('open ticket: a link, no form', str_contains($open, 'href="/front/ticket.form.php?id=42"') && str_contains($open, 'Ticket #42') && !str_contains($open, '<form'));
$btn = FindingView::cell(14, 'stale', 0, true, '/p/ticket.form.php', '/front/ticket.form.php?id=', $csrf);
check('no ticket: POST form with the CSRF token, escaped', str_contains($btn, 'method="post"') && str_contains($btn, 'name="_glpi_csrf_token" value="tok&quot;&lt;en"'));
preg_match_all('~name="([a-z_]+)"~', $btn, $m);
check('form posts ids and keys only', $m[1] === ['_glpi_csrf_token', 'computers_id', 'finding', 'create_ticket']);
check('button disables itself on submit', str_contains($btn, 'onsubmit="this.querySelector(\'button\').disabled=true;"'));
check('no create right: no button', FindingView::cell(14, 'stale', 0, false, '/a', '/b', $csrf) === '<span class="text-muted">-</span>');
check('unknown finding: no button', !str_contains(FindingView::cell(14, 'x"><script>', 0, true, '/a', '/b', $csrf), '<form'));
$block = FindingView::block(14, ['health_bad', 'stale'], ['14|stale' => 9], true, '/a', '/b?id=', $csrf);
check('block: one row per finding, open ticket linked', substr_count($block, '<tr>') === 2 && str_contains($block, 'Ticket #9') && substr_count($block, '<form') === 1);
check('block: nothing reported', str_contains(FindingView::block(14, [], [], true, '/a', '/b', $csrf), 'reports no finding'));

// ---- Api::ticketShape (since revision 2; REVISION 3 adds coverage exceptions)
$ok = ['is_active' => 1, 'last_sync_status' => 'ok', 'last_sync_end' => '2026-12-09 09:00:00'];
$shape = Api::ticketShape([
    ['tickets_id' => 30, 'finding' => 'stale', 'opened_at' => '2026-12-09 08:00:00', 'status' => 1],
    ['tickets_id' => 20, 'finding' => 'health_bad', 'opened_at' => '2026-12-08 08:00:00', 'status' => 2],
    ['tickets_id' => 10, 'finding' => 'stale', 'opened_at' => '2026-12-07 08:00:00', 'status' => 4],
    ['tickets_id' => 5, 'finding' => 'retired_key', 'opened_at' => '2026-12-01 08:00:00', 'status' => 1],
], [$ok]);
check('revision 3, contract version 1', Api::REVISION === 3 && $shape['revision'] === 3 && Api::VERSION === 1);
check('open per finding, every key present', $shape['open'] === ['health_bad' => 1, 'alert_high' => 0, 'tamper_off' => 0, 'no_package' => 0, 'stale' => 2]);
check('total open; unknown finding dropped', $shape['total_open'] === 3 && count($shape['tickets']) === 3);
check('tickets keep the given order (newest first)', array_column($shape['tickets'], 'tickets_id') === [30, 20, 10]);
check('sync state carried', $shape['synced_at'] === '2026-12-09 09:00:00' && $shape['sync_ok'] === true);
check('keys of the contract', array_keys($shape) === ['revision', 'open', 'total_open', 'tickets', 'synced_at', 'sync_ok']);
$none = Api::ticketShape([], []);
check('nothing: zeros, not ok', $none['total_open'] === 0 && $none['tickets'] === [] && $none['sync_ok'] === false);

done();
