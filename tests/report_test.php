<?php

use GlpiPlugin\Sophosinfo\Csv;
use GlpiPlugin\Sophosinfo\Decision;
use GlpiPlugin\Sophosinfo\Kind;
use GlpiPlugin\Sophosinfo\Overview;
use GlpiPlugin\Sophosinfo\Report;

require __DIR__ . '/bootstrap.php';
// Report's DB methods reference GLPI classes only inside method bodies: loading the file offline is safe.
load_src('Matching/Normalize', 'Matching/Matcher', 'Kind', 'Csv', 'Decision', 'Overview', 'RightDefinition', 'Report');

// ---- Kind
check('kind default is Servers (D7)', Kind::from(null) === 'server' && Kind::from('junk') === 'server' && Kind::from(['x']) === 'server');
check('kind keeps a known key', Kind::from('workstation') === 'workstation' && Kind::from('all') === 'all');
check('kind with another default', Kind::from(null, 'all') === 'all');
check('servers include a type/isServer mismatch', Kind::endpointCriteria('server', 'e.') === ['OR' => ['e.type' => 'server', 'e.is_server' => 1]]);
check('workstations exclude both', Kind::endpointCriteria('workstation', 'e.') === ['NOT' => ['e.type' => 'server'], 'e.is_server' => 0]);
check('all has no criteria', Kind::endpointCriteria('all') === []);
check('alerts split by the endpoint type', Kind::alertCriteria('server', 'a.') === ['a.endpoint_type' => 'server']
    && Kind::alertCriteria('workstation', 'a.') === ['a.endpoint_type' => 'computer'] && Kind::alertCriteria('all') === []);
$b = Kind::buttons('workstation', ['kind' => 'server', 'health' => 'bad', 'start' => 50]);
check('three buttons, one active', count($b) === 3 && array_column($b, 'active') === [false, true, false]);
check('buttons keep filters, drop paging, set kind', $b[0]['url'] === '?kind=server&health=bad');

// ---- Report pure parts
$f = Report::filters(['health' => 'bad', 'link' => 'x', 'stale' => '1', 'sort' => 'os', 'dir' => 'desc', 'q' => 'free text', 'severity' => 'high'], array_keys(Report::ENDPOINT_SORT), 'hostname');
check('filters keep fixed keys only', $f === ['health' => 'bad', 'link' => '', 'stale' => '1', 'seen' => '', 'package' => '', 'platform' => '', 'severity' => 'high', 'sort' => 'os', 'dir' => 'desc']);
check('platform filter: allowlisted keys only', Report::filters(['platform' => 'linux'], [], 'x')['platform'] === 'linux' && Report::filters(['platform' => 'Linux; DROP'], [], 'x')['platform'] === '' && Report::filters(['platform' => ['x']], [], 'x')['platform'] === '');
check('platformWhere uses the Sophos spelling', Report::platformWhere('macos') === ['e.os_platform' => 'macOS'] && Report::platformWhere('windows') === ['e.os_platform' => 'Windows'] && Report::platformWhere('x') === []);
check('endpointWhere: platform added as a block', Report::endpointWhere('all', ['health' => '', 'link' => '', 'stale' => '', 'platform' => 'linux'], 'x') === [['e.os_platform' => 'Linux']]);
check('package filter: allowlisted keys only', Report::filters(['package' => 'retired'], [], 'x')['package'] === 'retired' && Report::filters(['package' => 'XDR'], [], 'x')['package'] === '');
check('packageWhere', Report::packageWhere('unassigned') === ['e.package_status' => 'unassigned'] && Report::packageWhere('upgradable') === ['e.package_status' => 'upgradable']
    && Report::packageWhere('retired') === ['e.is_package_offered' => 0] && Report::packageWhere('') === [] && Report::packageWhere('x') === []);
check('endpointWhere: package filter added as a block', Report::endpointWhere('all', ['health' => '', 'link' => '', 'stale' => '', 'package' => 'upgradable'], 'x') === [['e.package_status' => 'upgradable']]);
check('unknown sort falls back', Report::filters(['sort' => 'e.id; DROP'], array_keys(Report::ENDPOINT_SORT), 'hostname')['sort'] === 'hostname');
$none = ['health' => '', 'link' => '', 'stale' => ''];
check('endpointWhere: all kinds, no filter is empty', Report::endpointWhere('all', $none, '2026-01-01 00:00:00') === []);
check('endpointWhere: kind block first', Report::endpointWhere('server', $none, 'x')[0] === Kind::endpointCriteria('server', 'e.'));
check('endpointWhere: health', Report::endpointWhere('all', ['health' => 'bad'] + $none, 'x') === ['e.health_overall' => 'bad']);
$w = Report::endpointWhere('all', ['link' => 'linked'] + $none, 'x');
check('endpointWhere: linked means linked/manual with a Computer (proposals excluded)', $w['m.status'] === ['linked', 'manual'] && $w[0] === ['NOT' => ['m.computers_id' => null]]);
check('endpointWhere: unlinked includes no row, no Computer, other statuses',
    Report::endpointWhere('all', ['link' => 'unlinked'] + $none, 'x') === [['OR' => [['m.id' => null], ['m.computers_id' => null], ['NOT' => ['m.status' => ['linked', 'manual']]]]]]);
check('endpointWhere: stale includes never seen', Report::endpointWhere('all', ['stale' => '1'] + $none, '2026-11-27 00:00:00')
    === [['OR' => [['e.last_seen_at' => null], ['e.last_seen_at' => ['<', '2026-11-27 00:00:00']]]]]);
check('allOf drops empty blocks (GLPI renders [] as invalid "()")', Report::allOf(['a' => 1], [], ['b' => 2]) === [['a' => 1], ['b' => 2]] && Report::allOf([], []) === []);
check('order: allowlisted column plus a stable tie-break', Report::order(Report::ENDPOINT_SORT, 'last_seen', 'desc', 'e.id') === ['e.last_seen_at DESC', 'e.id ASC']);
check('order: unknown key uses the first column', Report::order(Report::ENDPOINT_SORT, 'zzz', 'asc', 'e.id')[0] === 'e.hostname ASC');
check('seen filter: allowlisted day counts only', Report::filters(['seen' => '30'], [], 'x')['seen'] === '30'
    && Report::filters(['seen' => '5'], [], 'x')['seen'] === '' && Report::filters(['seen' => '7 OR 1'], [], 'x')['seen'] === '' && Report::filters(['seen' => ['7']], [], 'x')['seen'] === '');
check('endpointWhere: seen within N days drops never seen (0.1.2)',
    Report::endpointWhere('all', ['seen' => '7'] + $none, 'x', strtotime('2026-12-08 10:00:00')) === [['e.last_seen_at' => ['>=', '2026-12-01 10:00:00']]]);
check('endpointWhere: seen and stale combine (seen in 30 days, not in the stale window)',
    count(Report::endpointWhere('all', ['seen' => '30', 'stale' => '1'] + $none, '2026-12-01 10:00:00', strtotime('2026-12-08 10:00:00'))) === 2);
$fb = Report::filterButtons('seen', ['7' => '7 days', '30' => '30 days'], '7', ['kind' => 'workstation', 'seen' => '7', 'platform' => 'windows', 'start' => '50']);
check('filter buttons: one per value, the current one active', array_column($fb, 'active') === [true, false] && array_column($fb, 'label') === ['7 days', '30 days']);
check('filter buttons: the active one removes the filter, others set it; other filters kept, paging dropped (0.1.2)',
    $fb[0]['url'] === '?kind=workstation&platform=windows' && $fb[1]['url'] === '?seen=30&kind=workstation&platform=windows');
check('filter buttons: none active when the filter is off', array_column(Report::filterButtons('health', ['bad' => 'bad'], '', []), 'active') === [false]
    && Report::filterButtons('health', ['bad' => 'bad'], '', [])[0]['url'] === '?health=bad');
check('seen labels: one per allowed day count', Report::seenLabels() === ['1' => '%d day', '7' => '%d days', '30' => '%d days', '90' => '%d days'] || array_keys(Report::seenLabels()) === [1, 7, 30, 90]);
check('staleCut', Report::staleCut(strtotime('2026-12-08 10:00:00'), 7) === '2026-12-01 10:00:00');
check('pager first page', Report::pager(0, 120) === ['prev' => null, 'next' => 50, 'from' => 1, 'to' => 50]);
check('pager last page', Report::pager(100, 120) === ['prev' => 50, 'next' => null, 'from' => 101, 'to' => 120]);
check('pager clamps a start past the end and handles empty', Report::pager(999, 10)['from'] === 10 && Report::pager(0, 0) === ['prev' => null, 'next' => null, 'from' => 0, 'to' => 0]);

// ---- Decision
$proposal = ['computers_id' => '81', 'match_method' => 'ip', 'status' => 'proposed', 'is_locked' => '0'];
$r = Decision::apply($proposal, 'accept');
check('accept: linked to the proposed Computer, locked', $r['ok'] && $r['set']['status'] === 'linked' && $r['set']['computers_id'] === 81 && $r['set']['is_locked'] === 1);
$r = Decision::apply($proposal, 'reject');
check('reject: rejected, no Computer, locked', $r['ok'] && $r['set']['status'] === 'rejected' && $r['set']['computers_id'] === null && $r['set']['is_locked'] === 1);
check('accept / reject only on a proposal', !Decision::apply(['status' => 'none'] + $proposal, 'accept')['ok'] && !Decision::apply(['status' => 'linked'] + $proposal, 'reject')['ok']);
$r = Decision::apply(['status' => 'ambiguous', 'computers_id' => null] + $proposal, 'pick', 21);
check('pick: manual link to the chosen Computer, locked', $r['ok'] && $r['set']['status'] === 'manual' && $r['set']['match_method'] === 'manual' && $r['set']['computers_id'] === 21);
check('pick needs a Computer', !Decision::apply($proposal, 'pick', 0)['ok']);
$r = Decision::apply($proposal, 'unmap');
check('unmap: deliberately not mapped, locked', $r['ok'] && $r['set']['computers_id'] === null && $r['set']['status'] === 'manual' && $r['set']['is_locked'] === 1);
check('unlock only a locked row', Decision::apply(['is_locked' => '1'] + $proposal, 'unlock')['set'] === ['is_locked' => 0, 'is_contradicted' => 0] && !Decision::apply($proposal, 'unlock')['ok']);
check('unknown action refused', !Decision::apply($proposal, 'delete')['ok']);
check('every decision but unlock clears the contradiction flag', Decision::apply($proposal, 'unmap')['set']['is_contradicted'] === 0);

// ---- Csv
check('csv guards formula injection', Csv::cell('=cmd|"/c calc"!A1') === "\"'=cmd|\"\"/c calc\"\"!A1\"" && Csv::cell('+1') === "'+1" && Csv::cell('@x') === "'@x" && Csv::cell("\tx") === "'\tx");
check('csv quotes commas and newlines', Csv::cell('a,b') === '"a,b"' && Csv::cell("a\nb") === "\"a\nb\"");
check('csv plain value untouched', Csv::cell('PC-001') === 'PC-001');
check('csv document has CRLF rows', Csv::document(['h1', 'h2'], [['a', null]]) === "h1,h2\r\na,\r\n");

// ---- Overview
$cards = Overview::licenseCards([
    ['product_name' => 'Intercept X Advanced', 'product_code' => 'CIXA', 'type' => 'term', 'quantity' => '500', 'usage_count' => '520', 'end_at' => '2026-12-14 00:00:00', 'is_perpetual' => '0', 'is_unlimited' => '0', 'covers' => 'workstation', 'usage_at' => null],
    ['product_name' => '', 'product_code' => 'SRV', 'type' => 'term', 'quantity' => null, 'usage_count' => '10', 'end_at' => null, 'is_perpetual' => '1', 'is_unlimited' => '0', 'covers' => 'server', 'usage_at' => null],
    ['product_name' => 'Old', 'product_code' => 'O', 'type' => 'term', 'quantity' => '5', 'usage_count' => '1', 'end_at' => '2026-12-01 00:00:00', 'is_perpetual' => '0', 'is_unlimited' => '0', 'covers' => 'both', 'usage_at' => null],
], strtotime('2026-12-04 12:00:00'));
check('licence card: used / quantity / percent, over quantity flagged', $cards[0]['used'] === 520 && $cards[0]['quantity'] === 500 && $cards[0]['percent'] === 104 && $cards[0]['over'] === true);
check('licence card: days left', $cards[0]['days_left'] === 10 && $cards[0]['expired'] === false);
check('licence card: no quantity, perpetual, product code as name', $cards[1]['product'] === 'SRV' && $cards[1]['percent'] === null && $cards[1]['perpetual'] && $cards[1]['days_left'] === null);
check('licence card: expired', $cards[2]['expired'] === true);
check('covering: own kind and both', array_column(Overview::covering($cards, 'server'), 'product') === ['SRV', 'Old']
    && array_column(Overview::covering($cards, 'workstation'), 'product') === ['Intercept X Advanced', 'Old']);

// ---- Report source rules
$src = (string) file_get_contents(SOPHOS_ROOT . '/src/Report.php');
check('every list count uses the same where as its rows', substr_count($src, "['COUNT' => 'cpt']") >= 4);
check('session reads are entity-restricted', substr_count($src, 'self::restrict(') >= 6 && str_contains($src, "getEntitiesRestrictCriteria(\$alias, 'entities_id', '', false)"));
check('no raw SQL string criteria', !preg_match("~'WHERE'\s*=>\s*['\"]~", $src));

done();
