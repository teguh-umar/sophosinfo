<?php

use GlpiPlugin\Sophosinfo\Sophos\Client;
use GlpiPlugin\Sophosinfo\Sophos\EventMapper;
use GlpiPlugin\Sophosinfo\Sophos\SophosException;
use GlpiPlugin\Sophosinfo\Sync\EventFold;
use GlpiPlugin\Sophosinfo\Sync\Events;

require __DIR__ . '/bootstrap.php';
load_src('Sophos/Shape', 'Sophos/SophosException', 'Sophos/EndpointMapper', 'Sophos/EventMapper', 'Sophos/Client', 'Sync/Store', 'Sync/EventFold', 'Sync/Events');

// Fictitious events shaped like the SIEM API (invented ids, RFC 5737 address, example.org).
$ev = static fn (string $id, string $ep, string $type, string $at, array $o = []): array => $o + [
    'id' => $id, 'endpoint_id' => $ep, 'endpoint_type' => 'computer', 'type' => $type, 'name' => 'Something happened', 'severity' => 'low',
    'created_at' => $at, 'location' => 'pc-001.example.org', 'user_id' => 'u-1', 'source_info' => ['ip' => '192.0.2.7'], 'appSha256' => 'ab',
];

// ---- EventMapper
$m = EventMapper::map($ev('ev-1', 'ep-1', 'Event::Endpoint::UpdateSuccess', '2026-12-04T08:00:00Z', ['severity' => 'Low', 'name' => "Update\x07 succeeded"]));
check('event: ids, type, severity lower-cased', $m['sophos_id'] === 'ev-1' && $m['endpoint_sophos_id'] === 'ep-1' && $m['type'] === 'Event::Endpoint::UpdateSuccess' && $m['severity'] === 'low');
check('event: control characters removed from the name', $m['name'] === 'Update succeeded');
check('event: time converted', is_string($m['created_at']));
check('event: no user, location, IP or hash kept', array_keys($m) === ['sophos_id', 'endpoint_sophos_id', 'type', 'name', 'severity', 'created_at']);
check('event without an endpoint is skipped', EventMapper::map($ev('ev-2', '', 'Event::AccountHealthCheck::X', '2026-12-04T08:00:00Z')) === null);
check('event with an unsafe id or type is skipped', EventMapper::map($ev('../x', 'ep-1', 'T', '2026-12-04T08:00:00Z')) === null
    && EventMapper::map($ev('ev-3', 'ep-1', '<script>', '2026-12-04T08:00:00Z')) === null);
check('wrong-typed fields never warn', EventMapper::map(['id' => 'ev-4', 'endpoint_id' => 'ep-1', 'type' => 'T', 'name' => ['x'], 'severity' => 3, 'created_at' => 5]) !== null);
check('short type', EventMapper::shortType('Event::Endpoint::UpdateSuccess') === 'UpdateSuccess' && EventMapper::shortType('Plain') === 'Plain');

// ---- EventFold::group: repeats merged, newest wins
$raw = [
    $ev('a1', 'ep-1', 'Event::Endpoint::CoreUnauthorizedActionDetected', '2026-12-04T01:00:00Z', ['name' => 'first']),
    $ev('a2', 'ep-1', 'Event::Endpoint::CoreUnauthorizedActionDetected', '2026-12-04T03:00:00Z', ['name' => 'newest', 'severity' => 'medium']),
    $ev('a3', 'ep-1', 'Event::Endpoint::CoreUnauthorizedActionDetected', '2026-12-04T02:00:00Z', ['name' => 'middle']),
    $ev('a3', 'ep-1', 'Event::Endpoint::CoreUnauthorizedActionDetected', '2026-12-04T02:00:00Z', ['name' => 'middle']),
    $ev('b1', 'ep-1', 'Event::Endpoint::UpdateSuccess', '2026-12-04T02:30:00Z'),
    $ev('c1', 'ep-2', 'Event::Endpoint::UpdateSuccess', '2026-12-04T04:00:00Z'),
];
$g = EventFold::group(array_map([EventMapper::class, 'map'], $raw));
$k = EventFold::key('ep-1', 'Event::Endpoint::CoreUnauthorizedActionDetected');
check('group: one group per endpoint and type', count($g) === 3);
check('group: repeats counted, a duplicate id once', $g[$k]['n'] === 3);
check('group: newest name, severity and id win; first time kept', $g[$k]['name'] === 'newest' && $g[$k]['severity'] === 'medium' && $g[$k]['last_event_id'] === 'a2'
    && $g[$k]['first_at'] < $g[$k]['last_at']);

// ---- EventFold::plan
$entity = ['ep-1' => 4, 'ep-2' => 5];
$p = EventFold::plan($g, [], $entity);
check('plan: new groups inserted with the endpoint entity', count($p['insert']) === 3 && $p['insert'][0]['entities_id'] === 4 && $p['insert'][0]['repeat_count'] === 3);
$stored = [$k => ['id' => 70, 'repeat_count' => 1685, 'first_at' => '2026-12-01 00:00:00', 'last_at' => '2026-12-03 00:00:00']];
$p = EventFold::plan($g, $stored, $entity);
check('plan: existing row adds the count and takes the newer occurrence', $p['update'][70]['repeat_count'] === 1688 && $p['update'][70]['name'] === 'newest' && !isset($p['update'][70]['first_at']));
$stored[$k]['last_at'] = '2030-01-01 00:00:00';
$p = EventFold::plan($g, $stored, $entity);
check('plan: an older read never overwrites a newer stored occurrence', !isset($p['update'][70]['name']) && $p['update'][70]['repeat_count'] === 1688);
$p = EventFold::plan($g, [], ['ep-1' => 4]);
check('plan: endpoint not cached for the connection is skipped and counted', count($p['insert']) === 2 && $p['skipped'] === 1);

// ---- EventFold::prune: newest KEEP types per endpoint
$rows = [];
for ($i = 1; $i <= 7; $i++) {
    $rows[] = ['id' => $i, 'endpoint_sophos_id' => 'ep-1', 'last_at' => sprintf('2026-12-04 0%d:00:00', $i)];
}
$rows[] = ['id' => 20, 'endpoint_sophos_id' => 'ep-1', 'last_at' => null];
$rows[] = ['id' => 30, 'endpoint_sophos_id' => 'ep-2', 'last_at' => '2026-12-04 01:00:00'];
check('prune: keeps the 5 newest per endpoint, drops the oldest and the untimed', EventFold::prune($rows) === [1, 2, 20]);
check('prune: another endpoint untouched', !in_array(30, EventFold::prune($rows), true));

// ---- Events::startFrom
$now = strtotime('2026-12-04 12:00:00');
check('start: fresh cursor continues', Events::startFrom('cur-1', '2026-12-04 11:00:00', $now)['cursor'] === 'cur-1');
check('start: cursor older than 23 h restarts from the window', Events::startFrom('cur-1', '2026-12-03 12:00:00', $now)['cursor'] === '');
check('start: no cursor or no time restarts', Events::startFrom('', '2026-12-04 11:00:00', $now)['cursor'] === '' && Events::startFrom('cur-1', null, $now)['cursor'] === '');
check('start: window inside the 24 hours Sophos keeps', Events::startFrom('', null, $now)['from'] > $now - 86400);

// ---- Client::eventsPage
$log = [];
$answers = [];
$transport = static function (string $m, string $u, array $h, ?string $b) use (&$log, &$answers): array {
    $log[] = $u;
    return array_shift($answers) ?? ['status' => 0, 'body' => '', 'error' => 'none'];
};
$c = new Client($transport, 0);
$answers = [['status' => 200, 'body' => json_encode(['has_more' => true, 'next_cursor' => 'cur-2', 'items' => [['id' => 'x']]]), 'error' => '']];
$page = $c->eventsPage('tok', 'tenant-0001', 'https://api-xx01.central.sophos.com', '', 1764800000);
check('events: first page from a time', $log[0] === 'https://api-xx01.central.sophos.com/siem/v1/events?limit=1000&from_date=1764800000');
check('events: items, next cursor, more', count($page['items']) === 1 && $page['next'] === 'cur-2' && $page['more'] === true);
$answers = [['status' => 200, 'body' => json_encode(['has_more' => false, 'next_cursor' => 'cur-3', 'items' => []]), 'error' => '']];
$c->eventsPage('tok', 'tenant-0001', 'https://api-xx01.central.sophos.com', 'cur-2', 1764800000);
check('events: next page by cursor only', $log[1] === 'https://api-xx01.central.sophos.com/siem/v1/events?limit=1000&cursor=cur-2');
$answers = [['status' => 200, 'body' => '{"nope":1}', 'error' => '']];
check('events: unexpected shape refused', throws(fn () => $c->eventsPage('tok', 'tenant-0001', 'https://api-xx01.central.sophos.com', '', 1), SophosException::class));

// ---- retries: a GET with no HTTP answer is tried again, an HTTP error never; POST never
$log = [];
$answers = [['status' => 0, 'body' => '', 'error' => 'Operation timed out with 1613 out of 637508 bytes received'],
    ['status' => 200, 'body' => json_encode(['items' => [], 'next_cursor' => '', 'has_more' => false]), 'error' => '']];
$c->eventsPage('tok', 'tenant-0001', 'https://api-xx01.central.sophos.com', '', 1);
check('retry: a stalled GET succeeds on the second attempt', count($log) === 2);
$log = [];
$answers = [];
check('retry: gives up after three attempts and says so', throws(fn () => $c->eventsPage('tok', 'tenant-0001', 'https://api-xx01.central.sophos.com', '', 1), SophosException::class, '3 attempts') && count($log) === 3);
$log = [];
$answers = [['status' => 503, 'body' => '{"message":"busy"}', 'error' => '']];
check('retry: an HTTP error is not retried', throws(fn () => $c->eventsPage('tok', 'tenant-0001', 'https://api-xx01.central.sophos.com', '', 1), SophosException::class) && count($log) === 1);
$log = [];
$answers = [];
check('retry: the token POST is not retried', throws(fn () => $c->token('cid-00000001', 'fake-secret'), SophosException::class) && count($log) === 1);
check('events path is on the read-only list', in_array('/siem/v1/events', Client::ALLOWED_PATHS, true));

// ---- source rules
$src = (string) file_get_contents(SOPHOS_ROOT . '/src/Sync/Events.php');
check('cursor saved in the same transaction as the rows', preg_match("~Store::transaction\(.*'events_cursor' => \\\$saved~s", $src) === 1);
check('a failed run never moves events_at', str_contains($src, "if (\$pages > 0) {"));
check('a run that read nothing and failed writes no empty UPDATE (it would hide the real reason)', str_contains($src, 'if ($set !== []) {'));
$cron = (string) file_get_contents(SOPHOS_ROOT . '/src/Cron.php');
check('cron: event step only after a successful sync, its failure caught apart', preg_match("~continue;\s*\}\s*try \{\s*\\\$n = \(\\\$events \?\? \[Events::class, 'run'\]\)~", $cron) === 1);

done();
