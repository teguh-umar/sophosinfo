<?php

use GlpiPlugin\Sophosinfo\AssetSection;

require __DIR__ . '/bootstrap.php';
load_src('AssetSection');

$ep = static fn (array $o) => $o + [
    'id' => 1, 'sophos_id' => 'e1', 'connections_id' => 1, 'hostname' => 'PC-001', 'type' => 'computer', 'is_server' => 0,
    'os_name' => 'Windows 11 Pro', 'os_version' => '10.0.22631', 'health_overall' => 'good', 'health_threats' => 'good', 'health_services' => 'good',
    'services_down' => '', 'products' => 'coreAgent:2024.3:installed;interceptX:2024.3:installed', 'protection_version' => '2024.3', 'is_protected' => 1,
    'agent_version' => '2024.3', 'tamper_enabled' => 1, 'isolation' => 'notIsolated', 'is_online' => 1, 'group_name' => 'Laptops', 'person_login' => 'EXAMPLE\\user1',
    'is_cloned' => 0, 'last_seen_at' => date('Y-m-d H:i:s', time() - 3600), 'registered_at' => null, 'ipv4' => '192.0.2.5', 'serial' => 'X1',
    'status' => 'linked', 'match_method' => 'hostname', 'is_locked' => 0,
    'package_name' => 'XDR', 'package_status' => 'assigned', 'is_package_offered' => 1,
];

// ---- protection package cell (rc3)
check('package: name only when assigned and offered', AssetSection::package(['package_name' => 'XDR', 'package_status' => 'assigned', 'is_package_offered' => 1]) === 'XDR');
check('package: upgradable flagged', str_contains(AssetSection::package(['package_name' => 'XDR Sensor', 'package_status' => 'upgradable', 'is_package_offered' => 1]), 'upgradable'));
check('package: no longer offered flagged', str_contains(AssetSection::package(['package_name' => 'Endpoint', 'package_status' => 'assigned', 'is_package_offered' => 0]), 'no longer offered'));
check('package: unassigned in red', str_contains(AssetSection::package(['package_name' => '', 'package_status' => 'unassigned', 'is_package_offered' => null]), 'text-danger'));
check('package: not read yet is a dash', AssetSection::package(['package_name' => '', 'package_status' => '', 'is_package_offered' => null]) === '-');
check('package: escaped', !str_contains(AssetSection::package(['package_name' => '<b>x</b>', 'package_status' => 'assigned']), '<b>'));

check('section order 110 in the 110-119 band', AssetSection::ORDER === 110);
check('nothing linked: a pointer to Coverage', str_contains(AssetSection::body([], null, [], 0, '/x', 7), 'Coverage'));

$html = AssetSection::body([$ep([])], 1, [], 0, '/alerts', 7);
check('one endpoint: hostname, how linked, protection', str_contains($html, 'PC-001') && str_contains($html, 'by hostname') && str_contains($html, '2024.3'));
check('one endpoint: protection package row', str_contains($html, 'Protection package') && str_contains($html, '<td>XDR</td>'));
check('one endpoint: no several-endpoints warning', !str_contains($html, 'alert-warning'));
check('no alert: says so', str_contains($html, 'No open alert'));

$html = AssetSection::body([$ep(['hostname' => '<b>x</b>', 'group_name' => '"><script>'])], 1, [], 0, '/alerts', 7);
check('every value escaped', !str_contains($html, '<b>x</b>') && !str_contains($html, '<script>'));

$two = [$ep(['id' => 2, 'sophos_id' => 'e2']), $ep(['id' => 1, 'last_seen_at' => '2026-01-01 00:00:00', 'is_cloned' => 1])];
$html = AssetSection::body($two, 2, [], 0, '/alerts', 7);
check('several endpoints: warned, chosen one marked (C9)', str_contains($html, '2 Sophos endpoints') && str_contains($html, 'the Antivirus row follows this one'));
check('old last seen flagged, cloned flagged', str_contains($html, 'more than 7 days ago') && str_contains($html, 'cloned'));

$html = AssetSection::body([$ep([]), $ep(['id' => 9, 'status' => 'proposed', 'match_method' => 'ip'])], 1, [], 0, '/alerts', 7);
check('a proposal is not shown as a link, only mentioned', substr_count($html, 'card mb-2') === 1 && str_contains($html, 'only proposed'));

$alerts = [['raised_at' => '2026-12-03 10:00:00', 'severity' => 'high', 'category' => 'malware', 'description' => 'Threat <i>found</i>']];
$html = AssetSection::body([$ep([])], 1, $alerts, 12, '/alerts?kind=all', 7);
check('alerts: "showing N of M" and a link out, no pager', str_contains($html, 'Showing 1 of 12') && str_contains($html, 'href="/alerts?kind=all"') && !str_contains($html, 'start='));
check('alert text escaped', !str_contains($html, '<i>found</i>'));

// ---- recent events (rc4)
load_src('Sophos/Shape', 'Sophos/EndpointMapper', 'Sophos/EventMapper');
$events = [
    ['last_at' => '2026-12-04 09:31:00', 'first_at' => '2026-12-03 15:33:00', 'severity' => 'low', 'type' => 'Event::Endpoint::CoreUnauthorizedActionDetected', 'name' => 'Blocked <i>x</i>', 'repeat_count' => 1685],
    ['last_at' => '2026-12-04 08:10:00', 'first_at' => '2026-12-04 08:10:00', 'severity' => 'high', 'type' => 'Event::Endpoint::ServiceNotRunning', 'name' => '', 'repeat_count' => 1],
];
$html = AssetSection::body([$ep([])], 1, [], 0, '/alerts', 7, $events);
check('events: heading, repeat count with first time', str_contains($html, 'Recent events') && str_contains($html, '1685 times since 2026-12-03 15:33:00'));
check('events: a single occurrence shows no count', !str_contains($html, '1 times'));
check('events: no name falls back to the short type', str_contains($html, 'ServiceNotRunning'));
check('events: name escaped', !str_contains($html, '<i>x</i>'));
check('events: none read yet says so', str_contains(AssetSection::body([$ep([])], 1, [], 0, '/alerts', 7), 'No event read yet'));

$src = (string) file_get_contents(SOPHOS_ROOT . '/src/AssetSection.php');
check('events read entity-restricted and limited', str_contains($src, "Report::restrict('glpi_plugin_sophosinfo_events')") && str_contains($src, 'EventFold::KEEP'));
check('section only on Computer, with the view right', str_contains($src, '!$item instanceof \Computer || !Session::haveRight(RightDefinition::VIEW, READ)'));
check('section reads are entity-restricted', str_contains($src, "Report::restrict('e')") && str_contains($src, "Report::restrict('glpi_plugin_sophosinfo_alerts')"));
check('section key and render callback', str_contains($src, "'key'    => 'endpoint'") && str_contains($src, "'GlpiPlugin\\Sophosinfo\\AssetSection::render'"));

done();
