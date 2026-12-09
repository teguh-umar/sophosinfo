<?php

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Sophosinfo\Config;
use GlpiPlugin\Sophosinfo\Csv;
use GlpiPlugin\Sophosinfo\Exceptions;
use GlpiPlugin\Sophosinfo\Kind;
use GlpiPlugin\Sophosinfo\Report;
use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\Tickets\FindingPlan;
use GlpiPlugin\Sophosinfo\Tickets\TicketService;

include('../../../inc/includes.php');

global $CFG_GLPI;

Session::checkRight(RightDefinition::VIEW, READ);

// Fixed keys only: list, kind, platform, seen, finding, start, export.
const SOPHOS_COVERAGE_LISTS = ['nosophos', 'nocomputer', 'review', 'stale', 'contradicted', 'nopackage', 'package', 'findings', 'exceptions'];
$list  = in_array($_GET['list'] ?? '', SOPHOS_COVERAGE_LISTS, true) ? (string) $_GET['list'] : 'nosophos';
// (a) Computers without Sophos cannot use the Sophos type: no switch there (spec §11).
$split = !in_array($list, ['nosophos', 'exceptions'], true);   // 0.3.0-rc2: exceptions are Computers too
$kind  = $split ? Kind::from($_GET['kind'] ?? null, Kind::ALL) : Kind::ALL;
// 0.3.0: the findings list (one row per Computer and finding, with its ticket) filters by finding instead.
$isFindings = $list === 'findings';
$platform = $split && !$isFindings ? Report::platformKey($_GET['platform'] ?? null) : '';
$seen  = $split && !$isFindings ? Report::seenKey($_GET['seen'] ?? null) : '';
$finding = $isFindings && in_array($_GET['finding'] ?? '', FindingPlan::FINDINGS, true) ? (string) $_GET['finding'] : '';
$days  = Config::staleDays();
$cut   = Report::staleCut(time(), $days);
$start = max(0, (int) ($_GET['start'] ?? 0));
$keep  = ['list' => $list] + ($split ? ['kind' => $kind] : []) + ($platform !== '' ? ['platform' => $platform] : []) + ($seen !== '' ? ['seen' => $seen] : []) + ($finding !== '' ? ['finding' => $finding] : []);

$findingRows = static function (?int $limit, int $from) use ($kind, $finding): array {
    $all = TicketService::findingRows(Kind::ALL);
    $rows = array_values(array_filter($all, static fn (array $r): bool => ($kind === Kind::ALL || $r['kind'] === $kind) && ($finding === '' || $r['finding'] === $finding)));
    return ['rows' => array_slice($rows, $from, $limit), 'total' => count($rows), 'all' => count($all)];
};
$fetch = static fn (?int $limit, int $from) => match (true) {
    $list === 'nosophos' => Report::computersWithoutEndpoint($from, $limit),
    $isFindings          => $findingRows($limit, $from),
    $list === 'exceptions' => Exceptions::listRows($from, $limit),
    default              => Report::coverageList($list, $kind, $cut, $from, $limit, $platform, $seen),
};

if (isset($_GET['export'])) {
    $all = $fetch(null, 0);
    if ($list === 'nosophos') {
        Csv::send('sophosinfo-coverage-' . $list . '.csv', ['computer', 'serial', 'entity'],
            array_map(static fn (array $r): array => [$r['name'], $r['serial'], Dropdown::getDropdownName('glpi_entities', (int) $r['entities_id'])], $all['rows']));
    }
    if ($list === 'exceptions') {
        $labelsX = Exceptions::reasonLabels();
        Csv::send('sophosinfo-coverage-exceptions.csv', ['computer', 'serial', 'entity', 'reason', 'note', 'by', 'date'],
            array_map(static fn (array $r): array => [$r['name'], $r['serial'], Dropdown::getDropdownName('glpi_entities', (int) $r['entities_id']),
                $labelsX[$r['reason']] ?? $r['reason'], $r['note'], $r['users_id'] ? User::getFriendlyNameById((int) $r['users_id']) : '', $r['date_mod']], $all['rows']));
    }
    if ($isFindings) {
        $labelsF = FindingPlan::labels();
        Csv::send('sophosinfo-coverage-findings-' . $kind . '.csv', ['computer', 'kind', 'finding', 'hostname', 'health', 'last_seen', 'high_alerts', 'ticket'],
            array_map(static fn (array $r): array => [$r['name'], $r['kind'], $labelsF[$r['finding']], $r['endpoint']['hostname'] ?? '', $r['endpoint']['health_overall'] ?? '',
                $r['endpoint']['last_seen_at'] ?? '', $r['high'], $r['tickets_id'] > 0 ? $r['tickets_id'] : ''], $all['rows']));
    }
    Csv::send('sophosinfo-coverage-' . $list . '-' . $kind . '.csv', ['hostname', 'type', 'os', 'serial', 'ipv4', 'health', 'last_seen', 'package', 'package_status', 'package_offered', 'link_status', 'link_method', 'computer', 'candidates'],
        array_map(static fn (array $r): array => [$r['hostname'], $r['type'], $r['os_name'], $r['serial'], $r['ipv4'], $r['health_overall'], $r['last_seen_at'],
            $r['package_name'], $r['package_status'], $r['is_package_offered'] === null ? '' : ((int) $r['is_package_offered'] === 1 ? 'yes' : 'no'),
            $r['status'] ?? 'none', $r['match_method'] ?? '', $r['computer_name'] ?? '', $r['candidates'] ?? ''], $all['rows']));
}

$data  = $fetch(Report::PAGE_SIZE, $start);
$pager = Report::pager($start, $data['total']);
$url   = static fn (array $extra): string => '?' . http_build_query($extra + $keep);

// Candidate names for the review list, restricted to what the user may see.
$candidates = [];
foreach ($data['rows'] as $r) {
    foreach (explode(',', (string) ($r['candidates'] ?? '')) as $id) {
        if ((int) $id > 0) {
            $candidates[(int) $id] = true;
        }
    }
}

$labels = [
    'nosophos'     => __('Computers without Sophos', 'sophosinfo'),
    'nocomputer'   => __('Endpoints without a Computer', 'sophosinfo'),
    'review'       => __('Proposals and ambiguous', 'sophosinfo'),
    'stale'        => sprintf(__('Not seen for %d days', 'sophosinfo'), $days),
    'contradicted' => __('Locked links to check', 'sophosinfo'),
    'nopackage'    => __('No protection package', 'sophosinfo'),
    'package'      => __('Package to upgrade', 'sophosinfo'),
    'findings'     => __('Findings and tickets', 'sophosinfo'),
    'exceptions'   => __('Exceptions', 'sophosinfo'),
];
$users = [];
if ($list === 'exceptions') {
    foreach ($data['rows'] as $r) {
        if ((int) $r['users_id'] > 0) {
            $users[(int) $r['users_id']] = User::getFriendlyNameById((int) $r['users_id']);
        }
    }
}
$tabs = [];
foreach (SOPHOS_COVERAGE_LISTS as $l) {
    $tabs[] = ['label' => $labels[$l], 'url' => '?' . http_build_query(['list' => $l] + (!in_array($l, ['nosophos', 'exceptions'], true) && $split ? ['kind' => $kind] + ($l === 'findings' ? [] : ($platform !== '' ? ['platform' => $platform] : []) + ($seen !== '' ? ['seen' => $seen] : [])) : [])), 'active' => $l === $list];
}

Html::header(__('Sophos coverage', 'sophosinfo'), '', \GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'coverage');
\GlpiPlugin\Pgnsuite\Menu::renderSubNav('sophosinfo', 'coverage');

TemplateRenderer::getInstance()->display('@sophosinfo/coverage.html.twig', [
    'list'        => $list,
    'list_label'  => $labels[$list],
    'tabs'        => $tabs,
    'split'       => $split,
    'kind'        => $kind,
    'buttons'     => Kind::buttons($kind, $keep),
    'groups'      => $isFindings ? [
        ['label' => __('Finding:', 'sophosinfo'), 'items' => Report::filterButtons('finding', FindingPlan::labels(), $finding, $keep)],
    ] : [
        ['label' => __('Platform:', 'sophosinfo'), 'items' => Report::filterButtons('platform', Report::PLATFORM, $platform, $keep)],
        ['label' => __('Seen within:', 'sophosinfo'), 'items' => Report::filterButtons('seen', Report::seenLabels(), $seen, $keep)],
    ],
    'rows'        => $data['rows'],
    'total'       => $data['total'],
    'of'          => $data['all'],
    'pager'       => $pager,
    'prev_url'    => $pager['prev'] === null ? '' : $url(['start' => $pager['prev']]),
    'next_url'    => $pager['next'] === null ? '' : $url(['start' => $pager['next']]),
    'export_url'  => $url(['export' => 1]),
    'names'       => Report::computerNames(array_keys($candidates)),
    'can_decide'  => Session::haveRight(RightDefinition::CONFIG, UPDATE),
    'decision'    => $CFG_GLPI['root_doc'] . '/plugins/sophosinfo/front/decision.php',
    'computer_url' => $CFG_GLPI['root_doc'] . '/front/computer.form.php?id=',
    'scope'       => Report::scopeLabel(),
    'connections' => Report::connections(),
    'finding_labels' => FindingPlan::labels(),
    'can_ticket'  => $isFindings && TicketService::canCreate(),
    'ticket_action' => $CFG_GLPI['root_doc'] . '/plugins/sophosinfo/front/ticket.form.php',
    'ticket_url'  => $CFG_GLPI['root_doc'] . '/front/ticket.form.php?id=',
    'reason_labels' => Exceptions::reasonLabels(),
    'note_max'    => Exceptions::NOTE_MAX,
    'exception_action' => $CFG_GLPI['root_doc'] . '/plugins/sophosinfo/front/exception.php',
    'users'       => $users,
]);
Html::footer();
