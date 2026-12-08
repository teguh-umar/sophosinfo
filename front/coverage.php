<?php

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Sophosinfo\Config;
use GlpiPlugin\Sophosinfo\Csv;
use GlpiPlugin\Sophosinfo\Kind;
use GlpiPlugin\Sophosinfo\Report;
use GlpiPlugin\Sophosinfo\RightDefinition;

include('../../../inc/includes.php');

global $CFG_GLPI;

Session::checkRight(RightDefinition::VIEW, READ);

// Fixed keys only: list, kind, platform, seen, start, export.
const SOPHOS_COVERAGE_LISTS = ['nosophos', 'nocomputer', 'review', 'stale', 'contradicted', 'nopackage', 'package'];
$list  = in_array($_GET['list'] ?? '', SOPHOS_COVERAGE_LISTS, true) ? (string) $_GET['list'] : 'nosophos';
// (a) Computers without Sophos cannot use the Sophos type: no switch there (spec §11).
$split = $list !== 'nosophos';
$kind  = $split ? Kind::from($_GET['kind'] ?? null, Kind::ALL) : Kind::ALL;
$platform = $split ? Report::platformKey($_GET['platform'] ?? null) : '';
$seen  = $split ? Report::seenKey($_GET['seen'] ?? null) : '';
$days  = Config::staleDays();
$cut   = Report::staleCut(time(), $days);
$start = max(0, (int) ($_GET['start'] ?? 0));
$keep  = ['list' => $list] + ($split ? ['kind' => $kind] : []) + ($platform !== '' ? ['platform' => $platform] : []) + ($seen !== '' ? ['seen' => $seen] : []);

$fetch = static fn (?int $limit, int $from) => $list === 'nosophos'
    ? Report::computersWithoutEndpoint($from, $limit)
    : Report::coverageList($list, $kind, $cut, $from, $limit, $platform, $seen);

if (isset($_GET['export'])) {
    $all = $fetch(null, 0);
    if ($list === 'nosophos') {
        Csv::send('sophosinfo-coverage-' . $list . '.csv', ['computer', 'serial', 'entity'],
            array_map(static fn (array $r): array => [$r['name'], $r['serial'], Dropdown::getDropdownName('glpi_entities', (int) $r['entities_id'])], $all['rows']));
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
];
$tabs = [];
foreach (SOPHOS_COVERAGE_LISTS as $l) {
    $tabs[] = ['label' => $labels[$l], 'url' => '?' . http_build_query(['list' => $l] + ($l !== 'nosophos' && $split ? ['kind' => $kind] + ($platform !== '' ? ['platform' => $platform] : []) + ($seen !== '' ? ['seen' => $seen] : []) : [])), 'active' => $l === $list];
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
    'platform'    => $platform,
    'platforms'   => Report::PLATFORM,
    'platform_urls' => array_combine(array_keys(Report::PLATFORM), array_map(static fn ($p) => '?' . http_build_query(['platform' => $p] + array_diff_key($keep, ['platform' => 1])), array_keys(Report::PLATFORM))),
    'platform_clear' => '?' . http_build_query(array_diff_key($keep, ['platform' => 1])),
    'seen'        => $seen,
    'seen_urls'   => array_combine(Report::SEEN, array_map(static fn ($d) => '?' . http_build_query(['seen' => $d] + array_diff_key($keep, ['seen' => 1])), Report::SEEN)),
    'seen_clear'  => '?' . http_build_query(array_diff_key($keep, ['seen' => 1])),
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
]);
Html::footer();
