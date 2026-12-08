<?php

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Sophosinfo\Config;
use GlpiPlugin\Sophosinfo\Csv;
use GlpiPlugin\Sophosinfo\Kind;
use GlpiPlugin\Sophosinfo\Report;
use GlpiPlugin\Sophosinfo\RightDefinition;

include('../../../inc/includes.php');

// GLPI 11 includes front files from inside a function: globals are not in scope without this.
global $CFG_GLPI;

Session::checkRight(RightDefinition::VIEW, READ);

// Fixed keys only in the URL (WAF-safe): kind, health, link, stale, seen, package, platform, sort, dir, start, export.
$kind  = Kind::from($_GET['kind'] ?? null);
$f     = Report::filters($_GET, array_keys(Report::ENDPOINT_SORT), 'hostname');
$cut   = Report::staleCut(time(), Config::staleDays());
$start = max(0, (int) ($_GET['start'] ?? 0));
$keep  = ['kind' => $kind] + array_filter(['health' => $f['health'], 'link' => $f['link'], 'stale' => $f['stale'], 'seen' => $f['seen'], 'package' => $f['package'], 'platform' => $f['platform']])
    + ($f['sort'] !== 'hostname' || $f['dir'] !== 'asc' ? ['sort' => $f['sort'], 'dir' => $f['dir']] : []);

if (isset($_GET['export'])) {
    $all = Report::endpoints($kind, $f, $cut, 0, null);
    $rows = array_map(static fn (array $r): array => [
        $r['hostname'], $r['type'], $r['os_platform'], $r['os_name'], $r['health_overall'], $r['health_threats'], $r['health_services'], $r['services_down'],
        $r['tamper_enabled'] === null ? '' : ((int) $r['tamper_enabled'] === 1 ? 'yes' : 'no'), $r['isolation'],
        $r['is_online'] === null ? '' : ((int) $r['is_online'] === 1 ? 'yes' : 'no'), $r['last_seen_at'], $r['group_name'], $r['person_login'],
        $r['protection_version'], $r['package_name'], $r['package_status'], $r['is_package_offered'] === null ? '' : ((int) $r['is_package_offered'] === 1 ? 'yes' : 'no'), $r['computer_name'] ?? '', $r['match_method'] ?? '', $r['status'] ?? '',
    ], $all['rows']);
    Csv::send('sophosinfo-endpoints-' . $kind . '.csv', [
        'hostname', 'type', 'platform', 'os', 'health', 'threats', 'services', 'services_not_running', 'tamper_protection', 'isolation', 'online',
        'last_seen', 'group', 'user_login', 'protection_version', 'package', 'package_status', 'package_offered', 'computer', 'link_method', 'link_status',
    ], $rows);
}

$list  = Report::endpoints($kind, $f, $cut, $start);
$pager = Report::pager($start, $list['total']);
$url   = static fn (array $extra): string => '?' . http_build_query($extra + $keep);

$sortUrls = [];
foreach (array_keys(Report::ENDPOINT_SORT) as $s) {
    $dir = $f['sort'] === $s && $f['dir'] === 'asc' ? 'desc' : 'asc';
    $sortUrls[$s] = '?' . http_build_query(['sort' => $s, 'dir' => $dir] + array_diff_key($keep, ['sort' => 1, 'dir' => 1]));
}

Html::header(__('Sophos endpoints', 'sophosinfo'), '', \GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'endpoint');
\GlpiPlugin\Pgnsuite\Menu::renderSubNav('sophosinfo', 'endpoint');

TemplateRenderer::getInstance()->display('@sophosinfo/endpoints.html.twig', [
    'kind'       => $kind,
    'kind_label' => Kind::label($kind),
    'buttons'    => Kind::buttons($kind, $keep),
    'filter'     => $f,
    'rows'       => $list['rows'],
    'total'      => $list['total'],
    'of'         => Report::endpointTotal($kind),
    'pager'      => $pager,
    'prev_url'   => $pager['prev'] === null ? '' : $url(['start' => $pager['prev']]),
    'next_url'   => $pager['next'] === null ? '' : $url(['start' => $pager['next']]),
    'export_url' => $url(['export' => 1]),
    'sort_urls'  => $sortUrls,
    'scope'      => Report::scopeLabel(),
    'connections' => Report::connections(),
    'stale_days' => Config::staleDays(),
    'platforms'  => Report::PLATFORM,
    'computer_url' => $CFG_GLPI['root_doc'] . '/front/computer.form.php?id=',
    'filter_urls' => [
        'health' => array_combine(Report::HEALTH, array_map(static fn ($h) => '?' . http_build_query(['health' => $h] + array_diff_key($keep, ['health' => 1])), Report::HEALTH)),
        'link'   => array_combine(Report::LINK, array_map(static fn ($l) => '?' . http_build_query(['link' => $l] + array_diff_key($keep, ['link' => 1])), Report::LINK)),
        'stale'  => '?' . http_build_query(['stale' => '1'] + $keep),
        'seen'   => array_combine(Report::SEEN, array_map(static fn ($d) => '?' . http_build_query(['seen' => $d] + array_diff_key($keep, ['seen' => 1])), Report::SEEN)),
        'platform' => array_combine(array_keys(Report::PLATFORM), array_map(static fn ($p) => '?' . http_build_query(['platform' => $p] + array_diff_key($keep, ['platform' => 1, 'start' => 1])), array_keys(Report::PLATFORM))),
        'package' => array_combine(Report::PACKAGE, array_map(static fn ($p) => '?' . http_build_query(['package' => $p] + array_diff_key($keep, ['package' => 1])), Report::PACKAGE)),
        'clear'  => '?' . http_build_query(['kind' => $kind]),
    ],
]);
Html::footer();
