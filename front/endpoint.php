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
    'groups'     => [
        ['label' => __('Platform:', 'sophosinfo'), 'items' => Report::filterButtons('platform', Report::PLATFORM, $f['platform'], $keep)],
        ['label' => __('Health:', 'sophosinfo'), 'items' => Report::filterButtons('health', array_combine(Report::HEALTH, Report::HEALTH), $f['health'], $keep)],
        ['label' => __('Link:', 'sophosinfo'), 'items' => Report::filterButtons('link', ['linked' => __('linked to a Computer', 'sophosinfo'), 'unlinked' => __('not linked', 'sophosinfo')], $f['link'], $keep)],
        ['label' => __('Last seen:', 'sophosinfo'), 'items' => Report::filterButtons('stale', ['1' => sprintf(__('not seen for %d days', 'sophosinfo'), Config::staleDays())], $f['stale'], $keep)],
        ['label' => __('Seen within:', 'sophosinfo'), 'items' => Report::filterButtons('seen', Report::seenLabels(), $f['seen'], $keep)],
        ['label' => __('Package:', 'sophosinfo'), 'items' => Report::filterButtons('package', ['unassigned' => __('none assigned', 'sophosinfo'), 'upgradable' => __('upgradable', 'sophosinfo'), 'retired' => __('no longer offered', 'sophosinfo')], $f['package'], $keep)],
    ],
    'clear_url'  => '?' . http_build_query(['kind' => $kind]),
]);
Html::footer();
