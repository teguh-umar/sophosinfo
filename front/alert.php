<?php

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Sophosinfo\Csv;
use GlpiPlugin\Sophosinfo\Kind;
use GlpiPlugin\Sophosinfo\Report;
use GlpiPlugin\Sophosinfo\RightDefinition;

include('../../../inc/includes.php');

global $CFG_GLPI;

Session::checkRight(RightDefinition::VIEW, READ);

// Display only (D3). Fixed keys only: kind, severity, sort, dir, start, export. Default: All, newest first.
$kind  = Kind::from($_GET['kind'] ?? null, Kind::ALL);
$get   = $_GET + ['sort' => 'raised', 'dir' => 'desc'];
$f     = Report::filters($get, array_keys(Report::ALERT_SORT), 'raised');
$start = max(0, (int) ($_GET['start'] ?? 0));
$keep  = ['kind' => $kind] + array_filter(['severity' => $f['severity']]) + ['sort' => $f['sort'], 'dir' => $f['dir']];

if (isset($_GET['export'])) {
    $all = Report::alerts($kind, $f, 0, null);
    Csv::send('sophosinfo-alerts-' . $kind . '.csv', ['raised_at', 'severity', 'category', 'type', 'product', 'endpoint', 'endpoint_type', 'computer', 'description'],
        array_map(static fn (array $r): array => [$r['raised_at'], $r['severity'], $r['category'], $r['type'], $r['product'], $r['endpoint_name'],
            $r['endpoint_type'], $r['computer_name'] ?? '', $r['description']], $all['rows']));
}

$list  = Report::alerts($kind, $f, $start);
$pager = Report::pager($start, $list['total']);
$url   = static fn (array $extra): string => '?' . http_build_query($extra + $keep);
$sortUrls = [];
foreach (array_keys(Report::ALERT_SORT) as $s) {
    $sortUrls[$s] = $url(['sort' => $s, 'dir' => $f['sort'] === $s && $f['dir'] === 'desc' ? 'asc' : 'desc']);
}

Html::header(__('Sophos alerts', 'sophosinfo'), '', \GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'alert');
\GlpiPlugin\Pgnsuite\Menu::renderSubNav('sophosinfo', 'alert');

TemplateRenderer::getInstance()->display('@sophosinfo/alerts.html.twig', [
    'kind'        => $kind,
    'kind_label'  => Kind::label($kind),
    'buttons'     => Kind::buttons($kind, $keep),
    'filter'      => $f,
    'rows'        => $list['rows'],
    'total'       => $list['total'],
    'of'          => $list['all'],
    'pager'       => $pager,
    'prev_url'    => $pager['prev'] === null ? '' : $url(['start' => $pager['prev']]),
    'next_url'    => $pager['next'] === null ? '' : $url(['start' => $pager['next']]),
    'export_url'  => $url(['export' => 1]),
    'sort_urls'   => $sortUrls,
    'severity_urls' => array_combine(Report::SEVERITY, array_map(static fn ($s) => '?' . http_build_query(['severity' => $s] + $keep), Report::SEVERITY)),
    'clear_url'   => '?' . http_build_query(['kind' => $kind]),
    'scope'       => Report::scopeLabel(),
    'connections' => Report::connections(),
    'computer_url' => $CFG_GLPI['root_doc'] . '/front/computer.form.php?id=',
]);
Html::footer();
