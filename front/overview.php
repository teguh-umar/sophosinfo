<?php

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Sophosinfo\Kind;
use GlpiPlugin\Sophosinfo\Overview;
use GlpiPlugin\Sophosinfo\Report;
use GlpiPlugin\Sophosinfo\RightDefinition;

include('../../../inc/includes.php');

global $CFG_GLPI;

Session::checkRight(RightDefinition::VIEW, READ);

$figures  = Report::overview();
$licenses = Overview::licenseCards(Report::licenses(), time());
$alerts   = Report::alertCounts();
$packages = Report::packageCounts();
$platforms = Report::platformCounts();
$root     = $CFG_GLPI['root_doc'] . '/plugins/sophosinfo/front/';

Html::header(__('Sophos Info', 'sophosinfo'), '', \GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'overview');
\GlpiPlugin\Pgnsuite\Menu::renderSubNav('sophosinfo', 'overview');

TemplateRenderer::getInstance()->display('@sophosinfo/overview.html.twig', [
    'blocks' => array_map(static fn (string $k): array => [
        'kind'     => $k,
        'label'    => Kind::label($k),
        'fig'      => $figures[$k],
        'alerts'   => $alerts[$k],
        'packages' => $packages[$k],
        'platforms' => $platforms[$k],
        'platform_urls' => array_combine(array_keys(Report::PLATFORM), array_map(static fn (string $p): string => $root . 'endpoint.php?' . http_build_query(['kind' => $k, 'platform' => $p]), array_keys(Report::PLATFORM))),
        'package_urls' => array_combine(Report::PACKAGE, array_map(static fn (string $p): string => $root . 'endpoint.php?' . http_build_query(['kind' => $k, 'package' => $p]), Report::PACKAGE)),
        'licenses' => Overview::covering($licenses, $k),
        'list_url' => $root . 'endpoint.php?' . http_build_query(['kind' => $k]),
        'unlinked_url' => $root . 'endpoint.php?' . http_build_query(['kind' => $k, 'link' => 'unlinked']),
        'alerts_url'   => $root . 'alert.php?' . http_build_query(['kind' => $k]),
    ], [Kind::SERVER, Kind::WORKSTATION]),
    'licenses'    => $licenses,
    'platform_labels' => Report::PLATFORM + ['other' => __('Other', 'sophosinfo')],
    'scope'       => Report::scopeLabel(),
    'connections' => Report::connections(),
    'coverage_url' => $root . 'coverage.php',
]);
Html::footer();
