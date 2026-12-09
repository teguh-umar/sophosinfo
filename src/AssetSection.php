<?php

namespace GlpiPlugin\Sophosinfo;

use CommonDBTM;
use Glpi\DBAL\QueryExpression;
use Session;

/**
 * This plugin's section ("sophosinfo-endpoint", band 110-119) on the shared "ICT Tools" asset tab
 * (spec C14, §11 item 2). Registered in setup.php as 'GlpiPlugin\Sophosinfo\AssetSection::sections'.
 *
 * Shows the Sophos endpoint record(s) of one Computer and how each was linked; several endpoints are
 * all listed (C9: a re-imaged or cloned machine), the one the Antivirus row follows is marked. Then
 * the newest open alerts, "showing N of M", with a link out. No pager: this renders inside an AJAX tab.
 */
final class AssetSection
{
    public const ORDER = 110;
    public const ALERT_LIMIT = 5;

    /** @return list<array{key:string,title:string,icon:string,order:int,render:string}> */
    public static function sections(CommonDBTM $item): array
    {
        if (!$item instanceof \Computer || !Session::haveRight(RightDefinition::VIEW, READ)) {
            return [];
        }
        return [[
            'key'    => 'endpoint',
            'title'  => __('Sophos', 'sophosinfo'),
            'icon'   => 'ti ti-shield-check',
            'order'  => self::ORDER,
            'render' => 'GlpiPlugin\Sophosinfo\AssetSection::render',
        ]];
    }

    public static function render(CommonDBTM $item): void
    {
        global $DB, $CFG_GLPI;
        if (!$item instanceof \Computer || !Session::haveRight(RightDefinition::VIEW, READ)) {
            return;
        }
        $cid = (int) $item->getID();

        $endpoints = iterator_to_array($DB->request([
            'SELECT' => [
                'e.id', 'e.sophos_id', 'e.connections_id', 'e.hostname', 'e.type', 'e.is_server', 'e.os_name', 'e.os_version',
                'e.health_overall', 'e.health_threats', 'e.health_services', 'e.services_down', 'e.products', 'e.protection_version',
                'e.is_protected', 'e.agent_version', 'e.tamper_enabled', 'e.isolation', 'e.is_online', 'e.group_name', 'e.person_login',
                'e.is_cloned', 'e.last_seen_at', 'e.registered_at', 'e.ipv4', 'e.serial',
                'e.package_name', 'e.package_status', 'e.is_package_offered',
                'm.status', 'm.match_method', 'm.is_locked',
            ],
            'FROM'       => 'glpi_plugin_sophosinfo_matches AS m',
            'INNER JOIN' => ['glpi_plugin_sophosinfo_endpoints AS e' => ['ON' => ['e' => 'sophos_id', 'm' => 'sophos_id', [
                'AND' => ['e.connections_id' => new QueryExpression($DB->quoteName('m.connections_id'))],
            ]]]],
            'WHERE' => [
                'm.computers_id' => $cid,
                'm.status'       => ['linked', 'manual', 'proposed'],
                Report::restrict('e'),
            ],
            'ORDER' => ['e.last_seen_at DESC', 'e.id ASC'],
        ]), false);

        // 0.3.0-rc2: a Computer marked as unable to run Sophos says so, with its reason.
        $exceptionText = '';
        $x = $endpoints === [] ? Exceptions::get($cid) : null;
        if ($x !== null) {
            $exceptionText = sprintf(__('Marked as a coverage exception (it cannot run Sophos): %1$s - %2$s', 'sophosinfo'),
                Exceptions::reasonLabels()[(string) $x['reason']] ?? (string) $x['reason'], (string) $x['note']);
        }

        $asset = $DB->request(['FROM' => 'glpi_plugin_sophosinfo_assets', 'WHERE' => ['itemtype' => 'Computer', 'items_id' => $cid]])->current();

        $alerts = [];
        $alertTotal = 0;
        $ids = array_values(array_unique(array_map(static fn ($e) => (string) $e['sophos_id'], array_filter($endpoints, static fn ($e) => $e['status'] !== 'proposed'))));
        if ($ids !== []) {
            $where = ['endpoint_sophos_id' => $ids, Report::restrict('glpi_plugin_sophosinfo_alerts')];
            $alertTotal = (int) ($DB->request(['COUNT' => 'cpt', 'FROM' => 'glpi_plugin_sophosinfo_alerts', 'WHERE' => $where])->current()['cpt'] ?? 0);
            $alerts = iterator_to_array($DB->request([
                'FROM' => 'glpi_plugin_sophosinfo_alerts', 'WHERE' => $where, 'ORDER' => ['raised_at DESC', 'id DESC'], 'LIMIT' => self::ALERT_LIMIT,
            ]), false);
        }

        $events = [];
        if ($ids !== []) {
            $events = iterator_to_array($DB->request([
                'FROM'  => 'glpi_plugin_sophosinfo_events',
                'WHERE' => ['endpoint_sophos_id' => $ids, Report::restrict('glpi_plugin_sophosinfo_events')],
                'ORDER' => ['last_at DESC', 'id DESC'],
                'LIMIT' => \GlpiPlugin\Sophosinfo\Sync\EventFold::KEEP,
            ]), false);
        }

        // 0.3.0: findings of the Computer, each with its open ticket or a "Create ticket" button.
        $findingsHtml = '';
        if ($ids !== []) {
            $current = \GlpiPlugin\Sophosinfo\Tickets\TicketService::computerFindings($cid)[$cid] ?? null;
            $findingsHtml = \GlpiPlugin\Sophosinfo\Tickets\FindingView::block(
                $cid,
                $current['findings'] ?? [],
                \GlpiPlugin\Sophosinfo\Tickets\TicketService::openTickets([$cid]),
                \GlpiPlugin\Sophosinfo\Tickets\TicketService::canCreate(),
                $CFG_GLPI['root_doc'] . '/plugins/sophosinfo/front/ticket.form.php',
                $CFG_GLPI['root_doc'] . '/front/ticket.form.php?id=',
                Session::getNewCSRFToken()
            );
        }

        echo self::body($endpoints, $asset === null ? null : (int) $asset['endpoints_id'], $alerts, $alertTotal,
            $CFG_GLPI['root_doc'] . '/plugins/sophosinfo/front/alert.php?kind=all', Config::staleDays(), $events, $findingsHtml, $exceptionText);
    }

    /**
     * Pure HTML of the section; every value escaped.
     *
     * @param list<array<string, mixed>> $endpoints
     * @param list<array<string, mixed>> $alerts newest first, at most ALERT_LIMIT
     * @param list<array<string, mixed>> $events newest first: one row per event type, repeats merged
     * @param string $findingsHtml the Findings block (built by Tickets\FindingView, already escaped)
     * @param string $exceptionText plain text: why the Computer is a coverage exception (escaped here)
     */
    public static function body(array $endpoints, ?int $chosenEndpoint, array $alerts, int $alertTotal, string $alertsUrl, int $staleDays, array $events = [], string $findingsHtml = '', string $exceptionText = ''): string
    {
        $e = static fn ($s): string => htmlescape((string) $s);
        $yn = static fn ($v): string => $v === null ? '-' : ((int) $v === 1 ? __s('Yes') : __s('No'));
        $linked = array_values(array_filter($endpoints, static fn ($r) => $r['status'] !== 'proposed'));
        $proposed = array_values(array_filter($endpoints, static fn ($r) => $r['status'] === 'proposed'));

        if ($endpoints === [] && $exceptionText !== '') {
            return '<p class="text-muted">' . $e($exceptionText) . '</p>';
        }
        if ($endpoints === []) {
            return '<p class="text-muted">' . __s('No Sophos endpoint is linked to this Computer. See Sophos Info > Coverage.', 'sophosinfo') . '</p>';
        }

        $out = '';
        if (count($linked) > 1) {
            $out .= '<div class="alert alert-warning py-2">' . $e(sprintf(
                __('%d Sophos endpoints are linked to this Computer (a re-imaged or cloned machine?). The Antivirus row follows the most recently seen one.', 'sophosinfo'),
                count($linked)
            )) . '</div>';
        }

        foreach ($linked as $r) {
            $how = match ((string) $r['match_method']) {
                'hostname' => __('by hostname', 'sophosinfo'),
                'serial'   => __('by serial number', 'sophosinfo'),
                'mac'      => __('by MAC address', 'sophosinfo'),
                'ip'       => __('by IP address, accepted by a person', 'sophosinfo'),
                default    => __('by a person', 'sophosinfo'),
            };
            $kind = ((string) $r['type'] === 'server' || (int) $r['is_server'] === 1) ? __('Server', 'sophosinfo') : __('Workstation', 'sophosinfo');
            $stale = $r['last_seen_at'] === null || strtotime((string) $r['last_seen_at']) < time() - $staleDays * 86400;

            $out .= '<div class="card mb-2"><div class="card-body py-2">';
            $out .= '<div class="fw-bold">' . $e($r['hostname']) . ' <span class="text-muted fw-normal small">' . $e($kind) . ' &middot; ' . $e($how)
                . ((int) $r['is_locked'] === 1 ? ' &middot; ' . __s('locked', 'sophosinfo') : '')
                . ((int) $r['id'] === $chosenEndpoint && count($linked) > 1 ? ' &middot; ' . __s('the Antivirus row follows this one', 'sophosinfo') : '')
                . '</span></div>';
            $out .= '<table class="table table-sm mb-0"><tbody>';
            $row = static fn (string $label, string $html): string => '<tr><th class="w-25">' . htmlescape($label) . '</th><td>' . $html . '</td></tr>';
            $health = static fn ($v): string => '<span class="' . match ((string) $v) {
                'good' => 'text-success', 'suspicious' => 'text-warning', 'bad' => 'text-danger', default => 'text-muted',
            } . '">' . htmlescape((string) $v !== '' ? (string) $v : '-') . '</span>';
            $out .= $row(__('Health', 'sophosinfo'), $health($r['health_overall']) . ' <span class="text-muted small">(' . __s('threats', 'sophosinfo') . ' ' . $health($r['health_threats'])
                . ', ' . __s('services', 'sophosinfo') . ' ' . $health($r['health_services']) . ')</span>');
            if ((string) $r['services_down'] !== '') {
                $out .= $row(__('Services not running', 'sophosinfo'), $e($r['services_down']));
            }
            $out .= $row(__('Protection', 'sophosinfo'), ((int) $r['is_protected'] === 1 ? __s('installed', 'sophosinfo') : '<span class="text-danger">' . __s('not installed', 'sophosinfo') . '</span>')
                . ($r['protection_version'] !== '' ? ' &middot; ' . $e($r['protection_version']) : ''));
            $out .= $row(__('Protection package', 'sophosinfo'), self::package($r));
            $out .= $row(__('Products', 'sophosinfo'), '<span class="small">' . $e(str_replace([';', ':'], [', ', ' '], (string) $r['products'])) . '</span>');
            $out .= $row(__('Tamper protection', 'sophosinfo'), $yn($r['tamper_enabled']) . ' &middot; ' . __s('Isolation', 'sophosinfo') . ': ' . $e($r['isolation'] !== '' ? $r['isolation'] : '-')
                . ' &middot; ' . __s('Online', 'sophosinfo') . ': ' . $yn($r['is_online']));
            $out .= $row(__('Last seen', 'sophosinfo'), $e($r['last_seen_at'] ?? '-') . ($stale ? ' <span class="text-warning">(' . $e(sprintf(__('more than %d days ago', 'sophosinfo'), $staleDays)) . ')</span>' : ''));
            $out .= $row(__('Operating system'), $e(trim($r['os_name'] . ' ' . $r['os_version'])));
            $out .= $row(__('Sophos group', 'sophosinfo'), $e($r['group_name'] !== '' ? $r['group_name'] : '-') . ((string) $r['person_login'] !== '' ? ' &middot; ' . __s('user', 'sophosinfo') . ' ' . $e($r['person_login']) : ''));
            if ((int) $r['is_cloned'] === 1) {
                $out .= $row(__('Note', 'sophosinfo'), '<span class="text-warning">' . __s('Sophos flags this endpoint as cloned.', 'sophosinfo') . '</span>');
            }
            $out .= '</tbody></table></div></div>';
        }

        if ($proposed !== []) {
            $out .= '<p class="small text-muted">' . $e(sprintf(
                _n('%d more Sophos endpoint is only proposed for this Computer (same IP address); accept or reject it on Sophos Info > Coverage.',
                    '%d more Sophos endpoints are only proposed for this Computer (same IP address); accept or reject them on Sophos Info > Coverage.', count($proposed), 'sophosinfo'),
                count($proposed)
            )) . '</p>';
        }

        if ($linked !== []) {
            $out .= $findingsHtml;
            $out .= '<h5 class="mt-3">' . __s('Open alerts', 'sophosinfo') . '</h5>';
            if ($alertTotal === 0) {
                $out .= '<p class="text-muted">' . __s('No open alert.', 'sophosinfo') . '</p>';
            } else {
                $out .= '<p class="small text-muted">' . $e(sprintf(__('Showing %1$d of %2$d, newest first.', 'sophosinfo'), count($alerts), $alertTotal))
                    . ' <a href="' . $e($alertsUrl) . '">' . __s('All alerts', 'sophosinfo') . '</a></p>';
                $out .= '<table class="table table-sm"><tbody>';
                foreach ($alerts as $a) {
                    $out .= '<tr><td class="text-nowrap">' . $e($a['raised_at'] ?? '-') . '</td><td class="' . match ((string) $a['severity']) {
                        'high' => 'text-danger', 'medium' => 'text-warning', default => 'text-muted',
                    } . '">' . $e($a['severity']) . '</td><td>' . $e($a['category']) . '</td><td class="small">' . $e($a['description']) . '</td></tr>';
                }
                $out .= '</tbody></table>';
            }

            $out .= '<h5 class="mt-3">' . __s('Recent events', 'sophosinfo') . '</h5>';
            if ($events === []) {
                $out .= '<p class="text-muted">' . __s('No event read yet. Sophos keeps events for 24 hours; each synchronisation reads the new ones.', 'sophosinfo') . '</p>';
            } else {
                $out .= '<p class="small text-muted">' . __s('The newest event of each type, newest first; repeats of a type are counted.', 'sophosinfo') . '</p>';
                $out .= '<table class="table table-sm"><tbody>';
                foreach ($events as $ev) {
                    $n = (int) $ev['repeat_count'];
                    $label = (string) ($ev['name'] ?? '') !== '' ? (string) $ev['name'] : \GlpiPlugin\Sophosinfo\Sophos\EventMapper::shortType((string) $ev['type']);
                    $out .= '<tr><td class="text-nowrap">' . $e($ev['last_at'] ?? '-') . '</td><td class="' . match ((string) $ev['severity']) {
                        'high' => 'text-danger', 'medium' => 'text-warning', default => 'text-muted',
                    } . '">' . $e($ev['severity']) . '</td><td class="small">' . $e($label) . '</td><td class="text-nowrap small text-muted">'
                        . ($n > 1 ? $e(sprintf(__('%1$d times since %2$s', 'sophosinfo'), $n, (string) ($ev['first_at'] ?? '-'))) : '') . '</td></tr>';
                }
                $out .= '</tbody></table>';
            }
        }
        return $out;
    }

    /** The protection package cell (same reading as templates/_package.html.twig), escaped. */
    public static function package(array $r): string
    {
        $name = (string) ($r['package_name'] ?? '');
        $status = (string) ($r['package_status'] ?? '');
        $offered = $r['is_package_offered'] ?? null;
        if ($status === 'unassigned' || ($name === '' && $status !== '')) {
            return '<span class="text-danger">' . __s('none assigned', 'sophosinfo') . '</span>';
        }
        if ($name === '') {
            return '-';
        }
        return htmlescape($name)
            . ($status === 'upgradable' ? ' <span class="text-warning small">(' . __s('upgradable', 'sophosinfo') . ')</span>' : '')
            . ($offered !== null && (int) $offered === 0 ? ' <span class="text-warning small">(' . __s('no longer offered', 'sophosinfo') . ')</span>' : '');
    }
}
