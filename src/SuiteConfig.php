<?php

namespace GlpiPlugin\Sophosinfo;

use GlpiPlugin\Sophosinfo\Sophos\LicenseMapper;
use Html;
use Session;

/**
 * This plugin's section on the shared "ICT Tools" tab (Setup > ICT Tools > Sophos Info), order 95.
 * Registered in setup.php as 'GlpiPlugin\Sophosinfo\SuiteConfig::section'.
 *
 * Four blocks, each its own form carrying the marker that brings the user back here: settings,
 * connections (list, test, edit, add), licence coverage (C12), synchronisation. The client secret is
 * written once and shown only as "stored / not set".
 */
final class SuiteConfig
{
    public const ORDER = 95;
    public const MARKER = '_from_pgnsuite';
    public const RESULT_KEY = 'plugin_sophosinfo_test_result';

    private const CONNECTION_FORM = '/plugins/sophosinfo/front/connection.form.php';
    private const ACTION = '/plugins/sophosinfo/front/config.form.php';

    /** The host page enforces only core `config` READ, so this plugin's own right is checked here. */
    public static function section(): ?array
    {
        if (!Session::haveRight(RightDefinition::CONFIG, READ)) {
            return null;
        }
        return [
            'title'  => __('Sophos Info', 'sophosinfo'),
            'icon'   => 'ti ti-shield-check',
            'order'  => self::ORDER,
            'render' => 'GlpiPlugin\Sophosinfo\SuiteConfig::render',
        ];
    }

    /** Where the controller goes after a POST: back to the suite tab only when it came from there. */
    public static function returnTarget(array $post): string
    {
        return ($post[self::MARKER] ?? '') !== '' ? 'tab' : 'back';
    }

    /** @param bool $fromSuite false on the standalone page, which must not redirect to the tab */
    public static function render(bool $fromSuite = true): void
    {
        $can = Session::haveRight(RightDefinition::CONFIG, UPDATE);
        $dis = $can ? '' : ' disabled';
        $cfg = Config::all();
        $e = static fn ($s): string => htmlescape((string) $s);
        $open = static fn (string $action): string => '<form method="post" action="' . htmlescape(Html::getPrefixedUrl($action)) . '">'
            . ($fromSuite ? Html::hidden(self::MARKER, ['value' => 1]) : '');

        self::showTestResult();

        // ---- 1. settings
        echo $open(self::ACTION);
        echo '<div class="card"><div class="card-body">';
        echo '<h4 class="h5">' . __s('Settings', 'sophosinfo') . '</h4>';

        echo '<div class="mb-3" style="max-width:32rem"><label class="form-label" for="sophosinfo-cfg-stale">' . __s('Days before an endpoint counts as not seen', 'sophosinfo') . '</label>';
        echo '<input type="number" min="' . Config::STALE_MIN . '" max="' . Config::STALE_MAX . '" class="form-control" id="sophosinfo-cfg-stale" name="stale_days" value="' . $e($cfg['stale_days']) . '"' . $dis . '>';
        echo '<div class="form-text">' . __s('An endpoint not seen for longer is listed on Coverage, and its Antivirus row is marked not up to date.', 'sophosinfo') . '</div></div>';

        echo '<div class="mb-3 form-check" style="max-width:32rem">';
        echo '<input type="hidden" name="ip_proposals" value="0">';
        echo '<input type="checkbox" class="form-check-input" id="sophosinfo-cfg-ip" name="ip_proposals" value="1"' . (Config::ipProposals($cfg) ? ' checked' : '') . $dis . '>';
        echo '<label class="form-check-label" for="sophosinfo-cfg-ip">' . __s('Propose links found by IP address only', 'sophosinfo') . '</label>';
        echo '<div class="form-text">' . __s('An IP address alone is never linked automatically: it is proposed, and a person accepts or rejects it.', 'sophosinfo') . '</div></div>';

        echo '<div class="mb-3" style="max-width:32rem"><label class="form-label" for="sophosinfo-cfg-serials">' . __s('More placeholder serial numbers to ignore', 'sophosinfo') . '</label>';
        echo '<textarea class="form-control" rows="3" id="sophosinfo-cfg-serials" name="placeholder_serials"' . $dis . '>' . $e($cfg['placeholder_serials']) . '</textarea>';
        echo '<div class="form-text">' . __s('One per line. Common ones such as "To be filled by O.E.M." are always ignored.', 'sophosinfo') . '</div></div>';

        echo '<div class="mb-3" style="max-width:32rem"><label class="form-label">' . __s('Manufacturer of the Antivirus row', 'sophosinfo') . '</label>';
        \Manufacturer::dropdown(['name' => 'manufacturers_id', 'value' => Config::manufacturerId($cfg), 'entity' => -1, 'rand' => 'sophosmanu', 'readonly' => !$can,
            'emptylabel' => __('Automatic: a Manufacturer named "Sophos", if any', 'sophosinfo')]);
        echo '</div>';

        // 0.3.0: template of the tickets a person creates from a finding (Coverage > Findings and tickets, Computer tab).
        echo '<div class="mb-3" style="max-width:32rem"><label class="form-label">' . __s('Ticket template for findings', 'sophosinfo') . '</label>';
        \TicketTemplate::dropdown(['name' => 'tickets_template', 'value' => Config::ticketTemplate($cfg), 'entity' => -1, 'rand' => 'sophostt', 'readonly' => !$can,
            'emptylabel' => __('None (the entity default applies)', 'sophosinfo')]);
        echo '<div class="form-text">' . __s('Its predefined fields (category, technicians, group, ...) are applied to the ticket. A mandatory field must be predefined, otherwise the ticket is refused.', 'sophosinfo') . '</div></div>';

        if ($can) {
            echo Html::submit(_sx('button', 'Save'), ['name' => 'update', 'class' => 'btn btn-primary']);
        }
        echo '</div></div>';
        Html::closeForm();

        // ---- 2. connections
        echo '<div class="card mt-3"><div class="card-body">';
        echo '<h4 class="h5">' . __s('Sophos Central connections', 'sophosinfo') . '</h4>';
        echo '<p class="form-text">' . __s('One connection per Sophos Central tenant, owned by one entity. Create an API credential in Sophos Central (Global Settings > API Credentials Management, role "Service Principal Read Only") and enter its client ID and secret.', 'sophosinfo') . '</p>';
        $connections = Report::connections();
        if ($connections === []) {
            echo '<p>' . __s('No Sophos connection exists yet.', 'sophosinfo') . '</p>';
        } else {
            echo '<div class="table-responsive"><table class="table table-sm align-middle"><thead><tr><th>' . __s('Name') . '</th><th>' . __s('Owner entity', 'sophosinfo')
                . '</th><th>' . __s('Data region', 'sophosinfo') . '</th><th>' . __s('Last synchronisation', 'sophosinfo') . '</th><th></th></tr></thead><tbody>';
            foreach ($connections as $c) {
                $status = match ((string) $c['last_sync_status']) {
                    'ok'      => '<span class="text-success">' . __s('OK', 'sophosinfo') . '</span>',
                    'failed'  => '<span class="text-danger">' . __s('Failed', 'sophosinfo') . '</span>',
                    'running' => __s('Running', 'sophosinfo'),
                    default   => __s('Never', 'sophosinfo'),
                };
                echo '<tr><td><a href="' . $e(Html::getPrefixedUrl(self::CONNECTION_FORM . '?id=' . (int) $c['id'])) . '">' . $e($c['name']) . '</a>'
                    . ((int) $c['is_active'] === 1 ? '' : ' <span class="text-muted">(' . __s('inactive', 'sophosinfo') . ')</span>') . '</td>'
                    . '<td>' . $e(\Dropdown::getDropdownName('glpi_entities', (int) $c['entities_id'])) . ((int) $c['is_recursive'] === 1 ? ' ' . __s('(and children)', 'sophosinfo') : '') . '</td>'
                    . '<td>' . $e($c['region_host'] !== '' ? $c['region_host'] : '-') . '</td>'
                    . '<td>' . $status . ($c['last_sync_end'] ? ' &middot; ' . $e($c['last_sync_end']) : '')
                    . ($c['last_counts'] !== '' ? '<br><span class="small text-muted">' . $e($c['last_counts']) . '</span>' : '')
                    . ((string) $c['last_sync_status'] === 'failed' && (string) $c['last_sync_reason'] !== '' ? '<br><span class="small text-danger">' . $e($c['last_sync_reason']) . '</span>' : '')
                    . (($c['events_at'] ?? null) ? '<br><span class="small text-muted">' . $e(sprintf(__('Events read %s', 'sophosinfo'), (string) $c['events_at'])) . '</span>' : '')
                    . ((string) ($c['events_reason'] ?? '') !== '' ? '<br><span class="small text-warning">' . $e(sprintf(__('Events: %s', 'sophosinfo'), (string) $c['events_reason'])) . '</span>' : '')
                    . '</td><td class="text-end text-nowrap">';
                echo '<a class="btn btn-sm btn-outline-secondary me-1" href="' . $e(Html::getPrefixedUrl(self::CONNECTION_FORM . '?id=' . (int) $c['id'])) . '">' . _sx('button', 'Edit') . '</a>';
                if ($can) {
                    echo $open(self::ACTION) . '<span class="d-inline">' . Html::hidden('connection_id', ['value' => (int) $c['id']])
                        . Html::submit(__('Test connection', 'sophosinfo'), ['name' => 'test', 'class' => 'btn btn-sm btn-outline-secondary']) . '</span>';
                    Html::closeForm();
                }
                echo '</td></tr>';
            }
            echo '</tbody></table></div>';
        }
        if ($can) {
            echo '<hr><h5 class="h6">' . __s('Add a connection', 'sophosinfo') . '</h5>';
            echo $open(self::CONNECTION_FORM);
            echo '<div class="row g-2 align-items-end">';
            echo '<div class="col-md-3"><label class="form-label" for="sophosinfo-add-name">' . __s('Name') . '</label><input type="text" class="form-control" id="sophosinfo-add-name" name="name" maxlength="255" required></div>';
            echo '<div class="col-md-3"><label class="form-label">' . __s('Owner entity', 'sophosinfo') . '</label>';
            \Entity::dropdown(['name' => 'entities_id', 'value' => (int) Session::getActiveEntity(), 'entity' => -1, 'rand' => 'sophosadd']);
            echo '</div>';
            echo '<div class="col-md-3"><label class="form-label" for="sophosinfo-add-client">' . __s('Client ID', 'sophosinfo') . '</label><input type="text" class="form-control" id="sophosinfo-add-client" name="client_id" maxlength="64" autocomplete="off" required></div>';
            echo '<div class="col-md-3"><label class="form-label" for="sophosinfo-add-secret">' . __s('Client secret', 'sophosinfo') . '</label><input type="password" autocomplete="new-password" class="form-control" id="sophosinfo-add-secret" name="client_secret" required></div>';
            echo '</div>';
            echo '<div class="form-text mb-2">' . __s('The tenant and its data region are read from Sophos (whoami); no address is typed. Child entities and added entities are set on the connection page.', 'sophosinfo') . '</div>';
            echo Html::submit(_sx('button', 'Add'), ['name' => 'add', 'class' => 'btn btn-primary']);
            Html::closeForm();
        }
        echo '</div></div>';

        // ---- 3. licence coverage (C12)
        $licenses = Report::licenses();
        echo '<div class="card mt-3"><div class="card-body">';
        echo '<h4 class="h5">' . __s('Licence coverage', 'sophosinfo') . '</h4>';
        echo '<p class="form-text">' . __s('Which licence covers workstations and which covers servers decides the expiration date written on each Antivirus row. The default comes from the product name ("Server"); a choice made here is kept by every synchronisation.', 'sophosinfo') . '</p>';
        if ($licenses === []) {
            echo '<p class="text-muted">' . __s('No licence in the active entities. Licences belong to the entity that owns their connection: switch to that entity to see them.', 'sophosinfo') . '</p>';
        } else {
            echo $open(self::ACTION);
            echo '<table class="table table-sm align-middle"><thead><tr><th>' . __s('Product', 'sophosinfo') . '</th><th>' . __s('Ends', 'sophosinfo') . '</th><th>' . __s('Covers', 'sophosinfo') . '</th></tr></thead><tbody>';
            $labels = ['auto' => __('Default from the name', 'sophosinfo'), 'workstation' => __('Workstations', 'sophosinfo'), 'server' => __('Servers', 'sophosinfo'),
                'both' => __('Both', 'sophosinfo'), 'none' => __('Neither', 'sophosinfo')];
            foreach ($licenses as $l) {
                $current = (int) $l['is_covers_locked'] === 1 ? (string) $l['covers'] : 'auto';
                echo '<tr><td>' . $e($l['product_name'] !== '' ? $l['product_name'] : $l['product_code']) . ' <span class="text-muted small">' . $e($l['type']) . '</span></td>'
                    . '<td>' . $e($l['end_at'] !== null ? substr((string) $l['end_at'], 0, 10) : '-') . '</td><td>'
                    . '<select class="form-select form-select-sm" name="covers[' . (int) $l['id'] . ']"' . $dis . '>';
                foreach ($labels as $k => $label) {
                    $text = $k === 'auto' ? sprintf('%s (%s)', $label, LicenseMapper::defaultCovers((string) $l['product_name'] . ' ' . $l['product_code'])) : $label;
                    echo '<option value="' . $e($k) . '"' . ($k === $current ? ' selected' : '') . '>' . $e($text) . '</option>';
                }
                echo '</select></td></tr>';
            }
            echo '</tbody></table>';
            if ($can) {
                echo Html::submit(_sx('button', 'Save'), ['name' => 'save_covers', 'class' => 'btn btn-primary']);
            }
            Html::closeForm();
        }
        echo '</div></div>';

        // ---- 4. synchronisation
        $last = (string) (\Config::getConfigurationValues(Config::CONTEXT, [Config::LAST_AV_COUNTS])[Config::LAST_AV_COUNTS] ?? '');
        echo '<div class="card mt-3"><div class="card-body">';
        echo '<h4 class="h5">' . __s('Synchronisation', 'sophosinfo') . '</h4>';
        echo '<p>' . __s('Sophos is read hourly by the Sync automatic action. Sync now only queues it: it runs at the next automatic-actions tick, not in this page.', 'sophosinfo') . '</p>';
        if ($last !== '') {
            echo '<p class="small text-muted">' . $e(sprintf(__('Last Antivirus pass: %s', 'sophosinfo'), $last)) . '</p>';
        }
        if ($can) {
            echo $open(self::ACTION) . Html::submit(__('Sync now', 'sophosinfo'), ['name' => 'sync_now', 'class' => 'btn btn-outline-secondary']);
            Html::closeForm();
        }
        echo '</div></div>';
    }

    /**
     * Pure: the licence coverage choices to store, from a posted covers[id] map. 'auto' releases the
     * choice (the default from the name returns at the next sync); unknown ids and values are dropped.
     *
     * @param array<mixed> $posted
     * @param list<int> $allowedIds licences the user may change
     * @return array<int, array{covers?: string, is_covers_locked: int}>
     */
    public static function coverChoices(array $posted, array $allowedIds): array
    {
        $out = [];
        foreach ($posted as $id => $value) {
            $id = (int) $id;
            if (!in_array($id, $allowedIds, true) || !is_string($value)) {
                continue;
            }
            if ($value === 'auto') {
                $out[$id] = ['is_covers_locked' => 0];
            } elseif (in_array($value, LicenseMapper::COVERS, true)) {
                $out[$id] = ['covers' => $value, 'is_covers_locked' => 1];
            }
        }
        return $out;
    }

    /** One-shot result of the last Test connection click. */
    private static function showTestResult(): void
    {
        $r = $_SESSION[self::RESULT_KEY] ?? null;
        unset($_SESSION[self::RESULT_KEY]);
        if (!is_array($r)) {
            return;
        }
        echo '<div class="alert ' . (!empty($r['ok']) ? 'alert-success' : 'alert-danger') . '" role="alert">'
            . htmlescape((string) ($r['message'] ?? '')) . '</div>';
    }
}
