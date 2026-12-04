<?php

namespace GlpiPlugin\Sophosinfo;

use CommonDBTM;
use GLPIKey;
use Html;
use Session;

/**
 * One Sophos Central tenant, owned by one entity (spec C1). The client secret lives in
 * `client_secret`, encrypted with GLPIKey and listed in secured_fields; no page renders it back.
 * Tenant id, id type and region host are written only from `whoami` (recordWhoami()).
 */
class Connection extends CommonDBTM
{
    public static $rightname = RightDefinition::CONFIG;

    public const TABLE          = 'glpi_plugin_sophosinfo_connections';
    public const ENTITIES_TABLE = 'glpi_plugin_sophosinfo_connections_entities';

    /** Tables holding one connection's cache and decisions, removed with it. */
    public const OWNED_TABLES = [
        'glpi_plugin_sophosinfo_endpoints',
        'glpi_plugin_sophosinfo_matches',
        'glpi_plugin_sophosinfo_alerts',
        'glpi_plugin_sophosinfo_licenses',
    ];

    public static function getTable($classname = null)
    {
        return self::TABLE;
    }

    /**
     * A purged connection takes its cache, decisions and added entities with it (githubrepos found 209
     * orphan rows without this). First, while its links still exist, the Antivirus rows of Computers
     * linked only through this connection are removed (AvWriter::forgetConnection skips its links).
     */
    public function cleanDBonPurge()
    {
        global $DB;
        $id = (int) ($this->fields['id'] ?? 0);
        if ($id <= 0) {
            return;
        }
        Antivirus\AvWriter::forgetConnection($id);
        foreach (self::OWNED_TABLES as $table) {
            $DB->delete($table, ['connections_id' => $id]);
        }
        $DB->delete(self::ENTITIES_TABLE, ['connections_id' => $id]);
    }

    public static function getTypeName($nb = 0)
    {
        return _n('Sophos Central connection', 'Sophos Central connections', $nb, 'sophosinfo');
    }

    public static function getIcon()
    {
        return 'ti ti-shield-check';
    }

    /** Instance method on purpose: CommonDBTM declares it non-static. */
    public function isEntityAssign()
    {
        return true;
    }

    public function maybeRecursive()
    {
        return true;
    }

    /** Core's getHeaderParameters() composes [title, '', ...these]. */
    public static function getSectorizedDetails(): array
    {
        return [\GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'connection'];
    }

    public function rawSearchOptions()
    {
        $t = self::getTable();
        $o = static fn (int $id, string $field, string $name, string $type) => ['id' => $id, 'table' => $t, 'field' => $field, 'name' => $name, 'datatype' => $type, 'massiveaction' => false];
        return [
            ['id' => 'common', 'name' => self::getTypeName(2)],
            $o(1, 'name', __('Name'), 'itemlink'),
            $o(2, 'region_host', __('Data region', 'sophosinfo'), 'string'),
            $o(3, 'last_sync_status', __('Last sync result', 'sophosinfo'), 'string'),
            $o(4, 'last_sync_end', __('Last sync', 'sophosinfo'), 'datetime'),
            $o(5, 'is_active', __('Active'), 'bool'),
            ['id' => 80, 'table' => 'glpi_entities', 'field' => 'completename', 'name' => \Entity::getTypeName(1), 'datatype' => 'dropdown', 'massiveaction' => false],
        ];
    }

    public static function canView(): bool
    {
        return (bool) Session::haveRight(RightDefinition::CONFIG, READ);
    }

    public static function canCreate(): bool
    {
        return (bool) Session::haveRight(RightDefinition::CONFIG, UPDATE);
    }

    public static function canUpdate(): bool
    {
        return (bool) Session::haveRight(RightDefinition::CONFIG, UPDATE);
    }

    public static function canPurge(): bool
    {
        return (bool) Session::haveRight(RightDefinition::CONFIG, UPDATE);
    }

    public function prepareInputForAdd($input)
    {
        return $this->refuse(ConnectionInput::errors($input, [])) ? false : ConnectionInput::prepare($input, []);
    }

    public function prepareInputForUpdate($input)
    {
        return $this->refuse(ConnectionInput::errors($input, $this->fields)) ? false : ConnectionInput::prepare($input, $this->fields);
    }

    /** Shows each error and returns true when there is at least one. */
    private function refuse(array $errors): bool
    {
        foreach ($errors as $e) {
            Session::addMessageAfterRedirect(htmlescape($e), false, ERROR);
        }
        return $errors !== [];
    }

    /** The only place a stored secret is decrypted. Never logged, never rendered. */
    public function secret(): string
    {
        $raw = (string) ($this->fields['client_secret'] ?? '');
        return $raw === '' ? '' : (string) ((new GLPIKey())->decrypt($raw) ?? '');
    }

    /** Written straight to the table: whoami facts are not a person's edit and need no history line. */
    public static function recordWhoami(int $id, string $tenant_id, string $id_type, string $region_host): void
    {
        global $DB;
        $DB->update(self::TABLE, [
            'tenant_id'   => $tenant_id,
            'id_type'     => $id_type,
            'region_host' => $region_host,
        ], ['id' => $id]);
    }

    /**
     * Sync bookkeeping. $end null marks a run as started; a failed run never touches the cache.
     *
     * @param array<string, int> $counts
     */
    public static function recordSync(int $id, string $status, string $reason, ?string $start, ?string $end, array $counts = []): void
    {
        global $DB;
        $set = ['last_sync_status' => $status, 'last_sync_reason' => $reason];
        if ($start !== null) {
            $set['last_sync_start'] = $start;
        }
        if ($end !== null) {
            $set['last_sync_end'] = $end;
        }
        if ($counts !== []) {
            $parts = [];
            foreach ($counts as $k => $v) {
                $parts[] = $k . '=' . (int) $v;
            }
            $set['last_counts'] = substr(implode(' ', $parts), 0, 255);
        }
        $DB->update(self::TABLE, $set, ['id' => $id]);
    }

    /**
     * The entities this connection covers. Never restricted to a session: cron uses it.
     *
     * @return list<int>
     */
    public function scopeEntities(): array
    {
        global $DB;
        $extra = [];
        foreach ($DB->request([
            'SELECT' => ['entities_id', 'is_recursive'],
            'FROM'   => self::ENTITIES_TABLE,
            'WHERE'  => ['connections_id' => (int) $this->getID()],
        ]) as $row) {
            $extra[] = $row;
        }
        return Scope::entities(
            ['entities_id' => (int) $this->fields['entities_id'], 'is_recursive' => (int) $this->fields['is_recursive']],
            $extra,
            static fn (int $id): array => array_map('intval', array_values(getSonsOf('glpi_entities', $id)))
        );
    }

    public function showForm($ID, array $options = [])
    {
        $ID = (int) $ID;
        if ($ID > 0) {
            if (!$this->can($ID, READ)) {
                return false;
            }
            $f = $this->fields;
        } else {
            if (!static::canCreate()) {
                return false;
            }
            $f = ['name' => '', 'entities_id' => (int) Session::getActiveEntity(), 'is_recursive' => 0, 'is_active' => 1,
                'client_id' => '', 'client_secret' => '', 'id_type' => '', 'region_host' => ''];
        }
        $canedit = $ID > 0 ? $this->can($ID, UPDATE) : true;
        $dis     = $canedit ? '' : ' disabled';
        $has     = (string) $f['client_secret'] !== '';

        echo "<div class='card'><div class='card-body'>";
        echo '<form method="post" action="' . htmlescape(static::getFormURL()) . '">';
        echo Html::hidden('id', ['value' => $ID]);

        echo '<div class="mb-2"><label class="form-label" for="sophosinfo-conn-name">' . __s('Name') . '</label>';
        echo '<input type="text" class="form-control" id="sophosinfo-conn-name" name="name" maxlength="255" value="' . htmlescape((string) $f['name']) . '"' . $dis . '></div>';

        echo '<div class="mb-2"><label class="form-label">' . __s('Owner entity', 'sophosinfo') . '</label>';
        \Entity::dropdown(['name' => 'entities_id', 'value' => (int) $f['entities_id'], 'entity' => -1, 'readonly' => !$canedit, 'rand' => 'sophosconn']);
        echo '</div>';

        echo '<div class="mb-2 form-check">';
        echo Html::hidden('is_recursive', ['value' => 0]);
        echo '<input type="checkbox" class="form-check-input" id="sophosinfo-conn-rec" name="is_recursive" value="1"' . ((int) $f['is_recursive'] === 1 ? ' checked' : '') . $dis . '>';
        echo '<label class="form-check-label" for="sophosinfo-conn-rec">' . __s('Child entities') . '</label></div>';

        echo '<div class="mb-2 form-check">';
        echo Html::hidden('is_active', ['value' => 0]);
        echo '<input type="checkbox" class="form-check-input" id="sophosinfo-conn-active" name="is_active" value="1"' . ((int) $f['is_active'] === 1 ? ' checked' : '') . $dis . '>';
        echo '<label class="form-check-label" for="sophosinfo-conn-active">' . __s('Active') . '</label></div>';

        echo '<div class="mb-2"><label class="form-label" for="sophosinfo-conn-client">' . __s('Client ID', 'sophosinfo') . '</label>';
        echo '<input type="text" class="form-control" id="sophosinfo-conn-client" name="client_id" maxlength="64" autocomplete="off" value="' . htmlescape((string) $f['client_id']) . '"' . $dis . '></div>';

        // The stored secret is never written into the page: no value attribute, only a placeholder.
        echo '<div class="mb-3"><label class="form-label" for="sophosinfo-conn-secret">' . __s('Client secret', 'sophosinfo') . '</label>';
        echo '<input type="password" autocomplete="new-password" class="form-control" id="sophosinfo-conn-secret" name="client_secret" placeholder="' . htmlescape($has ? __('Stored - leave blank to keep', 'sophosinfo') : __('Not set', 'sophosinfo')) . '"' . $dis . '></div>';

        if ($ID > 0) {
            echo '<p class="text-muted small mb-3">' . __s('Read from Sophos (whoami):', 'sophosinfo') . ' '
                . htmlescape((string) $f['id_type'] !== '' ? (string) $f['id_type'] : '-') . ' · '
                . htmlescape((string) $f['region_host'] !== '' ? (string) $f['region_host'] : __('not yet', 'sophosinfo')) . '</p>';
        }

        if ($canedit) {
            if ($ID > 0) {
                echo Html::submit(_sx('button', 'Save'), ['name' => 'update', 'class' => 'btn btn-primary me-2']);
                if (static::canPurge()) {
                    echo Html::submit(_sx('button', 'Delete permanently'), ['name' => 'purge', 'class' => 'btn btn-outline-danger', 'confirm' => __('Delete this connection, its cached endpoints and its link decisions?', 'sophosinfo')]);
                }
            } else {
                echo Html::submit(_sx('button', 'Add'), ['name' => 'add', 'class' => 'btn btn-primary']);
            }
        }
        Html::closeForm();
        echo '</div></div>';

        if ($ID > 0) {
            $this->showAddedEntities($ID, $canedit);
        }
        return true;
    }

    /** Entities this connection covers besides its own (hub §4 rule 3): list, add, remove. Ids only. */
    private function showAddedEntities(int $ID, bool $canedit): void
    {
        global $DB;
        echo "<div class='card mt-3'><div class='card-body'>";
        echo '<h4 class="h5">' . __s('Added entities', 'sophosinfo') . '</h4>';
        echo '<p class="form-text">' . __s('Computers in these entities are matched with this tenant\'s endpoints too, besides the owner entity (and its children when ticked above).', 'sophosinfo') . '</p>';
        $rows = iterator_to_array($DB->request(['FROM' => self::ENTITIES_TABLE, 'WHERE' => ['connections_id' => $ID]]), false);
        if ($rows === []) {
            echo '<p class="text-muted">' . __s('None.', 'sophosinfo') . '</p>';
        } else {
            echo '<table class="table table-sm"><tbody>';
            foreach ($rows as $r) {
                echo '<tr><td>' . htmlescape(\Dropdown::getDropdownName('glpi_entities', (int) $r['entities_id']))
                    . ((int) $r['is_recursive'] === 1 ? ' ' . __s('(and children)', 'sophosinfo') : '') . '</td><td class="text-end">';
                if ($canedit) {
                    echo '<form method="post" action="' . htmlescape(static::getFormURL()) . '" class="d-inline">'
                        . Html::hidden('id', ['value' => $ID]) . Html::hidden('row_id', ['value' => (int) $r['id']])
                        . Html::submit(_sx('button', 'Delete'), ['name' => 'remove_entity', 'class' => 'btn btn-sm btn-outline-danger']);
                    Html::closeForm();
                }
                echo '</td></tr>';
            }
            echo '</tbody></table>';
        }
        if ($canedit) {
            echo '<form method="post" action="' . htmlescape(static::getFormURL()) . '" class="d-flex gap-2 align-items-center">';
            echo Html::hidden('id', ['value' => $ID]);
            \Entity::dropdown(['name' => 'entities_id_add', 'value' => 0, 'entity' => -1, 'rand' => 'sophosaddent']);
            echo '<div class="form-check mb-0">' . Html::hidden('is_recursive_add', ['value' => 0])
                . '<input type="checkbox" class="form-check-input" id="sophosinfo-addent-rec" name="is_recursive_add" value="1">'
                . '<label class="form-check-label" for="sophosinfo-addent-rec">' . __s('Child entities') . '</label></div>';
            echo Html::submit(_sx('button', 'Add'), ['name' => 'add_entity', 'class' => 'btn btn-sm btn-outline-primary']);
            Html::closeForm();
        }
        echo '</div></div>';
    }
}
