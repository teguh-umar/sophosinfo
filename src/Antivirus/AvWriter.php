<?php

namespace GlpiPlugin\Sophosinfo\Antivirus;

use GlpiPlugin\Sophosinfo\Config;
use GlpiPlugin\Sophosinfo\Matching\Matcher;

/**
 * Database side of the Antivirus rows. Reads every linked endpoint of every connection, plans with
 * AvPlan, and writes through ItemAntivirus add()/update()/delete() so core history and hooks run.
 * The plugin's assets table remembers each row's id (spec C10).
 */
final class AvWriter
{
    public const ASSETS = 'glpi_plugin_sophosinfo_assets';

    /**
     * Runs the whole pass. Never restricted to a session: the scope was applied when the links were made.
     *
     * @param list<int>|null $skipConnections connections whose links must not count (a connection being purged)
     * @param list<int> $syncedConnections connections synchronised successfully in this run: their unchanged rows get
     *        date_mod = now (0.3.1)
     * @return array{created: int, updated: int, kept: int, deleted: int, recreated: int, touched: int}
     */
    public static function run(?array $skipConnections = null, array $syncedConnections = []): array
    {
        global $DB;

        $linked = [];
        $where = [
            'm.status'       => [Matcher::LINKED, Matcher::MANUAL],
            'NOT'            => ['m.computers_id' => null],
            'c.is_deleted'   => 0,
            'c.is_template'  => 0,
        ];
        if ($skipConnections !== null && $skipConnections !== []) {
            $where[] = ['NOT' => ['e.connections_id' => $skipConnections]];
        }
        foreach ($DB->request([
            'SELECT' => [
                'm.computers_id', 'c.entities_id', 'e.connections_id', 'e.id', 'e.type', 'e.protection_version',
                'e.is_protected', 'e.health_services', 'e.health_overall', 'e.last_seen_at', 'm.match_method',
            ],
            'FROM'       => 'glpi_plugin_sophosinfo_endpoints AS e',
            'INNER JOIN' => [
                'glpi_plugin_sophosinfo_matches AS m' => ['ON' => ['m' => 'sophos_id', 'e' => 'sophos_id', [
                    'AND' => ['m.connections_id' => new \Glpi\DBAL\QueryExpression($DB->quoteName('e.connections_id'))],
                ]]],
                'glpi_computers AS c' => ['ON' => ['c' => 'id', 'm' => 'computers_id']],
            ],
            'WHERE' => $where,
        ]) as $row) {
            $linked[] = $row;
        }

        $licenses = [];
        foreach ($DB->request(['SELECT' => ['connections_id', 'covers', 'end_at'], 'FROM' => 'glpi_plugin_sophosinfo_licenses']) as $l) {
            $licenses[(int) $l['connections_id']][] = ['covers' => (string) $l['covers'], 'end_at' => $l['end_at']];
        }

        $assets = [];
        foreach ($DB->request(['FROM' => self::ASSETS, 'WHERE' => ['itemtype' => 'Computer']]) as $a) {
            $assets[(int) $a['items_id']] = $a;
        }
        $avRows = [];
        $ids = array_values(array_filter(array_map(static fn ($a) => (int) ($a['itemantiviruses_id'] ?? 0), $assets)));
        foreach (array_chunk($ids, 500) as $chunk) {
            foreach ($DB->request(['FROM' => 'glpi_itemantiviruses', 'WHERE' => ['id' => $chunk]]) as $r) {
                $avRows[(int) $r['id']] = $r;
            }
        }

        $cfg = Config::all();
        $actions = AvPlan::plan($linked, $licenses, $assets, $avRows, time(), Config::staleDays($cfg), self::manufacturer(Config::manufacturerId($cfg)), $syncedConnections);
        return self::apply($actions);
    }

    /**
     * Called when a connection is purged: the Antivirus rows of Computers that were linked only
     * through it are removed now, not at the next run.
     */
    public static function forgetConnection(int $connectionId): void
    {
        self::run([$connectionId]);
    }

    /**
     * @param list<array<string, mixed>> $actions
     * @return array{created: int, updated: int, kept: int, deleted: int, recreated: int, touched: int}
     */
    public static function apply(array $actions): array
    {
        global $DB;
        $n = ['created' => 0, 'updated' => 0, 'kept' => 0, 'deleted' => 0, 'recreated' => 0, 'touched' => 0];
        $now = date('Y-m-d H:i:s');
        $touch = [];

        foreach ($actions as $a) {
            $cid = (int) $a['items_id'];
            switch ($a['op']) {
                case 'create':
                    $av = new \ItemAntivirus();
                    $newId = $av->add(['itemtype' => 'Computer', 'items_id' => $cid] + $a['values']);
                    if ($newId === false || (int) $newId <= 0) {
                        break;
                    }
                    self::saveAsset($a['asset_id'], $cid, ['itemantiviruses_id' => (int) $newId] + $a['asset'], $now);
                    $n['created']++;
                    if ($a['recreated']) {
                        $n['recreated']++;
                    }
                    break;
                case 'update':
                    (new \ItemAntivirus())->update(['id' => (int) $a['av_id']] + $a['changes']);
                    self::saveAsset($a['asset_id'], $cid, $a['asset'], $now);
                    $n['updated']++;
                    break;
                case 'keep':
                    self::saveAsset($a['asset_id'], $cid, $a['asset'], $now);
                    $n['kept']++;
                    if (!empty($a['touch'])) {
                        $touch[] = (int) $a['av_id'];
                    }
                    break;
                case 'delete':
                    if ($a['av_id'] !== null) {
                        (new \ItemAntivirus())->delete(['id' => (int) $a['av_id']], true);
                    }
                    $DB->delete(self::ASSETS, ['id' => (int) $a['asset_id']]);
                    $n['deleted']++;
                    break;
            }
        }
        // 0.3.1: date_mod only, written directly: no field changed, so no history line and no hooks (the user's
        // decision: date_mod shows the last good sync that confirmed the row, for grcmanager's freshness rule).
        foreach (array_chunk($touch, 500) as $ids) {
            $DB->update('glpi_itemantiviruses', ['date_mod' => $now], ['id' => $ids]);
        }
        $n['touched'] = count($touch);
        return $n;
    }

    /** @param array<string, mixed> $fields */
    private static function saveAsset(?int $assetId, int $computerId, array $fields, string $now): void
    {
        global $DB;
        if ($assetId === null) {
            $DB->insert(self::ASSETS, ['itemtype' => 'Computer', 'items_id' => $computerId] + $fields + ['date_creation' => $now, 'date_mod' => $now]);
            return;
        }
        $DB->update(self::ASSETS, $fields + ['date_mod' => $now], ['id' => $assetId]);
    }

    /** The chosen Manufacturer, else an existing one named "Sophos", else none (spec §9). */
    private static function manufacturer(int $configured): int
    {
        global $DB;
        if ($configured > 0) {
            return $configured;
        }
        $row = $DB->request(['SELECT' => ['id'], 'FROM' => 'glpi_manufacturers', 'WHERE' => ['name' => 'Sophos'], 'LIMIT' => 1])->current();
        return $row !== null ? (int) $row['id'] : 0;
    }
}
