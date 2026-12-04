<?php

namespace GlpiPlugin\Sophosinfo\Sync;

/**
 * Database side of the cache: reads one connection's stored rows and applies CacheDiff plans.
 * Everything a sync writes goes through apply() inside one transaction (Cron), so a run either
 * lands whole or leaves the cache as it was (hub §4: a failed pull never destroys the cache).
 */
final class Store
{
    public const ENDPOINTS = 'glpi_plugin_sophosinfo_endpoints';
    public const MATCHES   = 'glpi_plugin_sophosinfo_matches';
    public const ALERTS    = 'glpi_plugin_sophosinfo_alerts';
    public const LICENSES  = 'glpi_plugin_sophosinfo_licenses';

    /**
     * sophos_id => full stored row, for one connection (raw JSON included: CacheDiff compares it, so
     * a row whose source payload changed is updated even when no derived column did).
     *
     * @return array<string, array<string, mixed>>
     */
    public static function existing(string $table, int $connectionId): array
    {
        global $DB;
        $out = [];
        foreach ($DB->request(['FROM' => $table, 'WHERE' => ['connections_id' => $connectionId]]) as $row) {
            $out[(string) $row['sophos_id']] = $row;
        }
        return $out;
    }

    /**
     * Applies one plan. date_creation / date_mod are set here, so the plan stays pure.
     *
     * @param array{insert: list<array<string, mixed>>, update: array<int, array<string, mixed>>, delete: list<int>} $plan
     */
    public static function apply(string $table, int $connectionId, array $plan, string $now): void
    {
        global $DB;
        if ($plan['delete'] !== []) {
            foreach (array_chunk($plan['delete'], 500) as $ids) {
                $DB->delete($table, ['id' => $ids, 'connections_id' => $connectionId]);
            }
        }
        foreach ($plan['update'] as $id => $changes) {
            $DB->update($table, $changes + ['date_mod' => $now], ['id' => (int) $id, 'connections_id' => $connectionId]);
        }
        foreach ($plan['insert'] as $row) {
            $DB->insert($table, ['connections_id' => $connectionId] + $row + ['date_creation' => $now, 'date_mod' => $now]);
        }
    }

    /**
     * Runs $fn in one transaction; any exception rolls everything back and is re-thrown.
     *
     * @template T
     * @param callable(): T $fn
     * @return T
     */
    public static function transaction(callable $fn): mixed
    {
        global $DB;
        $DB->beginTransaction();
        try {
            $result = $fn();
            $DB->commit();
            return $result;
        } catch (\Throwable $e) {
            $DB->rollBack();
            throw $e;
        }
    }
}
