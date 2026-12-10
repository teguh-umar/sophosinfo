<?php

namespace GlpiPlugin\Sophosinfo\Antivirus;

/**
 * Pure plan for the core Antivirus rows (spec §9, D1, C9-C12).
 *
 * One "Sophos Central" row per Computer with at least one linked endpoint, written from the most
 * recently seen endpoint. The row is found by the id kept in the plugin's assets table, never by
 * name; a row that no longer exists, moved to another item, became dynamic or was trashed is
 * replaced (and counted as re-created). A Computer that has no linked endpoint any more loses the
 * plugin's own row. Rows the plugin did not create are never in the plan.
 */
final class AvPlan
{
    public const NAME = 'Sophos Central';

    /** Columns compared and written; anything else on the row is left alone. */
    public const FIELDS = ['name', 'manufacturers_id', 'antivirus_version', 'signature_version', 'is_active', 'is_uptodate', 'date_expiration', 'is_dynamic'];

    /**
     * @param list<array{computers_id: int|string, entities_id: int|string, connections_id: int|string, id: int|string, type: string, protection_version: string, is_protected: int|string, health_services: string, health_overall: string, last_seen_at: ?string, match_method: string}> $linked
     *        endpoints linked to an existing Computer (status linked / manual), with the Computer's entity
     * @param array<int, list<array{covers: string, end_at: ?string}>> $licenses connections_id => licences
     * @param array<int, array{id: int|string, itemantiviruses_id: int|string|null}> $assets items_id => assets row
     * @param array<int, array<string, mixed>> $avRows ItemAntivirus id => row (only ids from $assets)
     * @param list<int> $syncedConnections connections synchronised successfully in this run (0.3.1): an unchanged row
     *        whose endpoint comes from one of them is 'touched' (date_mod = now), so date_mod says "confirmed by Sophos
     *        at the last good sync". A row from a failed connection keeps its date_mod, so a stuck sync shows.
     * @return list<array<string, mixed>> actions: create | update | keep | delete
     */
    public static function plan(array $linked, array $licenses, array $assets, array $avRows, int $now, int $staleDays, int $manufacturerId, array $syncedConnections = []): array
    {
        $chosen = self::chooseEndpoints($linked);
        $actions = [];

        foreach ($chosen as $cid => $e) {
            $values = self::values($e, $licenses[(int) $e['connections_id']] ?? [], $now, $staleDays, $manufacturerId);
            $asset = [
                'entities_id'  => (int) $e['entities_id'],
                'endpoints_id' => (int) $e['id'],
                'health'       => (string) $e['health_overall'],
                'last_seen_at' => $e['last_seen_at'],
                'match_method' => (string) $e['match_method'],
                'values_hash'  => hash('sha256', json_encode($values)),
            ];
            $stored = $assets[$cid] ?? null;
            $avId = $stored !== null && $stored['itemantiviruses_id'] !== null ? (int) $stored['itemantiviruses_id'] : 0;
            $row = $avId > 0 ? ($avRows[$avId] ?? null) : null;

            if ($row === null || !self::owned($row, $cid)) {
                $actions[] = ['op' => 'create', 'items_id' => $cid, 'values' => $values, 'asset' => $asset,
                    'asset_id' => $stored === null ? null : (int) $stored['id'], 'recreated' => $avId > 0];
                continue;
            }
            $changes = self::changes($row, $values);
            $actions[] = $changes === []
                ? ['op' => 'keep', 'items_id' => $cid, 'av_id' => $avId, 'asset' => $asset, 'asset_id' => (int) $stored['id'],
                    'touch' => in_array((int) $e['connections_id'], array_map('intval', $syncedConnections), true)]
                : ['op' => 'update', 'items_id' => $cid, 'av_id' => $avId, 'changes' => $changes, 'asset' => $asset, 'asset_id' => (int) $stored['id']];
        }

        foreach ($assets as $cid => $stored) {
            if (isset($chosen[(int) $cid])) {
                continue;
            }
            $avId = $stored['itemantiviruses_id'] !== null ? (int) $stored['itemantiviruses_id'] : 0;
            $row = $avId > 0 ? ($avRows[$avId] ?? null) : null;
            $actions[] = ['op' => 'delete', 'items_id' => (int) $cid, 'asset_id' => (int) $stored['id'],
                // Only a row that is still the plugin's own is deleted; otherwise only the bookkeeping goes.
                'av_id' => ($row !== null && self::owned($row, (int) $cid)) ? $avId : null];
        }
        return $actions;
    }

    /**
     * C9: the most recently seen endpoint per Computer; never-seen sorts last; a tie goes to the
     * lowest row id so the choice is stable.
     *
     * @return array<int, array<string, mixed>> computers_id => endpoint
     */
    public static function chooseEndpoints(array $linked): array
    {
        $out = [];
        foreach ($linked as $e) {
            $cid = (int) $e['computers_id'];
            if ($cid <= 0) {
                continue;
            }
            $cur = $out[$cid] ?? null;
            if ($cur === null || self::newer($e, $cur)) {
                $out[$cid] = $e;
            }
        }
        ksort($out);
        return $out;
    }

    private static function newer(array $a, array $b): bool
    {
        $ta = (string) ($a['last_seen_at'] ?? '');
        $tb = (string) ($b['last_seen_at'] ?? '');
        if ($ta !== $tb) {
            return $ta > $tb; // 'Y-m-d H:i:s' sorts as text; '' (never seen) is lowest
        }
        return (int) $a['id'] < (int) $b['id'];
    }

    /**
     * @param list<array{covers: string, end_at: ?string}> $licenses of the endpoint's connection
     * @return array<string, mixed>
     */
    public static function values(array $e, array $licenses, int $now, int $staleDays, int $manufacturerId): array
    {
        $seen = ($e['last_seen_at'] ?? null) !== null ? strtotime((string) $e['last_seen_at']) : false;
        $fresh = $seen !== false && $seen >= $now - $staleDays * 86400;

        return [
            'name'              => self::NAME,
            'manufacturers_id'  => $manufacturerId,
            'antivirus_version' => (string) $e['protection_version'],
            'signature_version' => '',
            'is_active'         => (int) $e['is_protected'] === 1 ? 1 : 0,
            'is_uptodate'       => ($fresh && (string) $e['health_services'] === 'good') ? 1 : 0,
            'date_expiration'   => self::expiration(($e['type'] ?? '') === 'server' ? 'server' : 'workstation', $licenses),
            'is_dynamic'        => 0,
        ];
    }

    /**
     * C12: the end date of the licence covering this kind of endpoint. Several -> the latest.
     * A covering licence without an end date (perpetual, or past 2038) means no expiration: ''.
     * No covering licence: '' as well (nothing to say).
     *
     * @param list<array{covers: string, end_at: ?string}> $licenses
     */
    public static function expiration(string $kind, array $licenses): string
    {
        $best = '';
        foreach ($licenses as $l) {
            if (!in_array((string) $l['covers'], [$kind, 'both'], true)) {
                continue;
            }
            if ($l['end_at'] === null || $l['end_at'] === '') {
                return '';
            }
            if ((string) $l['end_at'] > $best) {
                $best = (string) $l['end_at'];
            }
        }
        return $best;
    }

    /** The remembered row is still the plugin's: same Computer, not dynamic, not trashed. */
    public static function owned(array $row, int $computerId): bool
    {
        return (string) ($row['itemtype'] ?? '') === 'Computer'
            && (int) ($row['items_id'] ?? 0) === $computerId
            && (int) ($row['is_dynamic'] ?? 0) === 0
            && (int) ($row['is_deleted'] ?? 0) === 0;
    }

    /**
     * Only real changes, so the Computer's history shows real changes only (spec §9).
     * NULL and '' are the same for the text and date columns.
     *
     * @return array<string, mixed>
     */
    public static function changes(array $row, array $values): array
    {
        $out = [];
        foreach (self::FIELDS as $f) {
            if ((string) ($row[$f] ?? '') !== (string) $values[$f]) {
                $out[$f] = $values[$f];
            }
        }
        return $out;
    }
}
