<?php

namespace GlpiPlugin\Sophosinfo\Sync;

use GlpiPlugin\Sophosinfo\Matching\Matcher;

/**
 * Pure: runs the matcher over one connection's freshly pulled endpoints and stamps entities
 * (spec §8, hub §4 rule 3).
 *
 * - A match row is linked to a Computer -> the Computer's entity; anything else -> the connection's.
 * - An endpoint row takes its match row's entity; an alert takes its endpoint's, else the connection's.
 * - Decisions survive (C8): a locked row of an endpoint Sophos no longer lists is kept as it is;
 *   an unlocked one goes with its endpoint.
 */
final class MatchService
{
    /**
     * @param list<array<string, mixed>> $endpoints mapped endpoint rows (EndpointMapper::map)
     * @param array<string, array<string, mixed>> $existing sophos_id => stored matches row
     * @param array{index: array, entities: array<int, int>} $computers ComputerIndex::fromRows/load result
     * @param list<string> $extraSerials
     * @return array{endpoints: list<array<string, mixed>>, matches: list<array<string, mixed>>, entity_of: array<string, int>}
     */
    public static function plan(array $endpoints, array $existing, array $computers, int $connectionEntity, bool $ipProposals, array $extraSerials = []): array
    {
        $outEndpoints = [];
        $matches = [];
        $entityOf = [];
        $seen = [];

        foreach ($endpoints as $e) {
            $sid = (string) $e['sophos_id'];
            if (isset($seen[$sid])) {
                continue;
            }
            $seen[$sid] = true;

            $stored = $existing[$sid] ?? null;
            $r = Matcher::match($e, $stored === null ? null : [
                'computers_id' => $stored['computers_id'] === null ? null : (int) $stored['computers_id'],
                'match_method' => (string) $stored['match_method'],
                'status'       => (string) $stored['status'],
                'is_locked'    => (int) $stored['is_locked'],
            ], $computers['index'], $ipProposals, $extraSerials);

            $entity = self::entityFor($r['computers_id'], $r['status'], $computers['entities'], $connectionEntity);
            $entityOf[$sid] = $entity;

            $matches[] = [
                'sophos_id'       => $sid,
                'entities_id'     => $entity,
                'computers_id'    => $r['computers_id'],
                'match_method'    => $r['match_method'],
                'status'          => $r['status'],
                'candidates'      => self::candidates($r['candidates']),
                'is_locked'       => $r['is_locked'],
                'is_contradicted' => $r['contradicts'] ? 1 : 0,
            ];
            $outEndpoints[] = ['entities_id' => $entity] + $e;
        }

        // Locked decisions of endpoints Sophos no longer lists: carried unchanged so the diff keeps them.
        foreach ($existing as $sid => $stored) {
            if (!isset($seen[(string) $sid]) && (int) $stored['is_locked'] === 1) {
                $matches[] = array_intersect_key($stored, array_flip([
                    'sophos_id', 'entities_id', 'computers_id', 'match_method', 'status', 'candidates', 'is_locked', 'is_contradicted',
                ])) + ['sophos_id' => (string) $sid];
            }
        }

        return ['endpoints' => $outEndpoints, 'matches' => $matches, 'entity_of' => $entityOf];
    }

    /**
     * Linked rows (automatic or a person's link) take the Computer's entity, when that Computer is
     * still in scope; proposals, ambiguous and unmatched rows stay with the connection.
     *
     * @param array<int, int> $computerEntities
     */
    public static function entityFor(?int $computerId, string $status, array $computerEntities, int $connectionEntity): int
    {
        if ($computerId !== null && in_array($status, [Matcher::LINKED, Matcher::MANUAL], true) && isset($computerEntities[$computerId])) {
            return $computerEntities[$computerId];
        }
        return $connectionEntity;
    }

    /**
     * Alerts take their endpoint's entity, or the connection's (tenant-level alerts).
     *
     * @param list<array<string, mixed>> $alerts mapped alert rows
     * @param array<string, int> $entityOf
     * @return list<array<string, mixed>>
     */
    public static function stampAlerts(array $alerts, array $entityOf, int $connectionEntity): array
    {
        $out = [];
        foreach ($alerts as $a) {
            $out[] = ['entities_id' => $entityOf[(string) ($a['endpoint_sophos_id'] ?? '')] ?? $connectionEntity] + $a;
        }
        return $out;
    }

    /**
     * Licences belong to the connection's entity.
     *
     * @param list<array<string, mixed>> $licenses
     * @return list<array<string, mixed>>
     */
    public static function stampLicenses(array $licenses, int $connectionEntity): array
    {
        return array_map(static fn (array $l): array => ['entities_id' => $connectionEntity] + $l, $licenses);
    }

    /** Keeps an admin's licence coverage choice (C12) over the name-derived default. */
    public static function preserveCovers(array $stored, array $row): array
    {
        if ((int) ($stored['is_covers_locked'] ?? 0) === 1) {
            $row['covers'] = (string) $stored['covers'];
        }
        return $row;
    }

    /** @param list<int> $ids */
    private static function candidates(array $ids): string
    {
        $out = '';
        foreach ($ids as $id) {
            $next = $out === '' ? (string) $id : $out . ',' . $id;
            if (strlen($next) > 255) {
                break;
            }
            $out = $next;
        }
        return $out;
    }
}
