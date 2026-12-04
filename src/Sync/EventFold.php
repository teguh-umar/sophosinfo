<?php

namespace GlpiPlugin\Sophosinfo\Sync;

/**
 * Pure part of the event step (user decision 2026-12-04: repeats merged). Per endpoint the plugin
 * keeps one row per event type: the newest occurrence (time, name, severity), how many were read
 * since the row was created, and when that was. Only the KEEP most recent types per endpoint stay.
 */
final class EventFold
{
    public const KEEP = 5;

    /**
     * Groups mapped events by endpoint and type.
     *
     * @param list<array{sophos_id: string, endpoint_sophos_id: string, type: string, name: string, severity: string, created_at: ?string}> $events
     * @return array<string, array{endpoint_sophos_id: string, type: string, n: int, first_at: ?string, last_at: ?string, name: string, severity: string, last_event_id: string}>
     */
    public static function group(array $events): array
    {
        $out = [];
        $seen = [];
        foreach ($events as $ev) {
            if (isset($seen[$ev['sophos_id']])) {
                continue; // the same event twice in one read is counted once
            }
            $seen[$ev['sophos_id']] = true;
            $key = self::key($ev['endpoint_sophos_id'], $ev['type']);
            $at = $ev['created_at'];
            if (!isset($out[$key])) {
                $out[$key] = [
                    'endpoint_sophos_id' => $ev['endpoint_sophos_id'], 'type' => $ev['type'], 'n' => 0,
                    'first_at' => $at, 'last_at' => $at, 'name' => $ev['name'], 'severity' => $ev['severity'], 'last_event_id' => $ev['sophos_id'],
                ];
            }
            $g = &$out[$key];
            $g['n']++;
            if ($at !== null && ($g['first_at'] === null || $at < $g['first_at'])) {
                $g['first_at'] = $at;
            }
            if ($at !== null && ($g['last_at'] === null || $at >= $g['last_at'])) {
                $g['last_at'] = $at;
                $g['name'] = $ev['name'];
                $g['severity'] = $ev['severity'];
                $g['last_event_id'] = $ev['sophos_id'];
            }
            unset($g);
        }
        return $out;
    }

    public static function key(string $endpoint, string $type): string
    {
        return $endpoint . '|' . $type;
    }

    /**
     * Inserts and updates against the stored rows. Groups whose endpoint is not in $entityOf (not
     * cached for this connection) are skipped and counted.
     *
     * @param array<string, array<string, mixed>> $groups from group()
     * @param array<string, array<string, mixed>> $stored key() => stored row (id, repeat_count, first_at, last_at)
     * @param array<string, int> $entityOf endpoint sophos id => entities_id
     * @return array{insert: list<array<string, mixed>>, update: array<int, array<string, mixed>>, skipped: int}
     */
    public static function plan(array $groups, array $stored, array $entityOf): array
    {
        $plan = ['insert' => [], 'update' => [], 'skipped' => 0];
        foreach ($groups as $key => $g) {
            if (!isset($entityOf[$g['endpoint_sophos_id']])) {
                $plan['skipped'] += $g['n'];
                continue;
            }
            $old = $stored[$key] ?? null;
            if ($old === null) {
                $plan['insert'][] = [
                    'entities_id'        => (int) $entityOf[$g['endpoint_sophos_id']],
                    'endpoint_sophos_id' => $g['endpoint_sophos_id'],
                    'type'               => $g['type'],
                    'name'               => $g['name'],
                    'severity'           => $g['severity'],
                    'repeat_count'       => $g['n'],
                    'first_at'           => $g['first_at'],
                    'last_at'            => $g['last_at'],
                    'last_event_id'      => $g['last_event_id'],
                ];
                continue;
            }
            $set = ['repeat_count' => (int) $old['repeat_count'] + $g['n'], 'entities_id' => (int) $entityOf[$g['endpoint_sophos_id']]];
            $oldLast = $old['last_at'] === null ? null : (string) $old['last_at'];
            if ($g['last_at'] !== null && ($oldLast === null || $g['last_at'] >= $oldLast)) {
                $set += ['last_at' => $g['last_at'], 'name' => $g['name'], 'severity' => $g['severity'], 'last_event_id' => $g['last_event_id']];
            }
            $plan['update'][(int) $old['id']] = $set;
        }
        return $plan;
    }

    /**
     * Rows to delete so each endpoint keeps its KEEP most recent types (newest last_at first; a
     * row without a time counts as oldest; ties keep the higher id).
     *
     * @param list<array{id: int|string, endpoint_sophos_id: string, last_at: ?string}> $rows
     * @return list<int>
     */
    public static function prune(array $rows, int $keep = self::KEEP): array
    {
        $by = [];
        foreach ($rows as $r) {
            $by[(string) $r['endpoint_sophos_id']][] = $r;
        }
        $drop = [];
        foreach ($by as $list) {
            usort($list, static fn ($a, $b): int => [(string) ($b['last_at'] ?? ''), (int) $b['id']] <=> [(string) ($a['last_at'] ?? ''), (int) $a['id']]);
            foreach (array_slice($list, $keep) as $r) {
                $drop[] = (int) $r['id'];
            }
        }
        sort($drop);
        return $drop;
    }
}
