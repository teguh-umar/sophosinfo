<?php

namespace GlpiPlugin\Sophosinfo\Matching;

/**
 * Pure correlation of one Sophos endpoint with the Computers of its connection's scope (spec §8).
 *
 * 0. A locked row wins and is never changed; it is flagged when the data now contradicts it.
 * 1. Hostname, 2. serial, 3. MAC: one Computer -> linked (automatic).
 * 4. IP: one Computer -> proposed only (C7), when proposals are on.
 * 5. Two or more Computers at a step -> ambiguous, later steps not tried.
 * 6. Nothing -> none.
 *
 * The index holds only candidates already in scope (non-deleted, non-template Computers).
 */
final class Matcher
{
    public const LINKED    = 'linked';
    public const PROPOSED  = 'proposed';
    public const AMBIGUOUS = 'ambiguous';
    public const REJECTED  = 'rejected';
    public const NONE      = 'none';
    /** A person's choice: link by hand, or "deliberately not mapped" (computers_id NULL). */
    public const MANUAL    = 'manual';

    public const METHODS = ['hostname', 'serial', 'mac', 'ip', 'manual', 'none'];

    /**
     * @param array{hostname?: string, serial?: string, macs?: string, ipv4?: string} $endpoint a row of the endpoints table
     * @param array{computers_id: int|null, match_method: string, status: string, is_locked: int|string}|null $existing its matches row
     * @param array{name: array<string, list<int>>, serial: array<string, list<int>>, mac: array<string, list<int>>, ip: array<string, list<int>>} $index
     * @param list<string> $extraSerials admin's placeholder serials
     * @return array{computers_id: int|null, match_method: string, status: string, candidates: list<int>, is_locked: int, contradicts: bool}
     */
    public static function match(array $endpoint, ?array $existing, array $index, bool $ipProposals = true, array $extraSerials = []): array
    {
        $fresh = self::automatic($endpoint, $index, $ipProposals, $extraSerials);

        if ($existing !== null && (int) $existing['is_locked'] === 1) {
            $cid = $existing['computers_id'] === null ? null : (int) $existing['computers_id'];
            return [
                'computers_id' => $cid,
                'match_method' => (string) $existing['match_method'],
                'status'       => (string) $existing['status'],
                'candidates'   => $fresh['candidates'],
                'is_locked'    => 1,
                'contradicts'  => self::contradicts($cid, $fresh),
            ];
        }
        return $fresh + ['is_locked' => 0, 'contradicts' => false];
    }

    /**
     * A lock to a Computer is contradicted when the automatic chain now finds a different Computer,
     * or nothing at all. An ambiguous result that still names the locked Computer is not a contradiction.
     * "Deliberately not mapped" (NULL) and rejected rows are a person's choice and are never flagged.
     */
    private static function contradicts(?int $locked, array $fresh): bool
    {
        if ($locked === null) {
            return false;
        }
        return match ($fresh['status']) {
            self::NONE      => true,
            self::AMBIGUOUS => !in_array($locked, $fresh['candidates'], true),
            default         => $fresh['computers_id'] !== $locked,
        };
    }

    /**
     * @return array{computers_id: int|null, match_method: string, status: string, candidates: list<int>}
     */
    private static function automatic(array $e, array $index, bool $ipProposals, array $extraSerials): array
    {
        $steps = [
            'hostname' => self::hits([Normalize::hostname((string) ($e['hostname'] ?? ''))], $index['name'] ?? []),
            'serial'   => self::hits([Normalize::serial((string) ($e['serial'] ?? ''), $extraSerials)], $index['serial'] ?? []),
            'mac'      => self::hits(Normalize::listOf((string) ($e['macs'] ?? ''), [Normalize::class, 'mac']), $index['mac'] ?? [], true),
        ];
        if ($ipProposals) {
            $steps['ip'] = self::hits(Normalize::listOf((string) ($e['ipv4'] ?? ''), [Normalize::class, 'ipv4']), $index['ip'] ?? []);
        }

        foreach ($steps as $method => $ids) {
            if ($ids === []) {
                continue;
            }
            if (count($ids) > 1) {
                return ['computers_id' => null, 'match_method' => $method, 'status' => self::AMBIGUOUS, 'candidates' => $ids];
            }
            return [
                'computers_id' => $ids[0],
                'match_method' => $method,
                'status'       => $method === 'ip' ? self::PROPOSED : self::LINKED,
                'candidates'   => $ids,
            ];
        }
        return ['computers_id' => null, 'match_method' => 'none', 'status' => self::NONE, 'candidates' => []];
    }

    /**
     * Computers found for any of the keys, sorted and unique. With $dropShared, a key found on
     * more than one Computer is ignored (VPN and virtual adapters, spec §8 step 3).
     *
     * @param list<string> $keys
     * @param array<string, list<int>> $map
     * @return list<int>
     */
    private static function hits(array $keys, array $map, bool $dropShared = false): array
    {
        $ids = [];
        foreach ($keys as $k) {
            if ($k === '' || !isset($map[$k])) {
                continue;
            }
            $found = array_values(array_unique(array_map('intval', $map[$k])));
            if ($dropShared && count($found) > 1) {
                continue;
            }
            foreach ($found as $id) {
                $ids[$id] = $id;
            }
        }
        ksort($ids);
        return array_values($ids);
    }
}
