<?php

namespace GlpiPlugin\Sophosinfo\Sync;

/**
 * Pure upsert/delete plan for one cache table of one connection, keyed by the Sophos id (spec §10).
 * Rows not returned by Sophos are deleted; rows returned are inserted or updated, and an update
 * carries only the columns whose value changed.
 */
final class CacheDiff
{
    /**
     * @param array<string, array<string, mixed>> $existing sophos_id => stored row (with `id`)
     * @param list<array<string, mixed>> $incoming mapped rows, each with `sophos_id`
     * @param (callable(array<string, mixed> $stored, array<string, mixed> $row): array<string, mixed>)|null $preserve
     *        adjusts an incoming row against its stored one (e.g. keep an admin's choice)
     * @return array{insert: list<array<string, mixed>>, update: array<int, array<string, mixed>>, delete: list<int>, unchanged: int}
     */
    public static function plan(array $existing, array $incoming, ?callable $preserve = null): array
    {
        $insert = [];
        $update = [];
        $seen = [];
        $unchanged = 0;

        foreach ($incoming as $row) {
            $sid = (string) $row['sophos_id'];
            if (isset($seen[$sid])) {
                continue; // Sophos listed the same id twice: the first one wins.
            }
            $seen[$sid] = true;

            if (!isset($existing[$sid])) {
                $insert[] = $row;
                continue;
            }
            $stored = $existing[$sid];
            if ($preserve !== null) {
                $row = $preserve($stored, $row);
            }
            $changes = self::changes($stored, $row);
            if ($changes === []) {
                $unchanged++;
            } else {
                $update[(int) $stored['id']] = $changes;
            }
        }

        $delete = [];
        foreach ($existing as $sid => $stored) {
            if (!isset($seen[(string) $sid])) {
                $delete[] = (int) $stored['id'];
            }
        }
        sort($delete);

        return ['insert' => $insert, 'update' => $update, 'delete' => $delete, 'unchanged' => $unchanged];
    }

    /**
     * Columns of $row whose value differs from $stored. Compared as strings, with NULL distinct from ''
     * and from 0, because the database hands every value back as a string.
     *
     * @return array<string, mixed>
     */
    public static function changes(array $stored, array $row): array
    {
        $out = [];
        foreach ($row as $col => $value) {
            if ($col === 'id') {
                continue;
            }
            $old = $stored[$col] ?? null;
            $same = ($old === null || $value === null)
                ? $old === $value
                : (string) $old === (string) $value;
            if (!$same) {
                $out[$col] = $value;
            }
        }
        return $out;
    }
}
