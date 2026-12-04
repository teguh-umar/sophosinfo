<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Pure: the entities one connection covers (hub §4 rule 3, spec §8). Its own entity, that entity's
 * children when the connection is recursive, and each explicitly added entity (with its children
 * when that row is recursive). Used by cron reads, which are never restricted to a session.
 */
final class Scope
{
    /**
     * @param array{entities_id: int|string, is_recursive: int|string} $connection
     * @param list<array{entities_id: int|string, is_recursive: int|string}> $extra rows of connections_entities
     * @param callable(int): list<int> $sons entity id => itself and every descendant (getSonsOf)
     * @return list<int> sorted, unique
     */
    public static function entities(array $connection, array $extra, callable $sons): array
    {
        $out = [];
        foreach (array_merge([$connection], $extra) as $row) {
            $id = (int) $row['entities_id'];
            $ids = (int) $row['is_recursive'] === 1 ? $sons($id) : [$id];
            foreach ($ids as $e) {
                $out[(int) $e] = (int) $e;
            }
            $out[$id] = $id;
        }
        ksort($out);
        return array_values($out);
    }
}
