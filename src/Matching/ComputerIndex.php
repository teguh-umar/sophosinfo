<?php

namespace GlpiPlugin\Sophosinfo\Matching;

/**
 * Lookup tables of the Computers in one connection's scope (spec §8): non-deleted, non-template
 * Computers whose entity is in the scope. Cron reads: never restricted to a session (hub §4 rule 3),
 * always restricted to the connection's own entities.
 */
final class ComputerIndex
{
    /**
     * Pure builder.
     *
     * @param iterable<array{id: int|string, name: ?string, serial: ?string, entities_id: int|string}> $computers
     * @param iterable<array{items_id: int|string, mac: ?string}> $macs network ports of those Computers
     * @param iterable<array{mainitems_id: int|string, name: ?string}> $ips IPv4 addresses of those Computers
     * @param list<string> $extraSerials
     * @return array{index: array{name: array<string, list<int>>, serial: array<string, list<int>>, mac: array<string, list<int>>, ip: array<string, list<int>>}, entities: array<int, int>, names: array<int, string>}
     */
    public static function fromRows(iterable $computers, iterable $macs, iterable $ips, array $extraSerials = []): array
    {
        $index = ['name' => [], 'serial' => [], 'mac' => [], 'ip' => []];
        $entities = [];
        $names = [];

        foreach ($computers as $c) {
            $id = (int) $c['id'];
            $entities[$id] = (int) $c['entities_id'];
            $names[$id] = (string) ($c['name'] ?? '');
            self::add($index['name'], Normalize::hostname((string) ($c['name'] ?? '')), $id);
            self::add($index['serial'], Normalize::serial((string) ($c['serial'] ?? ''), $extraSerials), $id);
        }
        foreach ($macs as $m) {
            $id = (int) $m['items_id'];
            if (isset($entities[$id])) {
                self::add($index['mac'], Normalize::mac((string) ($m['mac'] ?? '')), $id);
            }
        }
        foreach ($ips as $ip) {
            $id = (int) $ip['mainitems_id'];
            if (isset($entities[$id])) {
                self::add($index['ip'], Normalize::ipv4((string) ($ip['name'] ?? '')), $id);
            }
        }
        return ['index' => $index, 'entities' => $entities, 'names' => $names];
    }

    /** @param array<string, list<int>> $map */
    private static function add(array &$map, string $key, int $id): void
    {
        if ($key === '') {
            return;
        }
        if (!in_array($id, $map[$key] ?? [], true)) {
            $map[$key][] = $id;
        }
    }

    /**
     * Reads the three sources for the given entities.
     *
     * @param list<int> $entities the connection's scope (Connection::scopeEntities())
     * @param list<string> $extraSerials
     */
    public static function load(array $entities, array $extraSerials = []): array
    {
        global $DB;
        if ($entities === []) {
            return self::fromRows([], [], [], $extraSerials);
        }
        $inScope = [
            'glpi_computers.is_deleted'  => 0,
            'glpi_computers.is_template' => 0,
            'glpi_computers.entities_id' => $entities,
        ];

        $computers = $DB->request([
            'SELECT' => ['id', 'name', 'serial', 'entities_id'],
            'FROM'   => 'glpi_computers',
            'WHERE'  => ['is_deleted' => 0, 'is_template' => 0, 'entities_id' => $entities],
        ]);
        $macs = $DB->request([
            'SELECT'     => ['glpi_networkports.items_id', 'glpi_networkports.mac'],
            'FROM'       => 'glpi_networkports',
            'INNER JOIN' => ['glpi_computers' => ['ON' => ['glpi_networkports' => 'items_id', 'glpi_computers' => 'id']]],
            // `mac <> ''` also excludes NULL (NULL <> '' is not true); a NOT IN ('', NULL) would exclude every row.
            'WHERE'      => ['glpi_networkports.itemtype' => 'Computer', 'glpi_networkports.is_deleted' => 0,
                'glpi_networkports.mac' => ['<>', '']] + $inScope,
        ]);
        $ips = $DB->request([
            'SELECT'     => ['glpi_ipaddresses.mainitems_id', 'glpi_ipaddresses.name'],
            'FROM'       => 'glpi_ipaddresses',
            'INNER JOIN' => ['glpi_computers' => ['ON' => ['glpi_ipaddresses' => 'mainitems_id', 'glpi_computers' => 'id']]],
            'WHERE'      => ['glpi_ipaddresses.mainitemtype' => 'Computer', 'glpi_ipaddresses.version' => 4,
                'glpi_ipaddresses.is_deleted' => 0] + $inScope,
        ]);
        return self::fromRows($computers, $macs, $ips, $extraSerials);
    }
}
