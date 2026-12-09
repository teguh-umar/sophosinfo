<?php

namespace GlpiPlugin\Sophosinfo;

use Glpi\DBAL\QueryExpression;
use GlpiPlugin\Sophosinfo\Matching\Matcher;

/**
 * Read side of the pages. Every query is restricted to the session's active entities (hub §4 rule
 * 3: restrict every session read), and each list's count comes from the SAME criteria as its rows,
 * so "N of M" can never disagree with what is listed.
 *
 * The criteria builders are pure (tested offline); the run*() methods execute them.
 */
final class Report
{
    public const PAGE_SIZE = 50;

    public const E = 'glpi_plugin_sophosinfo_endpoints';
    public const M = 'glpi_plugin_sophosinfo_matches';
    public const A = 'glpi_plugin_sophosinfo_alerts';
    public const L = 'glpi_plugin_sophosinfo_licenses';

    public const HEALTH = ['good', 'suspicious', 'bad', 'unknown'];
    public const LINK   = ['linked', 'unlinked'];
    public const SEVERITY = ['high', 'medium', 'low'];
    /** Package filter keys: Sophos status unassigned / upgradable, or an assigned package no longer offered. */
    public const PACKAGE = ['unassigned', 'upgradable', 'retired'];
    /** Platform filter: request key => label. Compared with os_platform case-insensitively (Sophos says "macOS"). */
    public const PLATFORM = ['windows' => 'Windows', 'linux' => 'Linux', 'macos' => 'macOS'];
    /** "Seen within N days" filter: the only day counts the URL may carry (0.1.2). */
    public const SEEN = ['1', '7', '30', '90'];

    /** Sortable columns: request key => SQL column. */
    public const ENDPOINT_SORT = [
        'hostname'  => 'e.hostname',
        'os'        => 'e.os_name',
        'health'    => 'e.health_overall',
        'last_seen' => 'e.last_seen_at',
        'group'     => 'e.group_name',
        'computer'  => 'c.name',
    ];
    public const ALERT_SORT = [
        'raised'   => 'a.raised_at',
        'severity' => 'a.severity',
        'category' => 'a.category',
        'endpoint' => 'a.endpoint_name',
    ];

    // ---------------------------------------------------------------- pure

    /**
     * Fixed-key filters from the query string; anything unknown is dropped (WAF-safe, no free text).
     *
     * @return array{health: string, link: string, stale: string, seen: string, package: string, platform: string, severity: string, sort: string, dir: string}
     */
    public static function filters(array $get, array $sortKeys, string $defaultSort): array
    {
        $sort = is_string($get['sort'] ?? null) && in_array($get['sort'], $sortKeys, true) ? $get['sort'] : $defaultSort;
        return [
            'health'   => in_array($get['health'] ?? '', self::HEALTH, true) ? (string) $get['health'] : '',
            'link'     => in_array($get['link'] ?? '', self::LINK, true) ? (string) $get['link'] : '',
            'stale'    => ($get['stale'] ?? '') === '1' ? '1' : '',
            'seen'     => self::seenKey($get['seen'] ?? null),
            'package'  => in_array($get['package'] ?? '', self::PACKAGE, true) ? (string) $get['package'] : '',
            'platform' => self::platformKey($get['platform'] ?? null),
            'severity' => in_array($get['severity'] ?? '', self::SEVERITY, true) ? (string) $get['severity'] : '',
            'sort'     => $sort,
            'dir'      => ($get['dir'] ?? '') === 'desc' ? 'desc' : 'asc',
        ];
    }

    /** "linked" in the reports = a link a sync or a person made (proposals are not links, C7). */
    public static function linkedStatuses(): array
    {
        return [Matcher::LINKED, Matcher::MANUAL];
    }

    /**
     * WHERE for the endpoint list (kind + filters), on top of the entity restriction.
     *
     * @param array{health: string, link: string, stale: string} $f
     * @return array<int|string, mixed>
     */
    public static function endpointWhere(string $kind, array $f, string $staleCut, ?int $now = null): array
    {
        $where = [];
        $k = Kind::endpointCriteria($kind, 'e.');
        if ($k !== []) {
            $where[] = $k;
        }
        if ($f['health'] === 'unknown') {
            $where[] = ['OR' => [['e.health_overall' => ''], ['NOT' => ['e.health_overall' => ['good', 'suspicious', 'bad']]]]];
        } elseif ($f['health'] !== '') {
            $where['e.health_overall'] = $f['health'];
        }
        if ($f['link'] === 'linked') {
            $where['m.status'] = self::linkedStatuses();
            $where[] = ['NOT' => ['m.computers_id' => null]];
        } elseif ($f['link'] === 'unlinked') {
            $where[] = ['OR' => [['m.id' => null], ['m.computers_id' => null], ['NOT' => ['m.status' => self::linkedStatuses()]]]];
        }
        if (($f['platform'] ?? '') !== '') {
            $where[] = self::platformWhere($f['platform']);
        }
        $package = self::packageWhere($f['package'] ?? '');
        if ($package !== []) {
            $where[] = $package;
        }
        if ($f['stale'] === '1') {
            $where[] = ['OR' => [['e.last_seen_at' => null], ['e.last_seen_at' => ['<', $staleCut]]]];
        }
        if (($f['seen'] ?? '') !== '') {
            // Never seen (NULL) is not "seen within": the comparison drops it.
            $where[] = ['e.last_seen_at' => ['>=', self::staleCut($now ?? time(), (int) $f['seen'])]];
        }
        return $where;
    }

    /**
     * Buttons for one fixed-key filter group: each sets its value and keeps the other filters; the active one
     * removes the filter instead, so a choice can be undone in place. Paging is dropped.
     *
     * @param array<string|int, string> $labels value => label
     * @param array<string, string> $keep the current fixed-key query
     * @return list<array{label: string, url: string, active: bool}>
     */
    public static function filterButtons(string $key, array $labels, string $current, array $keep): array
    {
        $rest = array_diff_key($keep, [$key => 1, 'start' => 1]);
        $out = [];
        foreach ($labels as $value => $label) {
            $active = (string) $value === $current;
            $out[] = [
                'label'  => $label,
                'url'    => '?' . http_build_query($active ? $rest : [$key => (string) $value] + $rest),
                'active' => $active,
            ];
        }
        return $out;
    }

    /** "Seen within" labels: day count => "N day(s)". @return array<string, string> */
    public static function seenLabels(): array
    {
        $out = [];
        foreach (self::SEEN as $d) {
            $out[$d] = sprintf(_n('%d day', '%d days', (int) $d, 'sophosinfo'), (int) $d);
        }
        return $out;
    }

    /** A known "seen within" day count, or ''. */
    public static function seenKey(mixed $v): string
    {
        return is_string($v) && in_array($v, self::SEEN, true) ? $v : '';
    }

    /** A known platform key, or ''. */
    public static function platformKey(mixed $v): string
    {
        return is_string($v) && isset(self::PLATFORM[$v]) ? $v : '';
    }

    /** Criteria for one platform key (os_platform as Sophos reports it); [] for none or an unknown key. */
    public static function platformWhere(string $key): array
    {
        return isset(self::PLATFORM[$key]) ? ['e.os_platform' => self::PLATFORM[$key]] : [];
    }

    /** Criteria for one package filter key; [] for none or an unknown key. */
    public static function packageWhere(string $key): array
    {
        return match ($key) {
            'unassigned' => ['e.package_status' => 'unassigned'],
            'upgradable' => ['e.package_status' => 'upgradable'],
            'retired'    => ['e.is_package_offered' => 0],
            default      => [],
        };
    }

    /**
     * ANDs criteria blocks, dropping empty ones: GLPI's iterator turns an empty nested block into
     * "()", which is invalid SQL.
     *
     * @return list<array<int|string, mixed>>
     */
    public static function allOf(array ...$parts): array
    {
        return array_values(array_filter($parts, static fn (array $p): bool => $p !== []));
    }

    /** @return array<string, string> ORDER BY, with a stable tie-break */
    public static function order(array $map, string $sort, string $dir, string $tieBreak): array
    {
        $col = $map[$sort] ?? reset($map);
        return [$col . ' ' . strtoupper($dir), $tieBreak . ' ASC'];
    }

    /** First day still considered "recently seen" (spec C11). */
    public static function staleCut(int $now, int $days): string
    {
        return date('Y-m-d H:i:s', $now - $days * 86400);
    }

    /** @return array{prev: int|null, next: int|null, from: int, to: int} */
    public static function pager(int $start, int $total, int $size = self::PAGE_SIZE): array
    {
        $start = max(0, min($start, max(0, $total - 1)));
        return [
            'prev' => $start > 0 ? max(0, $start - $size) : null,
            'next' => $start + $size < $total ? $start + $size : null,
            'from' => $total === 0 ? 0 : $start + 1,
            'to'   => min($total, $start + $size),
        ];
    }

    // ---------------------------------------------------------------- database (session reads)

    /** Entity restriction for a table under an alias. Session read: always restricted. */
    public static function restrict(string $alias): array
    {
        return getEntitiesRestrictCriteria($alias, 'entities_id', '', false);
    }

    /** @return array<string, mixed> the endpoint list's FROM / JOINs */
    private static function endpointFrom(): array
    {
        global $DB;
        return [
            'FROM'      => self::E . ' AS e',
            'LEFT JOIN' => [
                self::M . ' AS m' => ['ON' => ['m' => 'sophos_id', 'e' => 'sophos_id', [
                    'AND' => ['m.connections_id' => new QueryExpression($DB->quoteName('e.connections_id'))],
                ]]],
                'glpi_computers AS c' => ['ON' => ['c' => 'id', 'm' => 'computers_id']],
            ],
        ];
    }

    /**
     * @return array{rows: list<array<string, mixed>>, total: int}
     */
    public static function endpoints(string $kind, array $f, string $staleCut, int $start, ?int $limit = self::PAGE_SIZE): array
    {
        global $DB;
        $where = self::allOf(self::restrict('e'), self::endpointWhere($kind, $f, $staleCut));
        $total = (int) ($DB->request(['COUNT' => 'cpt'] + self::endpointFrom() + ['WHERE' => $where])->current()['cpt'] ?? 0);
        $q = [
            'SELECT' => [
                'e.id', 'e.hostname', 'e.type', 'e.is_server', 'e.os_name', 'e.os_platform', 'e.health_overall', 'e.health_threats',
                'e.health_services', 'e.services_down', 'e.tamper_enabled', 'e.isolation', 'e.is_online', 'e.last_seen_at',
                'e.group_name', 'e.person_login', 'e.protection_version', 'e.is_protected', 'e.entities_id',
                'e.package_name', 'e.package_status', 'e.is_package_offered',
                'm.status', 'm.match_method', 'm.computers_id', 'c.name AS computer_name',
            ],
        ] + self::endpointFrom() + [
            'WHERE' => $where,
            'ORDER' => self::order(self::ENDPOINT_SORT, $f['sort'], $f['dir'], 'e.id'),
        ];
        if ($limit !== null) {
            $q['START'] = max(0, $start);
            $q['LIMIT'] = $limit;
        }
        return ['rows' => iterator_to_array($DB->request($q), false), 'total' => $total];
    }

    /** Total endpoints of a kind, ignoring filters (the "M" of "N of M"). */
    public static function endpointTotal(string $kind): int
    {
        global $DB;
        $where = self::allOf(self::restrict('e'), Kind::endpointCriteria($kind, 'e.'));
        return (int) ($DB->request(['COUNT' => 'cpt', 'FROM' => self::E . ' AS e', 'WHERE' => $where])->current()['cpt'] ?? 0);
    }

    /**
     * Overview figures per kind, from one grouped query each. Linked = linked or manual with a Computer.
     *
     * @return array<string, array{total: int, protected: int, linked: int, health: array<string, int>}>
     */
    public static function overview(): array
    {
        global $DB;
        $out = [];
        foreach ([Kind::SERVER, Kind::WORKSTATION] as $kind) {
            $where = self::allOf(self::restrict('e'), Kind::endpointCriteria($kind, 'e.'));
            $fig =['total' => 0, 'protected' => 0, 'linked' => 0, 'health' => array_fill_keys(self::HEALTH, 0)];
            foreach ($DB->request([
                'SELECT' => [
                    'e.health_overall', 'e.is_protected',
                    new QueryExpression('(' . $DB->quoteName('m.computers_id') . ' IS NOT NULL AND ' . $DB->quoteName('m.status') . " IN ('linked','manual')) AS " . $DB->quoteName('is_linked')),
                    'COUNT' => 'e.id AS n',
                ],
            ] + self::endpointFrom() + [
                'WHERE'   => $where,
                'GROUPBY' => ['e.health_overall', 'e.is_protected', 'is_linked'],
            ]) as $r) {
                $n = (int) $r['n'];
                $fig['total'] += $n;
                $fig['protected'] += (int) $r['is_protected'] === 1 ? $n : 0;
                $fig['linked'] += (int) $r['is_linked'] === 1 ? $n : 0;
                $h = in_array($r['health_overall'], ['good', 'suspicious', 'bad'], true) ? $r['health_overall'] : 'unknown';
                $fig['health'][$h] += $n;
            }
            $out[$kind] = $fig;
        }
        return $out;
    }

    /**
     * Endpoints per protection package and status, per kind (Overview).
     *
     * @return array<string, list<array{name: string, status: string, offered: ?int, n: int}>>
     */
    public static function packageCounts(): array
    {
        global $DB;
        $out = [];
        foreach ([Kind::SERVER, Kind::WORKSTATION] as $kind) {
            $out[$kind] = [];
            foreach ($DB->request([
                'SELECT'  => ['e.package_name', 'e.package_status', 'e.is_package_offered', 'COUNT' => 'e.id AS n'],
                'FROM'    => self::E . ' AS e',
                'WHERE'   => self::allOf(self::restrict('e'), Kind::endpointCriteria($kind, 'e.')),
                'GROUPBY' => ['e.package_name', 'e.package_status', 'e.is_package_offered'],
                'ORDER'   => ['n DESC'],
            ]) as $r) {
                $out[$kind][] = [
                    'name'    => (string) $r['package_name'],
                    'status'  => (string) $r['package_status'],
                    'offered' => $r['is_package_offered'] === null ? null : (int) $r['is_package_offered'],
                    'n'       => (int) $r['n'],
                ];
            }
        }
        return $out;
    }

    /**
     * Endpoints per platform, per kind (Overview). @return array<string, array<string, int>> kind => platform key => n
     */
    public static function platformCounts(): array
    {
        global $DB;
        $out = [];
        foreach ([Kind::SERVER, Kind::WORKSTATION] as $kind) {
            $out[$kind] = [];
            foreach ($DB->request([
                'SELECT'  => ['e.os_platform', 'COUNT' => 'e.id AS n'],
                'FROM'    => self::E . ' AS e',
                'WHERE'   => self::allOf(self::restrict('e'), Kind::endpointCriteria($kind, 'e.')),
                'GROUPBY' => ['e.os_platform'],
                'ORDER'   => ['n DESC'],
            ]) as $r) {
                $key = array_search(strtolower((string) $r['os_platform']), array_map('strtolower', self::PLATFORM), true);
                $k = $key === false ? 'other' : (string) $key;
                $out[$kind][$k] = ($out[$kind][$k] ?? 0) + (int) $r['n'];
            }
        }
        return $out;
    }

    /** @return list<array<string, mixed>> licences visible in the session's entities */
    public static function licenses(): array
    {
        global $DB;
        return iterator_to_array($DB->request([
            'FROM'  => self::L . ' AS l',
            'WHERE' => [self::restrict('l')],
            'ORDER' => ['l.product_name ASC', 'l.id ASC'],
        ]), false);
    }

    /** Open alerts by kind and severity. @return array<string, array<string, int>> */
    public static function alertCounts(): array
    {
        global $DB;
        $out = [];
        foreach ([Kind::SERVER, Kind::WORKSTATION, Kind::ALL] as $kind) {
            $out[$kind] = array_fill_keys([...self::SEVERITY, 'other'], 0);
            foreach ($DB->request([
                'SELECT'  => ['a.severity', 'COUNT' => 'a.id AS n'],
                'FROM'    => self::A . ' AS a',
                'WHERE'   => self::allOf(self::restrict('a'), Kind::alertCriteria($kind, 'a.')),
                'GROUPBY' => ['a.severity'],
            ]) as $r) {
                $s = in_array($r['severity'], self::SEVERITY, true) ? $r['severity'] : 'other';
                $out[$kind][$s] += (int) $r['n'];
            }
        }
        return $out;
    }

    /** @return array{rows: list<array<string, mixed>>, total: int, all: int} */
    public static function alerts(string $kind, array $f, int $start, ?int $limit = self::PAGE_SIZE): array
    {
        global $DB;
        $base = self::allOf(self::restrict('a'), Kind::alertCriteria($kind, 'a.'));
        $where = self::allOf(...$base, ...[$f['severity'] !== '' ? ['a.severity' => $f['severity']] : []]);
        $from = [
            'FROM'      => self::A . ' AS a',
            'LEFT JOIN' => [
                self::M . ' AS m' => ['ON' => ['m' => 'sophos_id', 'a' => 'endpoint_sophos_id', [
                    'AND' => ['m.connections_id' => new QueryExpression($DB->quoteName('a.connections_id'))],
                ]]],
                'glpi_computers AS c' => ['ON' => ['c' => 'id', 'm' => 'computers_id']],
            ],
        ];
        $count = static fn (array $w): int => (int) ($DB->request(['COUNT' => 'cpt'] + $from + ['WHERE' => $w])->current()['cpt'] ?? 0);
        $q = ['SELECT' => [
            'a.id', 'a.severity', 'a.category', 'a.type', 'a.product', 'a.description', 'a.raised_at', 'a.endpoint_name',
            'a.endpoint_type', 'm.status', 'm.computers_id', 'c.name AS computer_name',
        ]] + $from + ['WHERE' => $where, 'ORDER' => self::order(self::ALERT_SORT, $f['sort'], $f['dir'], 'a.id')];
        if ($limit !== null) {
            $q['START'] = max(0, $start);
            $q['LIMIT'] = $limit;
        }
        return ['rows' => iterator_to_array($DB->request($q), false), 'total' => $count($where), 'all' => $count($base)];
    }

    /**
     * Coverage (a): Computers in the session's entities with no linked Sophos endpoint, except the Computers marked
     * as an exception (0.3.0-rc2: they cannot run Sophos; listed on Coverage > Exceptions).
     *
     * @return array{rows: list<array<string, mixed>>, total: int, all: int}
     */
    public static function computersWithoutEndpoint(int $start, ?int $limit = self::PAGE_SIZE): array
    {
        global $DB;
        $base = self::allOf(getEntitiesRestrictCriteria('c', 'entities_id', '', false), ['c.is_deleted' => 0, 'c.is_template' => 0]);
        $linked = new \Glpi\DBAL\QuerySubQuery([
            'SELECT' => 'computers_id',
            'FROM'   => self::M,
            'WHERE'  => ['status' => self::linkedStatuses(), 'NOT' => ['computers_id' => null]],
        ]);
        $where = self::allOf(...$base, ...[['NOT' => ['c.id' => $linked]], ['NOT' => ['c.id' => Exceptions::subQuery()]]]);
        $total = (int) ($DB->request(['COUNT' => 'cpt', 'FROM' => 'glpi_computers AS c', 'WHERE' => $where])->current()['cpt'] ?? 0);
        $all = (int) ($DB->request(['COUNT' => 'cpt', 'FROM' => 'glpi_computers AS c', 'WHERE' => $base])->current()['cpt'] ?? 0);
        $q = ['SELECT' => ['c.id', 'c.name', 'c.serial', 'c.entities_id'], 'FROM' => 'glpi_computers AS c', 'WHERE' => $where, 'ORDER' => ['c.name ASC', 'c.id ASC']];
        if ($limit !== null) {
            $q['START'] = max(0, $start);
            $q['LIMIT'] = $limit;
        }
        return ['rows' => iterator_to_array($DB->request($q), false), 'total' => $total, 'all' => $all];
    }

    /**
     * Coverage lists on endpoints: 'nocomputer' (b), 'review' (c: proposals and ambiguous),
     * 'stale' (d), 'contradicted' (e), 'nopackage' (no protection package assigned) and 'package'
     * (package upgradable, or no longer offered).
     *
     * @return array{rows: list<array<string, mixed>>, total: int, all: int}
     */
    public static function coverageList(string $list, string $kind, string $staleCut, int $start, ?int $limit = self::PAGE_SIZE, string $platform = '', string $seen = ''): array
    {
        global $DB;
        $f = ['health' => '', 'link' => '', 'stale' => '', 'seen' => self::seenKey($seen), 'platform' => self::platformKey($platform), 'sort' => 'hostname', 'dir' => 'asc'];
        $extra = match ($list) {
            'nocomputer'   => [['OR' => [['m.id' => null], ['m.status' => [Matcher::NONE]]]]],
            'review'       => ['m.status' => [Matcher::PROPOSED, Matcher::AMBIGUOUS]],
            'stale'        => self::endpointWhere(Kind::ALL, ['stale' => '1', 'seen' => '', 'platform' => ''] + $f, $staleCut),
            'contradicted' => ['m.is_contradicted' => 1, 'm.is_locked' => 1],
            'nopackage'    => self::packageWhere('unassigned'),
            'package'      => ['OR' => [self::packageWhere('upgradable'), self::packageWhere('retired')]],
            default        => [new QueryExpression('false')],
        };
        $base = self::allOf(self::restrict('e'), self::endpointWhere($kind, $f, $staleCut));
        $where = self::allOf(...$base, ...[$extra]);
        $total = (int) ($DB->request(['COUNT' => 'cpt'] + self::endpointFrom() + ['WHERE' => $where])->current()['cpt'] ?? 0);
        $all = (int) ($DB->request(['COUNT' => 'cpt'] + self::endpointFrom() + ['WHERE' => $base])->current()['cpt'] ?? 0);
        $q = ['SELECT' => [
            'e.id', 'e.hostname', 'e.type', 'e.is_server', 'e.os_name', 'e.serial', 'e.ipv4', 'e.health_overall', 'e.last_seen_at',
            'e.connections_id', 'e.sophos_id', 'e.package_name', 'e.package_status', 'e.is_package_offered', 'm.id AS match_id', 'm.status', 'm.match_method', 'm.computers_id', 'm.candidates',
            'm.is_locked', 'c.name AS computer_name',
        ]] + self::endpointFrom() + ['WHERE' => $where, 'ORDER' => ['e.hostname ASC', 'e.id ASC']];
        if ($limit !== null) {
            $q['START'] = max(0, $start);
            $q['LIMIT'] = $limit;
        }
        return ['rows' => iterator_to_array($DB->request($q), false), 'total' => $total, 'all' => $all];
    }

    /**
     * Names of candidate Computers the user may see (for the review list).
     *
     * @param list<int> $ids
     * @return array<int, string>
     */
    public static function computerNames(array $ids): array
    {
        global $DB;
        $ids = array_values(array_filter(array_map('intval', $ids)));
        if ($ids === []) {
            return [];
        }
        $out = [];
        foreach ($DB->request([
            'SELECT' => ['c.id', 'c.name'],
            'FROM'   => 'glpi_computers AS c',
            'WHERE'  => ['c.id' => $ids, getEntitiesRestrictCriteria('c', 'entities_id', '', false)],
        ]) as $r) {
            $out[(int) $r['id']] = (string) $r['name'];
        }
        return $out;
    }

    /** Connections visible in the session, with their last sync. @return list<array<string, mixed>> */
    public static function connections(): array
    {
        global $DB;
        return iterator_to_array($DB->request([
            'SELECT' => ['id', 'name', 'entities_id', 'is_recursive', 'is_active', 'region_host', 'last_sync_status', 'last_sync_reason', 'last_sync_end', 'last_counts', 'events_at', 'events_reason'],
            'FROM'   => Connection::TABLE,
            'WHERE'  => getEntitiesRestrictCriteria(Connection::TABLE, 'entities_id', '', true),
            'ORDER'  => ['name ASC'],
        ]), false);
    }

    /** The scope line every page shows: which entities the figures cover. */
    public static function scopeLabel(): string
    {
        $name = \Dropdown::getDropdownName('glpi_entities', (int) \Session::getActiveEntity());
        return !empty($_SESSION['glpiactive_entity_recursive'])
            ? sprintf(__('%s and its sub-entities', 'sophosinfo'), $name)
            : (string) $name;
    }
}
