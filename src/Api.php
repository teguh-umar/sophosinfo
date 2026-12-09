<?php

namespace GlpiPlugin\Sophosinfo;

use GlpiPlugin\Sophosinfo\Antivirus\AvPlan;
use Throwable;

/**
 * Public read API for other suite plugins (first caller: grcbridge, for grcmanager KRIs). Since 0.2.0.
 *
 * Contract v1 (agreed with grc-bridge-60, 2026-12-09):
 * - read-only, static, reads the plugin's cache of the last sync only (no Sophos call); a few COUNT-sized queries;
 * - counts and flags only: never a hostname, address, user or Sophos id;
 * - scope is exactly the entity ids the caller passes (no session restriction, no automatic children);
 * - a Computer is counted once, through its most recently seen linked endpoint (as its Antivirus row);
 *   "linked" = status linked or manual with a Computer; a proposal or an ambiguous match is not a link;
 * - never throws: on any error it returns null / zeros with sync_ok = false.
 *
 * Callers guard with Plugin::isPluginActive('sophosinfo') && class_exists(Api::class) && Api::VERSION >= 1.
 * VERSION changes only on a breaking change; new fields are additive and keep it.
 */
final class Api
{
    public const VERSION = 1;
    /** Additive features within VERSION 1: 2 = ticketSummary() (0.3.0); 3 = coverage exceptions: computers_excepted, and
     *  computers_without_sophos no longer counts an excepted Computer (0.3.0-rc2). */
    public const REVISION = 3;

    private const E = 'glpi_plugin_sophosinfo_endpoints';
    private const M = 'glpi_plugin_sophosinfo_matches';
    private const A = 'glpi_plugin_sophosinfo_alerts';
    private const C = 'glpi_plugin_sophosinfo_connections';
    private const SEVERITIES = ['high', 'medium', 'low'];
    private const HEALTH = ['good', 'suspicious', 'bad'];

    // ---------------------------------------------------------------- public (DB)

    /**
     * Sophos status of one Computer; null when no endpoint is linked to it (or on error).
     *
     * @return array{linked: true, health: string, last_seen_at: ?string, is_stale: bool, tamper_enabled: ?bool,
     *   package_status: string, open_alerts: array{high: int, medium: int, low: int}, synced_at: ?string, sync_ok: bool}|null
     */
    public static function computerStatus(int $computersId): ?array
    {
        if ($computersId <= 0) {
            return null;
        }
        try {
            global $DB;
            $rows = iterator_to_array($DB->request([
                'SELECT'     => ['e.id', 'e.connections_id', 'e.sophos_id', 'e.health_overall', 'e.last_seen_at', 'e.tamper_enabled', 'e.package_status', 'm.computers_id'],
                'FROM'       => self::M . ' AS m',
                'INNER JOIN' => [self::E . ' AS e' => ['ON' => ['e' => 'sophos_id', 'm' => 'sophos_id', ['AND' => ['e.connections_id' => new \Glpi\DBAL\QueryExpression($DB->quoteName('m.connections_id'))]]]]],
                'WHERE'      => ['m.computers_id' => $computersId, 'm.status' => self::linkedStatuses()],
            ]), false);
            if ($rows === []) {
                return null;
            }
            $alerts = [];
            $conns = [];
            foreach ($rows as $r) {
                $conns[(int) $r['connections_id']] = true;
                foreach ($DB->request([
                    'SELECT' => ['severity'],
                    'FROM'   => self::A,
                    'WHERE'  => ['connections_id' => (int) $r['connections_id'], 'endpoint_sophos_id' => (string) $r['sophos_id']],
                ]) as $a) {
                    $alerts[] = (string) $a['severity'];
                }
            }
            return self::status($rows, $alerts, self::connectionRows(array_keys($conns)), time(), Config::staleDays());
        } catch (Throwable) {
            return null;
        }
    }

    /**
     * Figures over exactly the given entities. $kind: server | workstation | all (the Sophos type of the linked
     * endpoint; computers_without_sophos ignores it, since a Computer without Sophos has no Sophos type).
     *
     * @param list<int> $entityIds
     * @return array<string, mixed> see summarize()
     */
    public static function coverageSummary(array $entityIds, string $kind = Kind::ALL): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $entityIds), static fn (int $i): bool => $i >= 0)));
        $kind = in_array($kind, Kind::KEYS, true) ? $kind : Kind::ALL;
        $staleDays = 7;
        if ($ids === []) {
            return self::summarize([], 0, [], [], time(), $staleDays);
        }
        try {
            global $DB;
            $staleDays = Config::staleDays();
            $computers = ['c.entities_id' => $ids, 'c.is_deleted' => 0, 'c.is_template' => 0];

            $linked = iterator_to_array($DB->request([
                'SELECT'     => ['e.id', 'e.connections_id', 'e.health_overall', 'e.last_seen_at', 'e.tamper_enabled', 'e.package_status', 'm.computers_id'],
                'FROM'       => self::M . ' AS m',
                'INNER JOIN' => [
                    self::E . ' AS e'     => ['ON' => ['e' => 'sophos_id', 'm' => 'sophos_id', ['AND' => ['e.connections_id' => new \Glpi\DBAL\QueryExpression($DB->quoteName('m.connections_id'))]]]],
                    'glpi_computers AS c' => ['ON' => ['c' => 'id', 'm' => 'computers_id']],
                ],
                'WHERE'      => self::nonEmpty([$computers, ['m.status' => self::linkedStatuses()], Kind::endpointCriteria($kind, 'e.')]),
            ]), false);

            $linkedAny = new \Glpi\DBAL\QuerySubQuery([
                'SELECT' => 'computers_id',
                'FROM'   => self::M,
                'WHERE'  => ['status' => self::linkedStatuses(), 'NOT' => ['computers_id' => null]],
            ]);
            $without = (int) ($DB->request([
                'COUNT' => 'cpt',
                'FROM'  => 'glpi_computers AS c',
                'WHERE' => [$computers, ['NOT' => ['c.id' => $linkedAny]], ['NOT' => ['c.id' => Exceptions::subQuery()]]],
            ])->current()['cpt'] ?? 0);
            // 0.3.0-rc2 (REVISION 3): Computers marked as an exception (they cannot run Sophos) are counted apart.
            $excepted = Exceptions::countInEntities($ids);

            $alerts = [];
            foreach ($DB->request([
                'SELECT' => ['a.severity', new \Glpi\DBAL\QueryExpression('COUNT(*) AS ' . $DB->quoteName('cpt'))],
                'FROM'   => self::A . ' AS a',
                'WHERE'  => self::nonEmpty([['a.entities_id' => $ids], Kind::alertCriteria($kind, 'a.')]),
                'GROUPBY' => ['a.severity'],
            ]) as $a) {
                $alerts[(string) $a['severity']] = (int) $a['cpt'];
            }

            $connIds = [];
            foreach ($DB->request(['SELECT' => ['connections_id'], 'DISTINCT' => true, 'FROM' => self::E, 'WHERE' => ['entities_id' => $ids]]) as $r) {
                $connIds[(int) $r['connections_id']] = true;
            }
            foreach ($DB->request(['SELECT' => ['id'], 'FROM' => self::C, 'WHERE' => ['entities_id' => $ids]]) as $r) {
                $connIds[(int) $r['id']] = true;
            }
            return self::summarize($linked, $without, $alerts, self::connectionRows(array_keys($connIds)), time(), $staleDays, $excepted);
        } catch (Throwable) {
            return self::summarize([], 0, [], [], time(), $staleDays);
        }
    }

    /**
     * Open tickets that people created from Sophos findings, in exactly the given entities (the
     * Computer's entity at creation). Ids and finding keys only. Since REVISION 2 (0.3.0).
     *
     * @param list<int> $entityIds
     * @return array{revision: int, open: array<string, int>, total_open: int,
     *   tickets: list<array{tickets_id: int, finding: string, opened_at: string, status: int}>, synced_at: ?string, sync_ok: bool}
     */
    public static function ticketSummary(array $entityIds): array
    {
        $ids = array_values(array_unique(array_filter(array_map('intval', $entityIds), static fn (int $i): bool => $i >= 0)));
        $tickets = [];
        $connections = [];
        try {
            if ($ids !== []) {
                global $DB;
                $tickets = Tickets\TicketService::openInEntities($ids);
                $connIds = [];
                foreach ($DB->request(['SELECT' => ['connections_id'], 'DISTINCT' => true, 'FROM' => self::E, 'WHERE' => ['entities_id' => $ids]]) as $r) {
                    $connIds[(int) $r['connections_id']] = true;
                }
                foreach ($DB->request(['SELECT' => ['id'], 'FROM' => self::C, 'WHERE' => ['entities_id' => $ids]]) as $r) {
                    $connIds[(int) $r['id']] = true;
                }
                $connections = self::connectionRows(array_keys($connIds));
            }
        } catch (Throwable) {
            $tickets = [];
            $connections = [];
        }
        return self::ticketShape($tickets, $connections);
    }

    // ---------------------------------------------------------------- pure (tested offline)

    /**
     * @param list<array{tickets_id: int, finding: string, opened_at: string, status: int}> $tickets newest first
     * @param list<array{is_active: int|string, last_sync_status: string, last_sync_end: ?string}> $connections
     * @return array<string, mixed>
     */
    public static function ticketShape(array $tickets, array $connections): array
    {
        $open = array_fill_keys(Tickets\FindingPlan::FINDINGS, 0);
        $list = [];
        foreach ($tickets as $t) {
            $f = (string) $t['finding'];
            if (!isset($open[$f])) {
                continue;
            }
            $open[$f]++;
            $list[] = ['tickets_id' => (int) $t['tickets_id'], 'finding' => $f, 'opened_at' => (string) $t['opened_at'], 'status' => (int) $t['status']];
        }
        [$syncedAt, $syncOk] = self::syncState($connections);
        return [
            'revision'   => self::REVISION,
            'open'       => $open,
            'total_open' => array_sum($open),
            'tickets'    => $list,
            'synced_at'  => $syncedAt,
            'sync_ok'    => $syncOk,
        ];
    }

    /**
     * @param list<array<string, mixed>> $linked linked endpoint rows (computers_id, id, health_overall, last_seen_at,
     *   tamper_enabled, package_status, connections_id); several per Computer allowed
     * @param array<string, int> $alerts open alert count per severity
     * @param list<array{is_active: int|string, last_sync_status: string, last_sync_end: ?string}> $connections
     * @return array{version: int, endpoints: int, linked: int, computers_without_sophos: int, computers_excepted: int,
     *   health: array{good: int, suspicious: int, bad: int, unknown: int}, stale: int, stale_days: int, no_package: int,
     *   tamper_off: int, open_alerts: array{high: int, medium: int, low: int}, synced_at: ?string, sync_ok: bool}
     */
    public static function summarize(array $linked, int $without, array $alerts, array $connections, int $now, int $staleDays, int $excepted = 0): array
    {
        $chosen = AvPlan::chooseEndpoints($linked);
        $health = array_fill_keys([...self::HEALTH, 'unknown'], 0);
        $stale = 0;
        $noPackage = 0;
        $tamperOff = 0;
        $cut = date('Y-m-d H:i:s', $now - $staleDays * 86400);
        foreach ($chosen as $e) {
            $health[self::healthKey((string) ($e['health_overall'] ?? ''))]++;
            if (self::isStale($e['last_seen_at'] ?? null, $cut)) {
                $stale++;
            }
            if ((string) ($e['package_status'] ?? '') === 'unassigned') {
                $noPackage++;
            }
            if (($e['tamper_enabled'] ?? null) !== null && (int) $e['tamper_enabled'] === 0) {
                $tamperOff++;
            }
        }
        [$syncedAt, $syncOk] = self::syncState($connections);
        return [
            'version'                  => self::VERSION,
            'endpoints'                => count($linked),
            'linked'                   => count($chosen),
            'computers_without_sophos' => max(0, $without),
            'computers_excepted'       => max(0, $excepted),
            'health'                   => $health,
            'stale'                    => $stale,
            'stale_days'               => $staleDays,
            'no_package'               => $noPackage,
            'tamper_off'               => $tamperOff,
            'open_alerts'              => self::alertCounts($alerts),
            'synced_at'                => $syncedAt,
            'sync_ok'                  => $syncOk,
        ];
    }

    /**
     * @param list<array<string, mixed>> $rows the Computer's linked endpoints (non-empty)
     * @param list<string> $alertSeverities one entry per open alert of those endpoints
     * @param list<array{is_active: int|string, last_sync_status: string, last_sync_end: ?string}> $connections
     * @return array<string, mixed>
     */
    public static function status(array $rows, array $alertSeverities, array $connections, int $now, int $staleDays): array
    {
        $e = array_values(AvPlan::chooseEndpoints($rows))[0] ?? $rows[0];
        $counts = [];
        foreach ($alertSeverities as $s) {
            $counts[$s] = ($counts[$s] ?? 0) + 1;
        }
        [$syncedAt, $syncOk] = self::syncState($connections);
        $tamper = $e['tamper_enabled'] ?? null;
        return [
            'linked'         => true,
            'health'         => self::healthKey((string) ($e['health_overall'] ?? '')),
            'last_seen_at'   => ($e['last_seen_at'] ?? null) === null ? null : (string) $e['last_seen_at'],
            'is_stale'       => self::isStale($e['last_seen_at'] ?? null, date('Y-m-d H:i:s', $now - $staleDays * 86400)),
            'tamper_enabled' => $tamper === null ? null : (int) $tamper === 1,
            'package_status' => in_array((string) ($e['package_status'] ?? ''), ['assigned', 'upgradable', 'unassigned'], true) ? (string) $e['package_status'] : '',
            'open_alerts'    => self::alertCounts($counts),
            'synced_at'      => $syncedAt,
            'sync_ok'        => $syncOk,
        ];
    }

    /**
     * Active connections only. synced_at = the oldest last_sync_end (conservative); sync_ok = there is at least
     * one, and every one last finished 'ok'.
     *
     * @param list<array{is_active: int|string, last_sync_status: string, last_sync_end: ?string}> $connections
     * @return array{0: ?string, 1: bool}
     */
    public static function syncState(array $connections): array
    {
        $active = array_values(array_filter($connections, static fn (array $c): bool => (int) ($c['is_active'] ?? 0) === 1));
        if ($active === []) {
            return [null, false];
        }
        $ok = true;
        $oldest = null;
        foreach ($active as $c) {
            $end = ($c['last_sync_end'] ?? null) === null || $c['last_sync_end'] === '' ? null : (string) $c['last_sync_end'];
            if ((string) ($c['last_sync_status'] ?? '') !== 'ok' || $end === null) {
                $ok = false;
            }
            if ($end !== null && ($oldest === null || $end < $oldest)) {
                $oldest = $end;
            }
        }
        return [$oldest, $ok];
    }

    private static function healthKey(string $h): string
    {
        return in_array($h, self::HEALTH, true) ? $h : 'unknown';
    }

    private static function isStale(mixed $seen, string $cut): bool
    {
        return $seen === null || $seen === '' || (string) $seen < $cut;
    }

    /** @return array{high: int, medium: int, low: int} */
    private static function alertCounts(array $bySeverity): array
    {
        $out = [];
        foreach (self::SEVERITIES as $s) {
            $out[$s] = max(0, (int) ($bySeverity[$s] ?? 0));
        }
        return $out;
    }

    /** @return list<string> */
    private static function linkedStatuses(): array
    {
        return ['linked', 'manual'];
    }

    /** Drops empty criteria blocks (GLPI renders an empty nested block as invalid "()"). */
    private static function nonEmpty(array $parts): array
    {
        return array_values(array_filter($parts, static fn (array $p): bool => $p !== []));
    }

    /**
     * @param list<int> $ids
     * @return list<array<string, mixed>>
     */
    private static function connectionRows(array $ids): array
    {
        if ($ids === []) {
            return [];
        }
        global $DB;
        return iterator_to_array($DB->request([
            'SELECT' => ['is_active', 'last_sync_status', 'last_sync_end'],
            'FROM'   => self::C,
            'WHERE'  => ['id' => $ids],
        ]), false);
    }
}
