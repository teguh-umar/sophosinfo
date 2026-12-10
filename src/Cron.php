<?php

namespace GlpiPlugin\Sophosinfo;

use GlpiPlugin\Sophosinfo\Antivirus\AvWriter;
use GlpiPlugin\Sophosinfo\Matching\ComputerIndex;
use GlpiPlugin\Sophosinfo\Sophos\AlertMapper;
use GlpiPlugin\Sophosinfo\Sophos\Client;
use GlpiPlugin\Sophosinfo\Sophos\EndpointMapper;
use GlpiPlugin\Sophosinfo\Sophos\LicenseMapper;
use GlpiPlugin\Sophosinfo\Sophos\SophosException;
use GlpiPlugin\Sophosinfo\Sync\CacheDiff;
use GlpiPlugin\Sophosinfo\Sync\Events;
use GlpiPlugin\Sophosinfo\Sync\MatchService;
use GlpiPlugin\Sophosinfo\Sync\Store;

/**
 * The "Sync" automatic action (hourly, external mode; spec C6).
 *
 * Rules that hold here and nowhere else:
 * - One connection's failure never stops the others: caught per connection, reason kept on that row.
 * - A pull is all or nothing: every list is read completely before anything is written, and the
 *   four cache tables are written in one transaction. A failure status is written AFTER that
 *   transaction rolled back, never inside it.
 * - An empty endpoint (or licence) list onto a non-empty cache is refused (a credential that lost
 *   access can answer an empty list).
 * - The Antivirus pass runs once after all connections, over every connection's links.
 * - The event step (rc4) runs after a connection synced, on its own: its failure is recorded as
 *   events_reason and never turns the sync into a failure.
 * - No entity restriction from a session: cron has none. Each connection's scope is its own.
 * - The log holds counts and connection names only, never a hostname, a person or a secret.
 */
final class Cron
{
    public const TASK = 'Sync';

    private const REASON_MAX = 500;

    /** @return array<string,string> */
    public static function cronInfo(string $name): array
    {
        return $name === self::TASK
            ? ['description' => __('Synchronise Sophos Central endpoints, alerts and licences', 'sophosinfo')]
            : [];
    }

    /**
     * @param (callable(array<string, mixed> $conn): array{who: array, endpoints: list<array>, alerts: list<array>, licenses: list<array>})|null $fetch
     *        tests inject one; production reads Sophos
     * @param (callable(): array<string, int>)|null $avPass tests inject one; production runs AvWriter
     * @param (callable(array<string, mixed> $conn): array<string, int>)|null $events tests inject one; production runs Events::run
     * @return int 1 when at least one connection synced, 0 otherwise
     */
    public static function cronSync(\CronTask $task, ?callable $fetch = null, ?callable $avPass = null, ?callable $events = null): int
    {
        global $DB;

        $fetch ??= [self::class, 'fetchFromSophos'];
        $done = 0;

        $synced = [];
        $connections = [];
        foreach ($DB->request(['FROM' => Connection::TABLE, 'WHERE' => ['is_active' => 1], 'ORDER' => 'id']) as $row) {
            $connections[] = $row;
        }

        foreach ($connections as $conn) {
            $id = (int) $conn['id'];
            $start = date('Y-m-d H:i:s');
            try {
                Connection::recordSync($id, 'running', '', $start, null);
                $counts = self::syncOne($conn, $fetch);
                Connection::recordSync($id, 'ok', '', null, date('Y-m-d H:i:s'), $counts);
                $task->addVolume($counts['endpoints']);
                $synced[] = $id;
                $task->log(sprintf('%s: ok, %s', (string) $conn['name'], self::countLine($counts)));
                $done = 1;
            } catch (\Throwable $e) {
                // Outside the transaction, which has already rolled back. The cache is untouched.
                $reason = self::reasonOf($e);
                Connection::recordSync($id, 'failed', $reason, null, date('Y-m-d H:i:s'));
                $task->log(sprintf('%s: FAILED - %s', (string) $conn['name'], $reason));
                continue;
            }
            try {
                $n = ($events ?? [Events::class, 'run'])($conn);
                $task->log(sprintf('%s: events %s', (string) $conn['name'], self::countLine($n)));
            } catch (\Throwable $e) {
                // Kept on the connection as events_reason; the sync itself stays ok.
                $reason = self::reasonOf($e);
                try {
                    Events::recordFailure($id, $reason);
                } catch (\Throwable) {
                }
                $task->log(sprintf('%s: events FAILED - %s', (string) $conn['name'], $reason));
            }
        }

        try {
            // 0.3.1: unchanged rows of the connections that synced ok get date_mod = now.
            $n = ($avPass ?? [AvWriter::class, 'run'])(null, $synced);
            $task->log(sprintf(
                'Antivirus rows: %d created (%d re-created after removal), %d updated, %d unchanged (%d date refreshed), %d removed',
                (int) $n['created'],
                (int) $n['recreated'],
                (int) $n['updated'],
                (int) $n['kept'],
                (int) ($n['touched'] ?? 0),
                (int) $n['deleted']
            ));
            \Config::setConfigurationValues(Config::CONTEXT, [Config::LAST_AV_COUNTS => date('Y-m-d H:i:s') . ' ' . self::countLine($n)]);
        } catch (\Throwable $e) {
            $task->log('Antivirus rows: FAILED - ' . substr($e->getMessage(), 0, self::REASON_MAX));
        }

        return $done;
    }

    /**
     * One connection: read everything, then write everything.
     *
     * @param array<string, mixed> $conn
     * @return array<string, int>
     */
    public static function syncOne(array $conn, callable $fetch): array
    {
        $id = (int) $conn['id'];
        $entity = (int) $conn['entities_id'];

        $data = $fetch($conn);

        $mapped = self::mapAll($data);

        $stored = [
            'endpoints' => Store::existing(Store::ENDPOINTS, $id),
            'matches'   => Store::existing(Store::MATCHES, $id),
            'alerts'    => Store::existing(Store::ALERTS, $id),
            'licenses'  => Store::existing(Store::LICENSES, $id),
        ];
        self::refuseEmpty('endpoints', count($mapped['endpoints']), count($stored['endpoints']));
        self::refuseEmpty('licences', count($mapped['licenses']), count($stored['licenses']));

        $c = new Connection();
        if (!$c->getFromDB($id)) {
            throw new \RuntimeException('The connection was deleted during the run');
        }
        $cfg = Config::all();
        $computers = ComputerIndex::load($c->scopeEntities(), Config::extraSerials($cfg));

        $plan = MatchService::plan($mapped['endpoints'], $stored['matches'], $computers, $entity, Config::ipProposals($cfg), Config::extraSerials($cfg));
        $alerts = MatchService::stampAlerts($mapped['alerts'], $plan['entity_of'], $entity);
        $licenses = MatchService::stampLicenses($mapped['licenses'], $entity);

        $diffs = [
            Store::ENDPOINTS => CacheDiff::plan($stored['endpoints'], $plan['endpoints']),
            Store::MATCHES   => CacheDiff::plan($stored['matches'], $plan['matches']),
            Store::ALERTS    => CacheDiff::plan($stored['alerts'], $alerts),
            Store::LICENSES  => CacheDiff::plan($stored['licenses'], $licenses, [MatchService::class, 'preserveCovers']),
        ];
        $now = date('Y-m-d H:i:s');
        Store::transaction(static function () use ($diffs, $id, $now): void {
            foreach ($diffs as $table => $diff) {
                Store::apply($table, $id, $diff, $now);
            }
        });

        $status = array_count_values(array_column($plan['matches'], 'status'));
        return [
            'endpoints' => count($mapped['endpoints']),
            'alerts'    => count($mapped['alerts']),
            'licences'  => count($mapped['licenses']),
            'skipped'   => $mapped['skipped'],
            'linked'    => (int) ($status['linked'] ?? 0) + (int) ($status['manual'] ?? 0),
            'proposed'  => (int) ($status['proposed'] ?? 0),
            'ambiguous' => (int) ($status['ambiguous'] ?? 0),
            'unmatched' => (int) ($status['none'] ?? 0),
        ];
    }

    /**
     * Pure: maps the three raw lists; records without a usable id are counted, not stored.
     *
     * @param array{endpoints?: list<array>, alerts?: list<array>, licenses?: list<array>} $data
     * @return array{endpoints: list<array>, alerts: list<array>, licenses: list<array>, skipped: int}
     */
    public static function mapAll(array $data): array
    {
        $out = ['endpoints' => [], 'alerts' => [], 'licenses' => [], 'skipped' => 0];
        $mappers = ['endpoints' => [EndpointMapper::class, 'map'], 'alerts' => [AlertMapper::class, 'map'], 'licenses' => [LicenseMapper::class, 'map']];
        foreach ($mappers as $key => $map) {
            foreach ((array) ($data[$key] ?? []) as $raw) {
                $row = is_array($raw) ? $map($raw) : null;
                if ($row === null) {
                    $out['skipped']++;
                } else {
                    $out[$key][] = $row;
                }
            }
        }
        return $out;
    }

    /** Pure: an empty answer onto a full cache is refused, never applied. */
    public static function refuseEmpty(string $what, int $fetched, int $stored): void
    {
        if ($fetched === 0 && $stored > 0) {
            throw new SophosException(sprintf(
                'Refused: Sophos returned no %s while the cache holds %d. Check the credentials still reach the tenant; nothing was changed.',
                $what,
                $stored
            ), 0, 'incomplete');
        }
    }

    /**
     * Production fetch: token, whoami (tenant facts recorded when they changed), then the three lists.
     * The token lives only in this call (C5).
     *
     * @param array<string, mixed> $conn
     */
    public static function fetchFromSophos(array $conn, ?Client $client = null): array
    {
        $c = new Connection();
        if (!$c->getFromDB((int) $conn['id'])) {
            throw new \RuntimeException('The connection was deleted during the run');
        }
        $secret = $c->secret();
        if ($secret === '' || (string) $conn['client_id'] === '') {
            throw new SophosException('No client ID or client secret is stored for this connection', 0, 'auth');
        }
        return self::pull($conn, $client ?? new Client(), $secret);
    }

    /**
     * Reads everything for one connection with the given client. Records whoami facts when they changed.
     *
     * @param array<string, mixed> $conn
     * @return array{who: array, endpoints: list<array>, alerts: list<array>, licenses: list<array>}
     */
    public static function pull(array $conn, Client $client, #[\SensitiveParameter] string $secret, ?callable $recordWhoami = null): array
    {
        $token = $client->token((string) $conn['client_id'], $secret);
        $who = $client->whoami($token);
        if ($who['id'] !== (string) $conn['tenant_id'] || $who['region_host'] !== (string) $conn['region_host'] || $who['id_type'] !== (string) $conn['id_type']) {
            ($recordWhoami ?? [Connection::class, 'recordWhoami'])((int) $conn['id'], $who['id'], $who['id_type'], $who['region_host']);
        }
        return [
            'who'       => $who,
            'endpoints' => $client->endpoints($token, $who['id'], $who['region_host']),
            'alerts'    => $client->alerts($token, $who['id'], $who['region_host']),
            'licenses'  => $client->licenses($token, $who['id']),
        ];
    }

    /** Short reason for the connection row. SophosException messages are already redacted. */
    public static function reasonOf(\Throwable $e): string
    {
        $text = $e instanceof SophosException
            ? sprintf('%s: %s', $e->reason(), $e->getMessage())
            : $e->getMessage();
        return substr($text, 0, self::REASON_MAX);
    }

    /** @param array<string, int> $counts */
    public static function countLine(array $counts): string
    {
        $parts = [];
        foreach ($counts as $k => $v) {
            $parts[] = $k . '=' . (int) $v;
        }
        return implode(' ', $parts);
    }

    /**
     * "Sync now": makes the task due so the next scheduler tick runs it. Never pulls here - a
     * browser request dies at about 490 seconds.
     *
     * @return string 'queued' | 'disabled' | 'missing'
     */
    public static function queueNow(): string
    {
        global $DB;

        $where = ['itemtype' => self::class, 'name' => self::TASK];
        $task  = null;
        foreach ($DB->request(['FROM' => 'glpi_crontasks', 'WHERE' => $where]) as $row) {
            $task = $row;
        }
        if ($task === null) {
            return 'missing';
        }
        if ((int) $task['state'] === 0) {
            return 'disabled';
        }
        $DB->update('glpi_crontasks', ['lastrun' => null], $where);
        return 'queued';
    }
}
