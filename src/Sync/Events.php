<?php

namespace GlpiPlugin\Sophosinfo\Sync;

use GlpiPlugin\Sophosinfo\Connection;
use GlpiPlugin\Sophosinfo\Sophos\Client;
use GlpiPlugin\Sophosinfo\Sophos\EventMapper;
use GlpiPlugin\Sophosinfo\Sophos\SophosException;

/**
 * The event step of a connection's sync (0.1.0-rc4). Runs after the endpoints were synced, on its own:
 * a failure here is recorded on the connection (events_reason) and never fails the sync.
 *
 * Sophos keeps events for 24 hours and serves them in order with a cursor. The cursor of the last
 * page read is saved in the same transaction as the rows it produced, so a run that stops half way
 * resumes there and no event is counted twice. A cursor older than CURSOR_MAX_AGE, or one Sophos
 * refuses, restarts from 24 hours ago.
 */
final class Events
{
    public const TABLE = 'glpi_plugin_sophosinfo_events';
    /** Pages per run (1000 events each); the rest is read by the next run. */
    public const MAX_PAGES = 30;
    public const CURSOR_MAX_AGE = 23 * 3600;
    /** from_date must be within the last 24 hours: start a little inside it. */
    public const WINDOW = 24 * 3600 - 300;

    /**
     * Pure: continue with the saved cursor, or start from a time.
     *
     * @return array{cursor: string, from: int}
     */
    public static function startFrom(string $cursor, ?string $eventsAt, int $now): array
    {
        $fresh = $cursor !== '' && $eventsAt !== null && strtotime($eventsAt) !== false && strtotime($eventsAt) > $now - self::CURSOR_MAX_AGE;
        return ['cursor' => $fresh ? $cursor : '', 'from' => $now - self::WINDOW];
    }

    /** Records why the event step failed (never the token or secret: SophosException messages are redacted). */
    public static function recordFailure(int $id, string $reason): void
    {
        global $DB;
        $DB->update(Connection::TABLE, ['events_reason' => mb_substr($reason, 0, 500)], ['id' => $id]);
    }

    /**
     * Reads the new events of one connection and folds them in.
     *
     * @param array<string, mixed> $conn the connection row
     * @return array{read: int, pages: int, kept: int, skipped: int, more: int}
     */
    public static function run(array $conn, ?Client $client = null, ?int $now = null): array
    {
        global $DB;
        $id = (int) $conn['id'];
        $now ??= time();

        $c = new Connection();
        if (!$c->getFromDB($id)) {
            throw new \RuntimeException('The connection was deleted during the run');
        }
        $tenant = (string) $c->fields['tenant_id'];
        $region = (string) $c->fields['region_host'];
        $secret = $c->secret();
        if ($secret === '' || (string) $c->fields['client_id'] === '' || $tenant === '' || $region === '') {
            throw new SophosException('The connection has no credentials or no tenant facts yet', 0, 'auth');
        }

        $client ??= new Client();
        $token = $client->token((string) $c->fields['client_id'], $secret);
        $start = self::startFrom((string) ($c->fields['events_cursor'] ?? ''), $c->fields['events_at'] ?? null, $now);

        $items = [];
        $cursor = $start['cursor'];
        $saved = $cursor;
        $pages = 0;
        $more = false;
        $failure = null;
        while ($pages < self::MAX_PAGES) {
            try {
                $page = $client->eventsPage($token, $tenant, $region, $cursor, $start['from']);
            } catch (SophosException $e) {
                if ($cursor !== '' && $pages === 0 && $e->status() === 400) {
                    $cursor = $saved = ''; // a cursor Sophos no longer accepts: start again from the window
                    continue;
                }
                $failure = $e;
                break;
            }
            $pages++;
            foreach ($page['items'] as $raw) {
                $items[] = $raw;
            }
            $more = $page['more'];
            if ($page['next'] === '') {
                break;
            }
            $cursor = $saved = $page['next'];
            if (!$more) {
                break;
            }
        }
        $token = '';

        $mapped = [];
        foreach ($items as $raw) {
            $m = EventMapper::map($raw);
            if ($m !== null) {
                $mapped[] = $m;
            }
        }
        $groups = EventFold::group($mapped);

        // Entities come from the cached endpoints of this connection (cron reads: no session restriction).
        $entityOf = [];
        foreach ($DB->request(['SELECT' => ['sophos_id', 'entities_id'], 'FROM' => Store::ENDPOINTS, 'WHERE' => ['connections_id' => $id]]) as $r) {
            $entityOf[(string) $r['sophos_id']] = (int) $r['entities_id'];
        }
        $endpoints = array_values(array_unique(array_column($groups, 'endpoint_sophos_id')));
        $stored = [];
        foreach (array_chunk($endpoints, 500) as $chunk) {
            foreach ($DB->request(['FROM' => self::TABLE, 'WHERE' => ['connections_id' => $id, 'endpoint_sophos_id' => $chunk]]) as $r) {
                $stored[EventFold::key((string) $r['endpoint_sophos_id'], (string) $r['type'])] = $r;
            }
        }
        $plan = EventFold::plan($groups, $stored, $entityOf);
        $stamp = date('Y-m-d H:i:s', $now);

        Store::transaction(static function () use ($DB, $id, $plan, $endpoints, $saved, $stamp, $failure, $pages): void {
            foreach ($plan['update'] as $rowId => $set) {
                $DB->update(self::TABLE, $set + ['date_mod' => $stamp], ['id' => $rowId, 'connections_id' => $id]);
            }
            foreach ($plan['insert'] as $row) {
                $DB->insert(self::TABLE, ['connections_id' => $id] + $row + ['date_creation' => $stamp, 'date_mod' => $stamp]);
            }
            foreach (array_chunk($endpoints, 500) as $chunk) {
                $rows = iterator_to_array($DB->request([
                    'SELECT' => ['id', 'endpoint_sophos_id', 'last_at'],
                    'FROM'   => self::TABLE,
                    'WHERE'  => ['connections_id' => $id, 'endpoint_sophos_id' => $chunk],
                ]), false);
                $drop = EventFold::prune($rows);
                foreach (array_chunk($drop, 500) as $ids) {
                    $DB->delete(self::TABLE, ['id' => $ids, 'connections_id' => $id]);
                }
            }
            // events_at = when a page was last read: only a read moves it, so a failing run never keeps an old cursor alive.
            $set = $failure === null ? ['events_reason' => ''] : [];
            if ($pages > 0) {
                $set += ['events_cursor' => $saved, 'events_at' => $stamp];
            }
            if ($set !== []) {
                $DB->update(Connection::TABLE, $set, ['id' => $id]);
            }
        });

        if ($failure !== null) {
            throw $failure; // what was read before it is kept; the caller records the reason
        }
        return [
            'read'    => count($items),
            'pages'   => $pages,
            'kept'    => count($plan['insert']) + count($plan['update']),
            'skipped' => $plan['skipped'],
            'more'    => $more ? 1 : 0,
        ];
    }
}
