<?php

namespace GlpiPlugin\Sophosinfo;

use Glpi\DBAL\QuerySubQuery;
use Session;

/**
 * Coverage exceptions (0.3.0-rc2): GLPI Computers that cannot run Sophos (for example an HCI host, an appliance, an
 * operating system Sophos does not support). An excepted Computer leaves "Computers without Sophos" and the Api's
 * computers_without_sophos, and is listed on Coverage > Exceptions with its reason, who and when.
 *
 * The reason is a fixed key; the note is short plain text, checked on the server (WAF: no markup, no quotes, no
 * URL-like or code-like characters). Pure parts are tested offline; the rest needs GLPI and a session.
 */
final class Exceptions
{
    public const TABLE = 'glpi_plugin_sophosinfo_exceptions';
    public const REASONS = ['hci', 'appliance', 'os_unsupported', 'vendor', 'other'];
    public const NOTE_MIN = 3;
    public const NOTE_MAX = 200;

    /** @return array<string, string> */
    public static function reasonLabels(): array
    {
        return [
            'hci'            => __('HCI / hypervisor host', 'sophosinfo'),
            'appliance'      => __('Appliance or embedded system', 'sophosinfo'),
            'os_unsupported' => __('Operating system not supported by Sophos', 'sophosinfo'),
            'vendor'         => __('Vendor support forbids an agent', 'sophosinfo'),
            'other'          => __('Other', 'sophosinfo'),
        ];
    }

    /**
     * Validates a reason and note. Pure.
     *
     * @return array{ok: bool, reason: string, note: string, error: string}
     */
    public static function validate(mixed $reason, mixed $note): array
    {
        $fail = static fn (string $e): array => ['ok' => false, 'reason' => '', 'note' => '', 'error' => $e];
        if (!is_string($reason) || !in_array($reason, self::REASONS, true)) {
            return $fail(__('Choose a reason from the list.', 'sophosinfo'));
        }
        if (!is_string($note)) {
            return $fail(__('Write a short note.', 'sophosinfo'));
        }
        $note = trim((string) preg_replace('/\s+/u', ' ', $note));
        $len = mb_strlen($note);
        if ($len < self::NOTE_MIN || $len > self::NOTE_MAX) {
            return $fail(sprintf(__('The note must be %1$d to %2$d characters.', 'sophosinfo'), self::NOTE_MIN, self::NOTE_MAX));
        }
        // Letters and digits of any language, spaces and simple punctuation only.
        // No URL either (WAF).
        if (preg_match("~^[\\p{L}\\p{N} .,:;()/#&+'_-]+$~u", $note) !== 1 || str_contains($note, '://')) {
            return $fail(__('The note may contain letters, digits, spaces and . , : ; ( ) / # & + \' _ - only.', 'sophosinfo'));
        }
        return ['ok' => true, 'reason' => $reason, 'note' => $note, 'error' => ''];
    }

    /** Ids of excepted Computers, for a NOT IN. */
    public static function subQuery(): QuerySubQuery
    {
        return new QuerySubQuery(['SELECT' => 'computers_id', 'FROM' => self::TABLE]);
    }

    /** Excepted Computers in exactly the given entities (no session restriction), for the Api. */
    public static function countInEntities(array $entityIds): int
    {
        global $DB;
        if ($entityIds === []) {
            return 0;
        }
        return (int) ($DB->request([
            'COUNT'      => 'cpt',
            'FROM'       => self::TABLE . ' AS x',
            'INNER JOIN' => ['glpi_computers AS c' => ['ON' => ['c' => 'id', 'x' => 'computers_id']]],
            'WHERE'      => ['c.entities_id' => $entityIds, 'c.is_deleted' => 0, 'c.is_template' => 0],
        ])->current()['cpt'] ?? 0);
    }

    /**
     * Coverage > Exceptions: excepted Computers in the session's entities.
     *
     * @return array{rows: list<array<string, mixed>>, total: int, all: int}
     */
    public static function listRows(int $start, ?int $limit = Report::PAGE_SIZE): array
    {
        global $DB;
        $where = [getEntitiesRestrictCriteria('c', 'entities_id', '', false), 'c.is_deleted' => 0, 'c.is_template' => 0];
        $from = [
            'FROM'       => self::TABLE . ' AS x',
            'INNER JOIN' => ['glpi_computers AS c' => ['ON' => ['c' => 'id', 'x' => 'computers_id']]],
        ];
        $total = (int) ($DB->request(['COUNT' => 'cpt'] + $from + ['WHERE' => $where])->current()['cpt'] ?? 0);
        $q = ['SELECT' => ['x.computers_id', 'x.reason', 'x.note', 'x.users_id', 'x.date_mod', 'c.name', 'c.serial', 'c.entities_id']]
            + $from + ['WHERE' => $where, 'ORDER' => ['c.name ASC', 'c.id ASC']];
        if ($limit !== null) {
            $q['START'] = max(0, $start);
            $q['LIMIT'] = $limit;
        }
        return ['rows' => iterator_to_array($DB->request($q), false), 'total' => $total, 'all' => $total];
    }

    /** The exception of one Computer, or null. */
    public static function get(int $computersId): ?array
    {
        global $DB;
        $row = $DB->request(['FROM' => self::TABLE, 'WHERE' => ['computers_id' => $computersId]])->current();
        return $row === null ? null : $row;
    }

    /** Adds or replaces the exception of a Computer. The caller checked rights and access. */
    public static function set(int $computersId, int $entitiesId, string $reason, string $note): void
    {
        global $DB;
        $now = date('Y-m-d H:i:s');
        $fields = ['entities_id' => $entitiesId, 'reason' => $reason, 'note' => $note, 'users_id' => (int) Session::getLoginUserID(), 'date_mod' => $now];
        if (self::get($computersId) !== null) {
            $DB->update(self::TABLE, $fields, ['computers_id' => $computersId]);
        } else {
            $DB->insert(self::TABLE, $fields + ['computers_id' => $computersId, 'date_creation' => $now]);
        }
    }

    public static function remove(int $computersId): void
    {
        global $DB;
        $DB->delete(self::TABLE, ['computers_id' => $computersId]);
    }
}
