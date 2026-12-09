<?php

namespace GlpiPlugin\Sophosinfo\Tickets;

use CommonITILActor;
use CommonITILObject;
use Glpi\DBAL\QueryExpression;
use GlpiPlugin\Sophosinfo\Config;
use GlpiPlugin\Sophosinfo\Kind;
use GlpiPlugin\Sophosinfo\Report;
use Session;
use Ticket;
use Ticket_User;
use TicketTemplate;
use TicketTemplatePredefinedField;

/**
 * Tickets a person creates from a Sophos finding (0.3.0). Needs GLPI and a session.
 *
 * - Reads are restricted to the session's entities (Computer entity).
 * - A ticket is created only for a finding that still holds at the last synchronisation, on a
 *   Computer the user may read, by a user with the Ticket CREATE right, and only when no open
 *   ticket from this plugin exists for the same Computer and finding.
 * - Every ticket gets a row in glpi_plugin_sophosinfo_tickets (Computer, finding, ticket); the
 *   externalid carries that row id.
 * - The plugin never edits, solves or closes a ticket.
 */
final class TicketService
{
    public const TABLE = 'glpi_plugin_sophosinfo_tickets';
    /** GLPI ticket statuses that count as open: new, assigned, planned, waiting. */
    public const OPEN_STATUSES = [1, 2, 3, 4];

    /**
     * Current findings per Computer the session may see.
     *
     * @param int|null $computersId one Computer, or all
     * @return array<int, array{findings: list<string>, endpoint: array<string, mixed>, high: int, name: string, entities_id: int, kind: string}>
     */
    public static function computerFindings(?int $computersId = null): array
    {
        global $DB;
        $where = [
            'm.status'       => ['linked', 'manual'],
            'c.is_deleted'   => 0,
            'c.is_template'  => 0,
            getEntitiesRestrictCriteria('c', 'entities_id', '', true),
        ];
        if ($computersId !== null) {
            $where['m.computers_id'] = $computersId;
        }
        $linked = iterator_to_array($DB->request([
            'SELECT'     => ['e.id', 'e.connections_id', 'e.sophos_id', 'e.hostname', 'e.type', 'e.is_server', 'e.health_overall', 'e.last_seen_at',
                'e.tamper_enabled', 'e.package_status', 'm.computers_id', 'c.name AS computer_name', 'c.entities_id AS computer_entity'],
            'FROM'       => Report::M . ' AS m',
            'INNER JOIN' => [
                Report::E . ' AS e'   => ['ON' => ['e' => 'sophos_id', 'm' => 'sophos_id', ['AND' => ['e.connections_id' => new QueryExpression($DB->quoteName('m.connections_id'))]]]],
                'glpi_computers AS c' => ['ON' => ['c' => 'id', 'm' => 'computers_id']],
            ],
            'WHERE'      => $where,
        ]), false);
        if ($linked === []) {
            return [];
        }
        $high = [];
        $alertWhere = ['severity' => 'high'];
        if ($computersId !== null) {
            $alertWhere['endpoint_sophos_id'] = array_values(array_unique(array_map(static fn ($e) => (string) $e['sophos_id'], $linked)));
        }
        foreach ($DB->request([
            'SELECT'  => ['connections_id', 'endpoint_sophos_id', new QueryExpression('COUNT(*) AS ' . $DB->quoteName('cpt'))],
            'FROM'    => Report::A,
            'WHERE'   => $alertWhere,
            'GROUPBY' => ['connections_id', 'endpoint_sophos_id'],
        ]) as $a) {
            $high[(int) $a['connections_id'] . '|' . (string) $a['endpoint_sophos_id']] = (int) $a['cpt'];
        }
        $meta = [];
        foreach ($linked as $e) {
            $meta[(int) $e['computers_id']] = ['name' => (string) $e['computer_name'], 'entities_id' => (int) $e['computer_entity']];
        }
        $out = [];
        foreach (FindingPlan::findings($linked, $high, Report::staleCut(time(), Config::staleDays())) as $cid => $f) {
            $isServer = (string) ($f['endpoint']['type'] ?? '') === 'server' || (int) ($f['endpoint']['is_server'] ?? 0) === 1;
            $out[$cid] = $f + $meta[$cid] + ['kind' => $isServer ? Kind::SERVER : Kind::WORKSTATION];
        }
        return $out;
    }

    /**
     * Open plugin tickets: "computers_id|finding" => tickets_id (the newest when several).
     *
     * @param list<int>|null $computerIds null = all
     * @return array<string, int>
     */
    public static function openTickets(?array $computerIds = null): array
    {
        global $DB;
        $where = ['k.is_deleted' => 0, 'k.status' => self::OPEN_STATUSES, 't.tickets_id' => ['>', 0]];
        if ($computerIds !== null) {
            if ($computerIds === []) {
                return [];
            }
            $where['t.computers_id'] = $computerIds;
        }
        $out = [];
        foreach ($DB->request([
            'SELECT'     => ['t.computers_id', 't.finding', 't.tickets_id'],
            'FROM'       => self::TABLE . ' AS t',
            'INNER JOIN' => ['glpi_tickets AS k' => ['ON' => ['t' => 'tickets_id', 'k' => 'id']]],
            'WHERE'      => $where,
            'ORDER'      => ['t.tickets_id ASC'],
        ]) as $r) {
            $out[(int) $r['computers_id'] . '|' . (string) $r['finding']] = (int) $r['tickets_id'];
        }
        return $out;
    }

    /**
     * Flat list for Coverage: one row per Computer and finding, sorted by Computer name.
     *
     * @return list<array{computers_id: int, name: string, finding: string, kind: string, endpoint: array<string, mixed>, high: int, tickets_id: int}>
     */
    public static function findingRows(string $kind, string $finding = ''): array
    {
        $all = self::computerFindings();
        $open = self::openTickets(array_keys($all));
        $rows = [];
        foreach ($all as $cid => $c) {
            if ($kind !== Kind::ALL && $c['kind'] !== $kind) {
                continue;
            }
            foreach ($c['findings'] as $f) {
                if ($finding !== '' && $f !== $finding) {
                    continue;
                }
                $rows[] = ['computers_id' => (int) $cid, 'name' => $c['name'], 'finding' => $f, 'kind' => $c['kind'],
                    'endpoint' => $c['endpoint'], 'high' => $c['high'], 'tickets_id' => (int) ($open[$cid . '|' . $f] ?? 0)];
            }
        }
        usort($rows, static fn (array $a, array $b): int => [strtolower($a['name']), $a['computers_id'], array_search($a['finding'], FindingPlan::FINDINGS, true)]
            <=> [strtolower($b['name']), $b['computers_id'], array_search($b['finding'], FindingPlan::FINDINGS, true)]);
        return $rows;
    }

    /** May the session create a ticket from a finding? */
    public static function canCreate(): bool
    {
        return Session::haveRight('ticket', CREATE);
    }

    /**
     * Creates the ticket for one Computer and finding.
     *
     * @return array{ok: bool, tickets_id: int, message: string}
     */
    public static function create(int $computersId, string $finding): array
    {
        global $DB;
        $fail = static fn (string $m): array => ['ok' => false, 'tickets_id' => 0, 'message' => $m];

        if (!self::canCreate()) {
            return $fail(__('You may not create tickets.', 'sophosinfo'));
        }
        if (!in_array($finding, FindingPlan::FINDINGS, true)) {
            return $fail(__('Unknown finding.', 'sophosinfo'));
        }
        $computer = new \Computer();
        if ($computersId <= 0 || !$computer->getFromDB($computersId) || !$computer->can($computersId, READ)) {
            return $fail(__('No such Computer, or you may not see it.', 'sophosinfo'));
        }
        $current = self::computerFindings($computersId)[$computersId] ?? null;
        if ($current === null || !in_array($finding, $current['findings'], true)) {
            return $fail(__('Sophos no longer reports this finding for the Computer (last synchronisation). No ticket was created.', 'sophosinfo'));
        }
        $existing = self::openTickets([$computersId])[$computersId . '|' . $finding] ?? 0;
        if ($existing > 0) {
            return ['ok' => true, 'tickets_id' => $existing, 'message' => sprintf(__('Ticket #%d is already open for this finding.', 'sophosinfo'), $existing)];
        }

        $templateId = Config::ticketTemplate();
        $predefined = [];
        $mandatory = [];
        if ($templateId > 0) {
            $tt = new TicketTemplate();
            if ($tt->getFromDBWithData($templateId)) {
                $predefined = (new TicketTemplatePredefinedField())->getPredefinedFields($templateId, true);
                $mandatory = (array) $tt->mandatory;
            } else {
                $templateId = 0;
            }
        }

        $now = date('Y-m-d H:i:s');
        $entity = (int) $computer->fields['entities_id'];
        $DB->insert(self::TABLE, ['computers_id' => $computersId, 'entities_id' => $entity, 'finding' => $finding, 'tickets_id' => 0,
            'users_id' => (int) Session::getLoginUserID(), 'date_creation' => $now, 'date_mod' => $now]);
        $rowId = (int) $DB->insertId();

        $text = FindingPlan::text($finding, (string) $computer->fields['name'], $current['endpoint'], $current['high'], Config::staleDays());
        $input = TicketInput::build($predefined, [
            'name'        => $text['name'],
            'content'     => $text['content'],
            'type'        => Ticket::INCIDENT_TYPE,
            'entities_id' => $entity,
            'items_id'    => ['Computer' => [$computersId]],
            'externalid'  => FindingPlan::externalId($computersId, $finding, $rowId),
        ] + ($templateId > 0 ? ['tickettemplates_id' => $templateId] : []));
        $missing = TicketInput::missingMandatory($input, $mandatory);
        if ($missing !== []) {
            $DB->delete(self::TABLE, ['id' => $rowId]);
            return $fail(sprintf(__('The ticket template requires fields this page cannot fill: %s. Set them as predefined fields in the template.', 'sophosinfo'), implode(', ', $missing)));
        }
        [$add, $technicians] = TicketInput::split($input);

        $ticket = new Ticket();
        $id = (int) $ticket->add($add);
        if ($id <= 0) {
            $DB->delete(self::TABLE, ['id' => $rowId]);
            return $fail(__('GLPI did not create the ticket.', 'sophosinfo'));
        }
        $DB->update(self::TABLE, ['tickets_id' => $id, 'date_mod' => date('Y-m-d H:i:s')], ['id' => $rowId]);
        foreach ($technicians as $u) {
            (new Ticket_User())->add(['tickets_id' => $id, 'users_id' => $u, 'type' => CommonITILActor::ASSIGN]);
        }
        return ['ok' => true, 'tickets_id' => $id, 'message' => sprintf(__('Ticket #%d created.', 'sophosinfo'), $id)];
    }

    /**
     * Open plugin tickets in the given entities (no session restriction), for Api::ticketSummary().
     *
     * @param list<int> $entityIds
     * @return list<array{tickets_id: int, finding: string, opened_at: string, status: int}>
     */
    public static function openInEntities(array $entityIds): array
    {
        global $DB;
        if ($entityIds === []) {
            return [];
        }
        $out = [];
        foreach ($DB->request([
            'SELECT'     => ['t.tickets_id', 't.finding', 'k.date AS opened_at', 'k.status'],
            'FROM'       => self::TABLE . ' AS t',
            'INNER JOIN' => ['glpi_tickets AS k' => ['ON' => ['t' => 'tickets_id', 'k' => 'id']]],
            'WHERE'      => ['t.entities_id' => $entityIds, 'k.is_deleted' => 0, 'k.status' => self::OPEN_STATUSES, 't.tickets_id' => ['>', 0]],
            'ORDER'      => ['k.date DESC', 't.tickets_id DESC'],
        ]) as $r) {
            $out[] = ['tickets_id' => (int) $r['tickets_id'], 'finding' => (string) $r['finding'], 'opened_at' => (string) $r['opened_at'], 'status' => (int) $r['status']];
        }
        return $out;
    }
}
