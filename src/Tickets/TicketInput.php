<?php

namespace GlpiPlugin\Sophosinfo\Tickets;

/**
 * Builds a ticket's add input from its template's predefined fields (0.3.0; the suite pattern of
 * backupinfo 0.4.0). GLPI 11 applies predefined fields in the form only, not on a code add, so they
 * are merged here: category, actors, urgency... come from the template, the plugin's own keys win.
 * A template's mandatory fields are enforced only for keys in the input, so they are checked here. Pure.
 */
final class TicketInput
{
    /** Keys the plugin always sets itself. */
    private const OWN = ['name', 'content', 'type', 'entities_id', 'items_id', 'status', 'externalid'];

    /**
     * @param array<string, mixed> $predefined template field => value
     * @param array<string, mixed> $own
     * @return array<string, mixed>
     */
    public static function build(array $predefined, array $own): array
    {
        return $own + array_diff_key($predefined, array_flip(self::OWN));
    }

    /**
     * Assigned technicians are linked after the add, so they are not lost to the add's own actor handling.
     *
     * @param array<string, mixed> $input
     * @return array{0: array<string, mixed>, 1: list<int>}
     */
    public static function split(array $input): array
    {
        $raw = $input['_users_id_assign'] ?? null;
        $techs = [];
        foreach (is_array($raw) ? $raw : ($raw === null ? [] : [$raw]) as $u) {
            if ((int) $u > 0) {
                $techs[] = (int) $u;
            }
        }
        unset($input['_users_id_assign']);
        return [$input, $techs];
    }

    /**
     * Mandatory template fields the input leaves empty. 'content' and 'name' are always filled here.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $mandatory field => anything
     * @return list<string>
     */
    public static function missingMandatory(array $input, array $mandatory): array
    {
        $missing = [];
        foreach (array_keys($mandatory) as $field) {
            $field = (string) $field;
            if ($field === 'items_id' && !empty($input['items_id'])) {
                continue;
            }
            $value = $input[$field] ?? null;
            if ($value === null || $value === '' || $value === 0 || $value === '0' || $value === []) {
                $missing[] = $field;
            }
        }
        return $missing;
    }
}
