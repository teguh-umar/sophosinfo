<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Pure rules for a Connection row posted from a form: no GLPI, no DB.
 *
 * - The client secret is encrypted before it can reach the table; a blank submit keeps the stored
 *   value (the form never renders it, so blank is the normal case on every edit).
 * - Tenant id, id type and region host come only from Sophos `whoami` (spec C1): a form can never
 *   set them, and new credentials clear them so the next run asks `whoami` again.
 * - Sync bookkeeping is written by the cron, never by a form.
 */
final class ConnectionInput
{
    /** Columns only the plugin itself writes (whoami / sync), dropped from every posted input. */
    public const SERVER_OWNED = [
        'tenant_id', 'id_type', 'region_host',
        'last_sync_start', 'last_sync_end', 'last_sync_status', 'last_sync_reason', 'last_counts',
        'events_cursor', 'events_at', 'events_reason',
    ];

    /** Sophos client ids are UUIDs; accept the general shape, never a URL or free text. */
    private const CLIENT_ID_PATTERN = '/^[A-Za-z0-9][A-Za-z0-9-]{7,63}$/';
    private const NAME_MAX = 255;
    private const SECRET_MAX = 512;

    /**
     * Save-time rules. Update posts may omit fields, so the stored row fills the gaps.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $stored the current row (empty on add)
     * @return list<string>
     */
    public static function errors(array $input, array $stored): array
    {
        $errors = [];

        $name = trim((string) ($input['name'] ?? $stored['name'] ?? ''));
        if ($name === '') {
            $errors[] = __('The connection name is required.', 'sophosinfo');
        } elseif (mb_strlen($name) > self::NAME_MAX) {
            $errors[] = sprintf(__('The connection name may be at most %d characters.', 'sophosinfo'), self::NAME_MAX);
        }

        $client = trim((string) ($input['client_id'] ?? $stored['client_id'] ?? ''));
        if ($client === '') {
            $errors[] = __('The client ID is required.', 'sophosinfo');
        } elseif (!preg_match(self::CLIENT_ID_PATTERN, $client)) {
            $errors[] = __('The client ID may only contain letters, digits and hyphens.', 'sophosinfo');
        }

        $posted = trim((string) ($input['client_secret'] ?? ''));
        if ($posted === '' && (string) ($stored['client_secret'] ?? '') === '') {
            $errors[] = __('The client secret is required.', 'sophosinfo');
        } elseif (strlen($posted) > self::SECRET_MAX) {
            $errors[] = sprintf(__('The client secret may be at most %d characters.', 'sophosinfo'), self::SECRET_MAX);
        }

        return $errors;
    }

    /**
     * @param array<string, mixed> $input  posted values
     * @param array<string, mixed> $stored the current row (empty on add)
     * @param (callable(string): string)|null $encrypt defaults to GLPIKey
     * @return array<string, mixed> the input to persist
     */
    public static function prepare(array $input, array $stored, ?callable $encrypt = null): array
    {
        foreach (self::SERVER_OWNED as $key) {
            unset($input[$key]);
        }

        // Store exactly what errors() validated: the trimmed value. Absent (or null) keys stay absent.
        foreach (['name', 'client_id'] as $key) {
            if (($input[$key] ?? null) === null) {
                unset($input[$key]);
            } else {
                $input[$key] = trim((string) $input[$key]);
            }
        }

        $posted = trim((string) ($input['client_secret'] ?? ''));
        $client_changed = isset($input['client_id']) && $input['client_id'] !== (string) ($stored['client_id'] ?? '');

        if ($posted === '') {
            // Same value as stored: GLPI sees no change, so no history line is written.
            $input['client_secret'] = (string) ($stored['client_secret'] ?? '');
        } else {
            $encrypt ??= static fn (string $secret): string => (new \GLPIKey())->encrypt($secret);
            $input['client_secret'] = $encrypt($posted);
        }

        // New credentials may belong to another tenant: forget what whoami said for the old ones.
        if ($stored !== [] && ($client_changed || $posted !== '')) {
            $input['tenant_id']   = '';
            $input['id_type']     = '';
            $input['region_host'] = '';
        }

        return $input;
    }
}
