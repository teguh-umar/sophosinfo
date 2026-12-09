<?php

namespace GlpiPlugin\Sophosinfo\Tickets;

use GlpiPlugin\Sophosinfo\Antivirus\AvPlan;

/**
 * Per-Computer Sophos findings, for tickets a person creates by hand (0.3.0). Pure.
 *
 * Each ticket has a row in glpi_plugin_sophosinfo_tickets (Computer, finding, ticket). While that
 * ticket is open (not deleted, not solved or closed) the finding offers a link to it instead of
 * a second "Create ticket" button.
 */
final class FindingPlan
{
    /** Finding keys, in display order. */
    public const FINDINGS = ['health_bad', 'alert_high', 'tamper_off', 'no_package', 'stale'];

    /** @return array<string, string> key => short label for titles and the Setup page */
    public static function labels(): array
    {
        return [
            'health_bad' => __('Health bad', 'sophosinfo'),
            'alert_high' => __('Open high-severity alert', 'sophosinfo'),
            'tamper_off' => __('Tamper protection off', 'sophosinfo'),
            'no_package' => __('No protection package', 'sophosinfo'),
            'stale'      => __('Not seen recently', 'sophosinfo'),
        ];
    }

    /**
     * Findings per Computer, judged on its most recently seen linked endpoint (as its Antivirus row);
     * alert_high on any of its linked endpoints.
     *
     * @param list<array<string, mixed>> $linked rows: computers_id, id, connections_id, sophos_id, health_overall,
     *   last_seen_at, tamper_enabled, package_status
     * @param array<string, int> $highAlerts "connections_id|sophos_id" => open high alerts
     * @return array<int, array{findings: list<string>, endpoint: array<string, mixed>, high: int}>
     */
    public static function findings(array $linked, array $highAlerts, string $staleCut): array
    {
        $high = [];
        foreach ($linked as $e) {
            $cid = (int) $e['computers_id'];
            $high[$cid] = ($high[$cid] ?? 0) + (int) ($highAlerts[(int) $e['connections_id'] . '|' . (string) $e['sophos_id']] ?? 0);
        }
        $out = [];
        foreach (AvPlan::chooseEndpoints($linked) as $cid => $e) {
            $f = [];
            if ((string) ($e['health_overall'] ?? '') === 'bad') {
                $f[] = 'health_bad';
            }
            if (($high[$cid] ?? 0) > 0) {
                $f[] = 'alert_high';
            }
            if (($e['tamper_enabled'] ?? null) !== null && (int) $e['tamper_enabled'] === 0) {
                $f[] = 'tamper_off';
            }
            if ((string) ($e['package_status'] ?? '') === 'unassigned') {
                $f[] = 'no_package';
            }
            $seen = $e['last_seen_at'] ?? null;
            if ($seen === null || $seen === '' || (string) $seen < $staleCut) {
                $f[] = 'stale';
            }
            $out[(int) $cid] = ['findings' => $f, 'endpoint' => $e, 'high' => (int) ($high[$cid] ?? 0)];
        }
        return $out;
    }

    /** Ticket externalid: Computer, finding and the plugin row id (unique per ticket the plugin made). */
    public static function externalId(int $computersId, string $finding, int $rowId): string
    {
        return 'sophosinfo:' . $computersId . ':' . $finding . ':' . $rowId;
    }

    /**
     * Title and HTML body of a ticket. No user login, IP or Sophos id.
     *
     * @param array<string, mixed> $endpoint the chosen endpoint row
     * @return array{name: string, content: string}
     */
    public static function text(string $finding, string $computerName, array $endpoint, int $high, int $staleDays): array
    {
        $label = self::labels()[$finding] ?? $finding;
        $h = static fn ($s): string => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        $tamper = ($endpoint['tamper_enabled'] ?? null) === null ? '-' : ((int) $endpoint['tamper_enabled'] === 1 ? __('on', 'sophosinfo') : __('off', 'sophosinfo'));
        $rows = [
            __('Finding', 'sophosinfo')             => $label,
            __('Computer')                          => $computerName,
            __('Sophos hostname', 'sophosinfo')     => (string) ($endpoint['hostname'] ?? ''),
            __('Health', 'sophosinfo')              => (string) ($endpoint['health_overall'] ?? '') !== '' ? (string) $endpoint['health_overall'] : '-',
            __('Last seen', 'sophosinfo')           => (string) ($endpoint['last_seen_at'] ?? '-'),
            __('Tamper protection', 'sophosinfo')   => $tamper,
            __('Protection package', 'sophosinfo')  => (string) ($endpoint['package_status'] ?? '') !== '' ? (string) $endpoint['package_status'] : '-',
            __('Open high-severity alerts', 'sophosinfo') => (string) $high,
        ];
        $body = '<p>' . $h(sprintf(__('Sophos Central reports "%1$s" on %2$s.', 'sophosinfo'), $label, $computerName)) . '</p><ul>';
        foreach ($rows as $k => $v) {
            $body .= '<li><strong>' . $h($k) . ':</strong> ' . $h($v) . '</li>';
        }
        $body .= '</ul><p>' . $h(sprintf(
            __('Created from Sophos Info. Values as of the last synchronisation; "not seen recently" means more than %d days.', 'sophosinfo'),
            $staleDays
        )) . '</p>';
        return ['name' => sprintf(__('Sophos: %1$s - %2$s', 'sophosinfo'), $label, $computerName), 'content' => $body];
    }
}
