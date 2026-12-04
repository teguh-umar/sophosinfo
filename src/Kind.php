<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Pure: the Servers | Workstations | All switch (spec §11, D7). The open list lives in the URL as a
 * short key (`?kind=server|workstation|all`), WAF-safe; anything else falls back to the default.
 *
 * Split by the Sophos endpoint type. An endpoint whose type and os.isServer disagree is listed
 * under Servers (with a note), never lost between the two lists.
 */
final class Kind
{
    public const SERVER      = 'server';
    public const WORKSTATION = 'workstation';
    public const ALL         = 'all';
    public const KEYS        = [self::SERVER, self::WORKSTATION, self::ALL];

    public static function from(mixed $value, string $default = self::SERVER): string
    {
        return is_string($value) && in_array($value, self::KEYS, true) ? $value : $default;
    }

    /**
     * WHERE criteria on an endpoints table (alias prefix e.g. "e.").
     *
     * @return array<int|string, mixed>
     */
    public static function endpointCriteria(string $kind, string $prefix = ''): array
    {
        return match ($kind) {
            self::SERVER      => ['OR' => [$prefix . 'type' => 'server', $prefix . 'is_server' => 1]],
            self::WORKSTATION => ['NOT' => [$prefix . 'type' => 'server'], $prefix . 'is_server' => 0],
            default           => [],
        };
    }

    /**
     * WHERE criteria on the alerts table: by the type Sophos gives the alert's endpoint.
     * Tenant-level alerts (no endpoint) appear under All only.
     *
     * @return array<string, mixed>
     */
    public static function alertCriteria(string $kind, string $prefix = ''): array
    {
        return match ($kind) {
            self::SERVER      => [$prefix . 'endpoint_type' => 'server'],
            self::WORKSTATION => [$prefix . 'endpoint_type' => 'computer'],
            default           => [],
        };
    }

    public static function label(string $kind): string
    {
        return match ($kind) {
            self::SERVER      => __('Servers', 'sophosinfo'),
            self::WORKSTATION => __('Workstations', 'sophosinfo'),
            default           => __('All'),
        };
    }

    /**
     * The three buttons, each a real URL keeping the page's other fixed-key parameters.
     *
     * @param array<string, scalar> $keep other parameters (fixed keys only)
     * @return list<array{key: string, label: string, url: string, active: bool}>
     */
    public static function buttons(string $current, array $keep = []): array
    {
        $out = [];
        foreach (self::KEYS as $k) {
            $out[] = [
                'key'    => $k,
                'label'  => self::label($k),
                'url'    => '?' . http_build_query(['kind' => $k] + array_diff_key($keep, ['kind' => 1, 'start' => 1])),
                'active' => $k === $current,
            ];
        }
        return $out;
    }
}
