<?php

namespace GlpiPlugin\Sophosinfo\Sophos;

/**
 * One Sophos endpoint (view=full) -> one row of glpi_plugin_sophosinfo_endpoints, without
 * connections_id / entities_id (stamped by the sync). Pure and shape-tolerant.
 */
final class EndpointMapper
{
    /** Products that make an endpoint "protected" (spec C11), in the order their version is preferred. */
    public const PROTECTION = ['endpointProtection', 'interceptX'];

    public const ID_PATTERN = '/^[A-Za-z0-9-]{1,64}$/';

    /**
     * @param array<mixed> $e
     * @return array<string, mixed>|null null when the record has no usable id
     */
    public static function map(array $e): ?array
    {
        $id = Shape::str($e, 'id', '', 64);
        if (!preg_match(self::ID_PATTERN, $id)) {
            return null;
        }

        $products = [];
        foreach (Shape::objects($e, 'assignedProducts') as $p) {
            $code = Shape::str($p, 'code', '', 64);
            if ($code !== '') {
                $products[$code] = ['version' => Shape::str($p, 'version', '', 64), 'status' => Shape::str($p, 'status', '', 32)];
            }
        }

        $protected = false;
        $version = '';
        foreach (self::PROTECTION as $code) {
            if (($products[$code]['status'] ?? '') === 'installed') {
                $protected = true;
                if ($version === '') {
                    $version = $products[$code]['version'];
                }
            }
        }
        if ($version === '') {
            $version = $products['coreAgent']['version'] ?? '';
        }
        if ($version === '') {
            $version = Shape::str($e, 'agentVersion', '', 64);
        }

        $down = [];
        foreach (Shape::objects($e, 'health.services.serviceDetails') as $s) {
            $st = Shape::str($s, 'status', '', 32);
            $name = Shape::str($s, 'name', '', 100);
            if ($name !== '' && $st !== '' && $st !== 'running') {
                $down[] = $name;
            }
        }

        $type = strtolower(Shape::str($e, 'type', '', 16));
        $isServer = Shape::bool($e, 'os.isServer');

        $productText = [];
        foreach ($products as $code => $p) {
            $productText[] = $code . ':' . $p['version'] . ':' . $p['status'];
        }

        $package = self::package($e);

        $raw = json_encode($e, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);

        return [
            'sophos_id'          => $id,
            'hostname'           => Shape::str($e, 'hostname'),
            'type'               => $type,
            'is_server'          => ($isServer ?? $type === 'server') ? 1 : 0,
            'os_platform'        => Shape::str($e, 'os.platform', '', 32),
            'os_name'            => Shape::str($e, 'os.name'),
            'os_version'         => self::osVersion($e),
            'ipv4'               => self::joined(Shape::strings($e, 'ipv4Addresses'), 1024),
            'macs'               => self::joined(Shape::strings($e, 'macAddresses'), 1024),
            'serial'             => Shape::str($e, 'serialNumber'),
            'agent_version'      => Shape::str($e, 'agentVersion', '', 64) ?: ($products['coreAgent']['version'] ?? ''),
            'products'           => self::joined($productText, 1024, ';'),
            'protection_version' => $version,
            'is_protected'       => $protected ? 1 : 0,
            'package_name'       => $package['name'],
            'package_status'     => $package['status'],
            'is_package_offered' => $package['offered'],
            'health_overall'     => Shape::str($e, 'health.overall', '', 16),
            'health_threats'     => Shape::str($e, 'health.threats.status', '', 16),
            'health_services'    => Shape::str($e, 'health.services.status', '', 16),
            'services_down'      => self::joined($down, 1024, ', '),
            'tamper_enabled'     => self::tri(Shape::bool($e, 'tamperProtectionEnabled')),
            'isolation'          => Shape::str($e, 'isolation.status', '', 16),
            'is_online'          => self::tri(Shape::bool($e, 'online')),
            'group_name'         => Shape::str($e, 'group.name'),
            'person_login'       => Shape::str($e, 'associatedPerson.viaLogin'),
            'is_cloned'          => self::cloned($e) ? 1 : 0,
            'last_seen_at'       => Shape::time($e, 'lastSeenAt'),
            'registered_at'      => Shape::time($e, 'registeredAt'),
            'raw'                => $raw === false ? '' : $raw,
        ];
    }

    /** "server" when Sophos says the endpoint is a server (type), else "workstation". */
    public static function kindOf(array $row): string
    {
        return ($row['type'] ?? '') === 'server' ? 'server' : 'workstation';
    }

    /** Sophos type and os.isServer disagree (spec §11: shown under Servers with a note). */
    public static function typeMismatch(array $row): bool
    {
        return (($row['type'] ?? '') === 'server') !== ((int) ($row['is_server'] ?? 0) === 1);
    }

    /**
     * The protection package Sophos assigned to the endpoint (its licence package: "XDR", "XDR Sensor", ...),
     * from `deviceSoftware.protection`, or its older twin `packages.protection`. `offered` says whether the
     * assigned package is still one the tenant can assign (available[]): 0 = a package no longer offered,
     * NULL = nothing assigned or no list to compare with.
     *
     * @return array{name: string, status: string, offered: ?int}
     */
    public static function package(array $e): array
    {
        $base = is_array(Shape::get($e, 'deviceSoftware.protection')) ? 'deviceSoftware.protection' : 'packages.protection';
        $assigned = Shape::str($e, $base . '.assignedId', '', 64);
        $offered = null;
        if ($assigned !== '' && is_array(Shape::get($e, $base . '.available'))) {
            $ids = array_map(static fn (array $a): string => Shape::str($a, 'id', '', 64), Shape::objects($e, $base . '.available'));
            $offered = in_array($assigned, $ids, true) ? 1 : 0;
        }
        return [
            'name'    => Shape::str($e, $base . '.name', '', 64),
            'status'  => Shape::str($e, $base . '.status', '', 16),
            'offered' => $offered,
        ];
    }

    private static function osVersion(array $e): string
    {
        $parts = [];
        foreach (['os.majorVersion', 'os.minorVersion', 'os.build'] as $p) {
            $v = Shape::str($e, $p, '', 20);
            if ($v === '') {
                break;
            }
            $parts[] = $v;
        }
        return mb_substr(implode('.', $parts), 0, 64);
    }

    /** `cloned` is an object in the API ({"isCloned": true, ...}); accept a plain boolean as well. */
    private static function cloned(array $e): bool
    {
        return Shape::bool($e, 'cloned') === true || Shape::bool($e, 'cloned.isCloned') === true;
    }

    private static function tri(?bool $b): ?int
    {
        return $b === null ? null : ($b ? 1 : 0);
    }

    /** @param list<string> $items */
    private static function joined(array $items, int $max, string $sep = ','): string
    {
        $out = '';
        foreach (array_values(array_unique($items)) as $i => $item) {
            $next = $i === 0 ? $item : $out . $sep . $item;
            if (mb_strlen($next) > $max) {
                break;
            }
            $out = $next;
        }
        return $out;
    }
}
