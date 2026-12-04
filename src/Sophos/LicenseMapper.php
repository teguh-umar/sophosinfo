<?php

namespace GlpiPlugin\Sophosinfo\Sophos;

/**
 * One Sophos licence -> one row of glpi_plugin_sophosinfo_licenses (without connections_id /
 * entities_id). Pure and shape-tolerant. `covers` is only a default (spec C12): an admin's choice
 * (is_covers_locked) is kept by the sync.
 */
final class LicenseMapper
{
    public const COVERS = ['workstation', 'server', 'both', 'none'];

    /**
     * @param array<mixed> $l
     * @return array<string, mixed>|null null when the record has no usable id
     */
    public static function map(array $l): ?array
    {
        $id = Shape::str($l, 'id', '', 64);
        if (!preg_match(EndpointMapper::ID_PATTERN, $id)) {
            return null;
        }
        $name = Shape::str($l, 'product.name');
        $code = Shape::str($l, 'product.code', '', 64);
        $raw = json_encode($l, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        $qty = Shape::int($l, 'quantity');
        $use = Shape::int($l, 'usage.current.count');

        return [
            'sophos_id'    => $id,
            'identifier'   => Shape::str($l, 'licenseIdentifier', '', 64),
            'product_code' => $code,
            'product_name' => $name,
            'type'         => Shape::str($l, 'type', '', 32),
            'quantity'     => $qty !== null && $qty >= 0 ? $qty : null,
            'usage_count'  => $use !== null && $use >= 0 ? $use : null,
            'usage_at'     => self::day($l, 'usage.current.date') ?? Shape::time($l, 'usage.current.collectedAt'),
            'start_at'     => self::day($l, 'startDate'),
            'end_at'       => self::day($l, 'endDate'),
            'is_perpetual' => Shape::bool($l, 'perpetual') === true ? 1 : 0,
            'is_unlimited' => Shape::bool($l, 'unlimited') === true ? 1 : 0,
            'covers'       => self::defaultCovers($name . ' ' . $code . ' ' . Shape::str($l, 'product.genericCode', '', 64)),
            'raw'          => $raw === false ? '' : $raw,
        ];
    }

    /** "server" when the product says Server, else "workstation". Shown in Setup and overridable. */
    public static function defaultCovers(string $text): string
    {
        return preg_match('/server/i', $text) ? 'server' : 'workstation';
    }

    /**
     * A licence date. Date-only values ("2027-06-30") are calendar days, not instants: kept as that
     * day at 00:00 without a timezone shift. Full timestamps go through Shape::time. 2038+ is NULL.
     */
    public static function day(array $l, string $path): ?string
    {
        $v = Shape::get($l, $path);
        if (is_string($v) && preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', trim($v), $m)) {
            if (!checkdate((int) $m[2], (int) $m[3], (int) $m[1]) || (int) $m[1] < 1971 || trim($v) >= '2038-01-19') {
                return null;
            }
            return trim($v) . ' 00:00:00';
        }
        return Shape::time($l, $path);
    }
}
