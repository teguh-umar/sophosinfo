<?php

namespace GlpiPlugin\Sophosinfo\Sophos;

/**
 * Shape-tolerant readers for vendor JSON (hub §4): a missing key, a null, or a value of the wrong
 * type gives the default, never a warning. Paths are dot-separated ("health.services.status").
 */
final class Shape
{
    /** @param array<mixed> $data */
    public static function get(array $data, string $path): mixed
    {
        $cur = $data;
        foreach (explode('.', $path) as $key) {
            if (!is_array($cur) || !array_key_exists($key, $cur)) {
                return null;
            }
            $cur = $cur[$key];
        }
        return $cur;
    }

    /** @param array<mixed> $data */
    public static function str(array $data, string $path, string $default = '', int $max = 255): string
    {
        $v = self::get($data, $path);
        if (is_string($v)) {
            $s = trim($v);
        } elseif (is_int($v) || is_float($v)) {
            $s = (string) $v;
        } else {
            return $default;
        }
        return mb_substr($s, 0, $max);
    }

    /** @param array<mixed> $data */
    public static function int(array $data, string $path): ?int
    {
        $v = self::get($data, $path);
        if (is_int($v)) {
            return $v;
        }
        if (is_float($v) && is_finite($v)) {
            return (int) $v;
        }
        if (is_string($v) && preg_match('/^-?\d{1,18}$/', trim($v))) {
            return (int) trim($v);
        }
        return null;
    }

    /** True / false only for real booleans (and 0/1, "true"/"false"); anything else is unknown (null). */
    public static function bool(array $data, string $path): ?bool
    {
        $v = self::get($data, $path);
        return match (true) {
            is_bool($v)                     => $v,
            $v === 1, $v === '1', $v === 'true'  => true,
            $v === 0, $v === '0', $v === 'false' => false,
            default                         => null,
        };
    }

    /**
     * A list of arrays (objects); non-array entries are dropped.
     *
     * @param array<mixed> $data
     * @return list<array<mixed>>
     */
    public static function objects(array $data, string $path): array
    {
        $v = self::get($data, $path);
        if (!is_array($v)) {
            return [];
        }
        return array_values(array_filter($v, 'is_array'));
    }

    /**
     * A list of scalar strings; anything else is dropped.
     *
     * @param array<mixed> $data
     * @return list<string>
     */
    public static function strings(array $data, string $path): array
    {
        $v = self::get($data, $path);
        if (!is_array($v)) {
            return [];
        }
        $out = [];
        foreach ($v as $item) {
            if (is_string($item) && trim($item) !== '') {
                $out[] = trim($item);
            }
        }
        return $out;
    }

    /**
     * An ISO-8601 time (UTC unless it says otherwise) as 'Y-m-d H:i:s' in the PHP (GLPI) timezone,
     * which is how GLPI writes every TIMESTAMP, or null. TIMESTAMP ends 2038-01-19: a later date
     * (a vendor "never" policy date) is stored as NULL, never clamped (hub §4 rule 2e). Times
     * before 1970-01-02 are NULL as well.
     */
    public static function time(array $data, string $path): ?string
    {
        $v = self::get($data, $path);
        if (!is_string($v) || trim($v) === '') {
            return null;
        }
        try {
            $d = new \DateTimeImmutable(trim($v), new \DateTimeZone('UTC'));
        } catch (\Exception) {
            return null;
        }
        $ts = $d->getTimestamp();
        if ($ts < 86400 || $ts >= 2147483647) {
            return null;
        }
        return $d->setTimezone(new \DateTimeZone(date_default_timezone_get()))->format('Y-m-d H:i:s');
    }
}
