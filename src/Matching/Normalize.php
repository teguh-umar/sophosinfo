<?php

namespace GlpiPlugin\Sophosinfo\Matching;

/**
 * Pure normalisers for the correlation keys (spec §8). The same function is applied to the Sophos
 * side and the GLPI side, so a key matches only when both normalise to the same non-empty value.
 * An empty result means "not a usable key".
 */
final class Normalize
{
    /** Serials that identify nothing (spec §8 step 2); compared case-insensitively, after trimming. */
    public const PLACEHOLDER_SERIALS = [
        'to be filled by o.e.m.', 'to be filled by oem', 'system serial number', 'default string',
        'chassis serial number', 'not specified', 'not applicable', 'none', 'n/a', 'na', 'null',
        'invalid', 'unknown', 'serial', '0', '123456789', '1234567890', 'oem', 'o.e.m.',
    ];

    /** Lower-case, trimmed, domain suffix removed ("PC-01.example.org" -> "pc-01"). An IP is not a hostname. */
    public static function hostname(string $name): string
    {
        $n = strtolower(trim($name));
        if ($n === '' || filter_var($n, FILTER_VALIDATE_IP) !== false) {
            return '';
        }
        $n = explode('.', $n, 2)[0];
        $n = rtrim($n, '$');
        return preg_match('/^[a-z0-9][a-z0-9_-]*$/', $n) ? $n : '';
    }

    /**
     * Trimmed serial, or '' for a placeholder, a run of one repeated character ("0000", "XXXX"),
     * or a value shorter than 3 characters.
     *
     * @param list<string> $extra the admin's extra placeholders
     */
    public static function serial(string $serial, array $extra = []): string
    {
        $s = trim($serial);
        if (strlen($s) < 3) {
            return '';
        }
        $l = strtolower($s);
        $placeholders = array_merge(self::PLACEHOLDER_SERIALS, array_map(static fn ($x) => strtolower(trim((string) $x)), $extra));
        if (in_array($l, $placeholders, true) || preg_match('/^(.)\1*$/', $l)) {
            return '';
        }
        return $s;
    }

    /** "00-00-5E-00-53-01" / "00005e005301" -> "00:00:5e:00:53:01"; '' for all-zero, broadcast or junk. */
    public static function mac(string $mac): string
    {
        $hex = strtolower((string) preg_replace('/[^0-9A-Fa-f]/', '', $mac));
        if (strlen($hex) !== 12 || strlen((string) preg_replace('/[^0-9A-Fa-f:\-. ]/', '', $mac)) !== strlen(trim($mac))) {
            return '';
        }
        if ($hex === '000000000000' || $hex === 'ffffffffffff') {
            return '';
        }
        return implode(':', str_split($hex, 2));
    }

    /** A routable-looking IPv4 address; '' for junk, loopback, link-local, 0.0.0.0 and broadcast. */
    public static function ipv4(string $ip): string
    {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            return '';
        }
        if (
            str_starts_with($ip, '127.') || str_starts_with($ip, '169.254.')
            || $ip === '0.0.0.0' || $ip === '255.255.255.255'
        ) {
            return '';
        }
        return $ip;
    }

    /**
     * Splits a stored list column ("a,b,c") and normalises each entry with $fn; empties dropped.
     *
     * @param callable(string): string $fn
     * @return list<string>
     */
    public static function listOf(string $joined, callable $fn): array
    {
        $out = [];
        foreach (explode(',', $joined) as $part) {
            $v = $fn($part);
            if ($v !== '') {
                $out[$v] = $v;
            }
        }
        return array_values($out);
    }
}
