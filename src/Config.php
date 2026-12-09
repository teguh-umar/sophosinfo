<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Plugin-wide settings (GLPI config context "plugin:sophosinfo"). Validation is pure and runs
 * before anything is stored, so a bad value cannot sit in the database.
 */
final class Config
{
    public const CONTEXT = 'plugin:sophosinfo';

    public const DEFAULTS = [
        // An endpoint not seen for this many days is "stale": not up to date (spec C11), listed in Coverage (d).
        'stale_days'          => '7',
        // Whether an IP-only hit becomes a proposal ('1') or is ignored ('0') (spec C7).
        'ip_proposals'        => '1',
        // Extra placeholder serials to ignore, one per line, on top of the built-in list (spec §8 step 2).
        'placeholder_serials' => '',
        // Manufacturer of the Antivirus row; '0' = an existing Manufacturer named "Sophos", else none (spec §9).
        'manufacturers_id'    => '0',
        // 0.3.0: ticket template for tickets a person creates from a Sophos finding; '0' = none.
        'tickets_template'    => '0',
    ];

    /** Written by the cron (counts of the last Antivirus pass), shown in Setup; not a setting. */
    public const LAST_AV_COUNTS = 'last_av_counts';

    public const STALE_MIN = 1;
    public const STALE_MAX = 365;
    private const SERIALS_MAX = 50;
    private const SERIAL_LEN  = 64;

    public static function get(string $key): string
    {
        return self::all()[$key] ?? '';
    }

    /** @return array<string,string> */
    public static function all(): array
    {
        $stored = \Config::getConfigurationValues(self::CONTEXT, array_keys(self::DEFAULTS));
        return self::merge(is_array($stored) ? $stored : []);
    }

    /**
     * Pure: stored values over defaults, anything not a string replaced by its default.
     *
     * @param array<string,mixed> $stored
     * @return array<string,string>
     */
    public static function merge(array $stored): array
    {
        $out = [];
        foreach (self::DEFAULTS as $key => $default) {
            $value = $stored[$key] ?? $default;
            $out[$key] = is_string($value) ? $value : $default;
        }
        return $out;
    }

    /** @param array<string,string>|null $values pure when given */
    public static function staleDays(?array $values = null): int
    {
        $v = trim(($values ?? self::all())['stale_days'] ?? '');
        return ctype_digit($v) && (int) $v >= self::STALE_MIN && (int) $v <= self::STALE_MAX ? (int) $v : 7;
    }

    /** @param array<string,string>|null $values pure when given */
    public static function ipProposals(?array $values = null): bool
    {
        return trim(($values ?? self::all())['ip_proposals'] ?? '1') !== '0';
    }

    /**
     * The admin's extra placeholder serials, as typed (case kept; Normalize compares case-insensitively).
     *
     * @param array<string,string>|null $values pure when given
     * @return list<string>
     */
    public static function extraSerials(?array $values = null): array
    {
        return self::serialLines(($values ?? self::all())['placeholder_serials'] ?? '');
    }

    /** @param array<string,string>|null $values pure when given */
    public static function manufacturerId(?array $values = null): int
    {
        $v = trim(($values ?? self::all())['manufacturers_id'] ?? '0');
        return ctype_digit($v) ? (int) $v : 0;
    }

    /** @param array<string,string>|null $values pure when given */
    public static function ticketTemplate(?array $values = null): int
    {
        $v = trim(($values ?? self::all())['tickets_template'] ?? '0');
        return ctype_digit($v) ? (int) $v : 0;
    }

    /** @return list<string> */
    private static function serialLines(string $text): array
    {
        $out = [];
        foreach (preg_split('/\R/', $text) ?: [] as $line) {
            $line = trim($line);
            if ($line !== '' && !isset($out[strtolower($line)])) {
                $out[strtolower($line)] = $line;
            }
        }
        return array_values($out);
    }

    /**
     * Pure. A POST that omits a key keeps what is stored.
     *
     * @param array<string,mixed> $input
     * @param array<string,string> $stored
     * @return array{values: array<string,string>, errors: list<string>}
     */
    public static function validate(array $input, array $stored): array
    {
        $stored = self::merge($stored);
        $errors = [];
        $values = $stored;

        if (array_key_exists('stale_days', $input)) {
            $v = trim((string) $input['stale_days']);
            if (ctype_digit($v) && (int) $v >= self::STALE_MIN && (int) $v <= self::STALE_MAX) {
                $values['stale_days'] = (string) (int) $v;
            } else {
                $errors[] = sprintf(__('Days before an endpoint counts as stale must be a whole number from %1$d to %2$d.', 'sophosinfo'), self::STALE_MIN, self::STALE_MAX);
            }
        }

        // Checkbox: the form posts a hidden 0 then the box (1), so an unticked box still says 0.
        if (array_key_exists('ip_proposals', $input)) {
            $values['ip_proposals'] = trim((string) $input['ip_proposals']) === '1' ? '1' : '0';
        }

        if (array_key_exists('placeholder_serials', $input)) {
            $lines = self::serialLines((string) $input['placeholder_serials']);
            $long  = array_filter($lines, static fn (string $l): bool => mb_strlen($l) > self::SERIAL_LEN);
            if (count($lines) > self::SERIALS_MAX) {
                $errors[] = sprintf(__('At most %d placeholder serials.', 'sophosinfo'), self::SERIALS_MAX);
            } elseif ($long !== []) {
                $errors[] = sprintf(__('A placeholder serial may be at most %d characters.', 'sophosinfo'), self::SERIAL_LEN);
            } else {
                $values['placeholder_serials'] = implode("\n", $lines);
            }
        }

        if (array_key_exists('manufacturers_id', $input)) {
            $v = trim((string) $input['manufacturers_id']);
            if ($v === '' || ctype_digit($v)) {
                $values['manufacturers_id'] = (string) (int) $v;
            } else {
                $errors[] = __('The Manufacturer must be chosen from the list.', 'sophosinfo');
            }
        }

        if (array_key_exists('tickets_template', $input)) {
            $v = trim((string) $input['tickets_template']);
            if ($v === '' || ctype_digit($v)) {
                $values['tickets_template'] = (string) (int) $v;
            } else {
                $errors[] = __('The ticket template must be chosen from the list.', 'sophosinfo');
            }
        }

        return ['values' => $values, 'errors' => $errors];
    }

    /**
     * Validates, then stores. Nothing is stored when anything is wrong.
     *
     * @return list<string> error messages; empty when saved
     */
    public static function save(array $input): array
    {
        $result = self::validate($input, self::all());
        if ($result['errors'] === []) {
            \Config::setConfigurationValues(self::CONTEXT, $result['values']);
        }
        return $result['errors'];
    }
}
