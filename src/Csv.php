<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * CSV output for the report pages. Hostnames, group names and alert descriptions are external
 * text, so a cell a spreadsheet would read as a formula (= + - @, or a leading tab/CR) is prefixed
 * with an apostrophe: it then opens as text.
 */
final class Csv
{
    public static function cell(string $raw): string
    {
        if ($raw !== '' && strpbrk($raw[0], "=+-@\t\r") !== false) {
            $raw = "'" . $raw;
        }
        if (strpbrk($raw, ",\"\r\n") !== false) {
            return '"' . str_replace('"', '""', $raw) . '"';
        }
        return $raw;
    }

    /** @param list<scalar|null> $values */
    public static function row(array $values): string
    {
        return implode(',', array_map(static fn ($v): string => self::cell((string) $v), $values)) . "\r\n";
    }

    /**
     * @param list<string>            $header
     * @param list<list<scalar|null>> $rows
     */
    public static function document(array $header, array $rows): string
    {
        $out = self::row($header);
        foreach ($rows as $r) {
            $out .= self::row($r);
        }
        return $out;
    }

    /** Sends a CSV download (UTF-8 with BOM for spreadsheets) and ends the request. */
    public static function send(string $filename, array $header, array $rows): never
    {
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^a-z0-9._-]/', '', $filename) . '"');
        echo "\xEF\xBB\xBF" . self::document($header, $rows);
        exit;
    }
}
