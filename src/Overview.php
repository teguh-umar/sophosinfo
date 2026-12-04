<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Pure helpers for the Overview page: licence cards (spec §11) and which licence covers a kind.
 */
final class Overview
{
    /**
     * @param list<array<string, mixed>> $licenses rows of the licences table
     * @return list<array<string, mixed>> cards: product, used / quantity, end date, days left, covers
     */
    public static function licenseCards(array $licenses, int $now): array
    {
        $out = [];
        foreach ($licenses as $l) {
            $qty = $l['quantity'] === null ? null : (int) $l['quantity'];
            $used = $l['usage_count'] === null ? null : (int) $l['usage_count'];
            $end = $l['end_at'] ?? null;
            $days = null;
            if ($end !== null && $end !== '') {
                $ts = strtotime((string) $end);
                $days = $ts === false ? null : (int) floor(($ts - $now) / 86400) + 1;
            }
            $out[] = [
                'product'   => (string) ($l['product_name'] !== '' ? $l['product_name'] : $l['product_code']),
                'type'      => (string) $l['type'],
                'quantity'  => $qty,
                'used'      => $used,
                'percent'   => ($qty !== null && $qty > 0 && $used !== null) ? (int) round($used * 100 / $qty) : null,
                'over'      => $qty !== null && $used !== null && (int) ($l['is_unlimited'] ?? 0) === 0 && $used > $qty,
                'end_at'    => $end,
                'days_left' => $days,
                'expired'   => $days !== null && $days <= 0,
                'perpetual' => (int) ($l['is_perpetual'] ?? 0) === 1,
                'unlimited' => (int) ($l['is_unlimited'] ?? 0) === 1,
                'covers'    => (string) $l['covers'],
                'usage_at'  => $l['usage_at'] ?? null,
            ];
        }
        return $out;
    }

    /**
     * Cards whose licence covers the kind (C12): its own kind or "both".
     *
     * @param list<array<string, mixed>> $cards
     * @return list<array<string, mixed>>
     */
    public static function covering(array $cards, string $kind): array
    {
        return array_values(array_filter($cards, static fn (array $c): bool => in_array($c['covers'], [$kind, 'both'], true)));
    }
}
