<?php

namespace GlpiPlugin\Sophosinfo;

use GlpiPlugin\Sophosinfo\Matching\Matcher;

/**
 * Pure: what a person's decision on one endpoint's link does (spec C7, C8). Every decision except
 * "unlock" sets the lock, so the next sync never undoes it.
 *
 * | action | for                              | result                                              |
 * |--------|----------------------------------|-----------------------------------------------------|
 * | accept | a proposal                       | linked to the proposed Computer (method kept)       |
 * | reject | a proposal                       | rejected, no Computer                               |
 * | pick   | any row; a Computer id is posted | linked by hand to that Computer (method manual)     |
 * | unmap  | any row                          | deliberately not mapped (no Computer, manual)       |
 * | unlock | a locked row                     | lock released: the next sync decides again          |
 */
final class Decision
{
    public const ACTIONS = ['accept', 'reject', 'pick', 'unmap', 'unlock'];

    /**
     * @param array{computers_id: int|string|null, match_method: string, status: string, is_locked: int|string} $row
     * @return array{ok: bool, error: string, set: array<string, mixed>}
     */
    public static function apply(array $row, string $action, int $computerId = 0): array
    {
        $fail = static fn (string $e): array => ['ok' => false, 'error' => $e, 'set' => []];
        $locked = ['is_locked' => 1, 'is_contradicted' => 0];

        switch ($action) {
            case 'accept':
                if ($row['status'] !== Matcher::PROPOSED || $row['computers_id'] === null) {
                    return $fail(__('Only a proposal can be accepted.', 'sophosinfo'));
                }
                return ['ok' => true, 'error' => '', 'set' => ['status' => Matcher::LINKED, 'computers_id' => (int) $row['computers_id'], 'candidates' => (string) (int) $row['computers_id']] + $locked];
            case 'reject':
                if ($row['status'] !== Matcher::PROPOSED) {
                    return $fail(__('Only a proposal can be rejected.', 'sophosinfo'));
                }
                return ['ok' => true, 'error' => '', 'set' => ['status' => Matcher::REJECTED, 'computers_id' => null] + $locked];
            case 'pick':
                if ($computerId <= 0) {
                    return $fail(__('Choose a Computer.', 'sophosinfo'));
                }
                return ['ok' => true, 'error' => '', 'set' => ['status' => Matcher::MANUAL, 'match_method' => 'manual', 'computers_id' => $computerId, 'candidates' => (string) $computerId] + $locked];
            case 'unmap':
                return ['ok' => true, 'error' => '', 'set' => ['status' => Matcher::MANUAL, 'match_method' => 'manual', 'computers_id' => null, 'candidates' => ''] + $locked];
            case 'unlock':
                if ((int) $row['is_locked'] !== 1) {
                    return $fail(__('This link is not locked.', 'sophosinfo'));
                }
                return ['ok' => true, 'error' => '', 'set' => ['is_locked' => 0, 'is_contradicted' => 0]];
            default:
                return $fail(__('Unknown action.', 'sophosinfo'));
        }
    }
}
