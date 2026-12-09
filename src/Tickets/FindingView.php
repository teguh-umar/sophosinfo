<?php

namespace GlpiPlugin\Sophosinfo\Tickets;

/**
 * HTML of the ticket cell of one Computer and finding (0.3.0). Pure; every value escaped.
 * An open ticket shows as a link; otherwise, for a user who may create tickets, a POST form with ids
 * only (computers_id, finding) and the CSRF token. The button disables itself on submit.
 */
final class FindingView
{
    public static function cell(int $computersId, string $finding, int $ticketsId, bool $canCreate, string $action, string $ticketUrl, string $csrf): string
    {
        $e = static fn ($s): string => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        if ($ticketsId > 0) {
            return '<a href="' . $e($ticketUrl . $ticketsId) . '">' . $e(sprintf(__('Ticket #%d', 'sophosinfo'), $ticketsId)) . '</a>';
        }
        if (!$canCreate || !in_array($finding, FindingPlan::FINDINGS, true)) {
            return '<span class="text-muted">-</span>';
        }
        return '<form method="post" action="' . $e($action) . '" class="d-inline" onsubmit="this.querySelector(\'button\').disabled=true;">'
            . '<input type="hidden" name="_glpi_csrf_token" value="' . $e($csrf) . '">'
            . '<input type="hidden" name="computers_id" value="' . $computersId . '">'
            . '<input type="hidden" name="finding" value="' . $e($finding) . '">'
            . '<input type="hidden" name="create_ticket" value="1">'
            . '<button type="submit" class="btn btn-sm btn-outline-primary">' . $e(__('Create ticket', 'sophosinfo')) . '</button>'
            . '</form>';
    }

    /**
     * The "Findings" block of the Computer's Sophos section.
     *
     * @param list<string> $findings current findings of the Computer
     * @param array<string, int> $open "computers_id|finding" => open ticket
     */
    public static function block(int $computersId, array $findings, array $open, bool $canCreate, string $action, string $ticketUrl, string $csrf): string
    {
        $e = static fn ($s): string => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
        $out = '<h5 class="mt-3">' . $e(__('Findings', 'sophosinfo')) . '</h5>';
        if ($findings === []) {
            return $out . '<p class="text-muted">' . $e(__('Sophos reports no finding for this Computer.', 'sophosinfo')) . '</p>';
        }
        $labels = FindingPlan::labels();
        $out .= '<table class="table table-sm"><tbody>';
        foreach ($findings as $f) {
            $out .= '<tr><td>' . $e($labels[$f] ?? $f) . '</td><td class="text-end">'
                . self::cell($computersId, $f, (int) ($open[$computersId . '|' . $f] ?? 0), $canCreate, $action, $ticketUrl, $csrf) . '</td></tr>';
        }
        return $out . '</tbody></table>';
    }
}
