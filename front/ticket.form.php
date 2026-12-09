<?php

use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\Tickets\TicketService;

include('../../../inc/includes.php');

// GLPI 11 includes front files from inside a function: globals are not in scope without this.
global $CFG_GLPI;

// "Create ticket" from a Sophos finding (0.3.0). POST only, CSRF checked by GLPI. The browser sends
// ids only (computers_id, finding key); the ticket text is built on the server (WAF: nothing to inspect).
Session::checkRight(RightDefinition::VIEW, READ);

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST' || !isset($_POST['create_ticket'])) {
    Html::back();
}

$result = TicketService::create((int) ($_POST['computers_id'] ?? 0), is_string($_POST['finding'] ?? null) ? $_POST['finding'] : '');
Session::addMessageAfterRedirect(htmlescape($result['message']), false, $result['ok'] ? INFO : ERROR);
if ($result['ok'] && $result['tickets_id'] > 0) {
    Html::redirect($CFG_GLPI['root_doc'] . '/front/ticket.form.php?id=' . (int) $result['tickets_id']);
}
Html::back();
