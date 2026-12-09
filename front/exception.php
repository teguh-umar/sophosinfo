<?php

use GlpiPlugin\Sophosinfo\Exceptions;
use GlpiPlugin\Sophosinfo\RightDefinition;

include('../../../inc/includes.php');

// Coverage exceptions (0.3.0-rc2): mark a Computer that cannot run Sophos, or remove the mark. POST only, CSRF
// checked by GLPI, Sophos Info CONFIG UPDATE right. Posts a Computer id, an action key, a reason key and a short
// note that the server checks (plain text only).
Session::checkRight(RightDefinition::CONFIG, UPDATE);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    Html::displayErrorAndDie(__('Invalid request', 'sophosinfo'));
}

$computerId = (int) ($_POST['computers_id'] ?? 0);
$action = is_string($_POST['action'] ?? null) && in_array($_POST['action'], ['set', 'remove'], true) ? $_POST['action'] : '';

$fail = static function (string $msg): never {
    Session::addMessageAfterRedirect(htmlescape($msg), false, ERROR);
    Html::back();
};

$c = new Computer();
if ($action === '' || $computerId <= 0 || !$c->getFromDB($computerId) || !$c->can($computerId, READ)
    || (int) $c->fields['is_deleted'] === 1 || (int) $c->fields['is_template'] === 1) {
    $fail(__('The exception could not be saved: that Computer is not available to you.', 'sophosinfo'));
}

if ($action === 'remove') {
    Exceptions::remove($computerId);
    Session::addMessageAfterRedirect(htmlescape(sprintf(__('%s is no longer an exception.', 'sophosinfo'), $c->fields['name'])), false, INFO);
    Html::back();
}

$v = Exceptions::validate($_POST['reason'] ?? null, $_POST['note'] ?? null);
if (!$v['ok']) {
    $fail(__('The exception could not be saved:', 'sophosinfo') . ' ' . $v['error']);
}
Exceptions::set($computerId, (int) $c->fields['entities_id'], $v['reason'], $v['note']);
Session::addMessageAfterRedirect(htmlescape(sprintf(__('%s is now an exception: it is no longer listed as a Computer without Sophos.', 'sophosinfo'), $c->fields['name'])), false, INFO);
Html::back();
