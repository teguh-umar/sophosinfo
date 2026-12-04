<?php

use GlpiPlugin\Sophosinfo\Connection;
use GlpiPlugin\Sophosinfo\Decision;
use GlpiPlugin\Sophosinfo\Matching\Matcher;
use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\Sync\MatchService;

include('../../../inc/includes.php');

global $DB;

// POST target only: ids and a short action key, never free text (WAF-safe, spec §11).
Session::checkRight(RightDefinition::CONFIG, UPDATE);
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    Html::displayErrorAndDie(__('Invalid request', 'sophosinfo'));
}

$matchId  = (int) ($_POST['match_id'] ?? 0);
$action   = is_string($_POST['action'] ?? null) && in_array($_POST['action'], Decision::ACTIONS, true) ? $_POST['action'] : '';
$computer = (int) ($_POST['computers_id'] ?? 0);

$fail = static function (string $msg): never {
    Session::addMessageAfterRedirect(htmlescape($msg), false, ERROR);
    Html::back();
};

$row = $DB->request(['FROM' => 'glpi_plugin_sophosinfo_matches', 'WHERE' => ['id' => $matchId]])->current();
if ($row === null || $action === '' || !Session::haveAccessToEntity((int) $row['entities_id'])) {
    $fail(__('The decision could not be saved: the link was not found or is outside your entities.', 'sophosinfo'));
}

$conn = new Connection();
if (!$conn->getFromDB((int) $row['connections_id'])) {
    $fail(__('The decision could not be saved: its connection no longer exists.', 'sophosinfo'));
}

// A chosen or accepted Computer must be one the user can read AND inside the connection's scope.
$target = $action === 'pick' ? $computer : ($action === 'accept' ? (int) $row['computers_id'] : 0);
$targetEntity = null;
if ($target > 0) {
    $c = new Computer();
    if (!$c->getFromDB($target) || !$c->can($target, READ) || (int) $c->fields['is_deleted'] === 1 || (int) $c->fields['is_template'] === 1) {
        $fail(__('The decision could not be saved: that Computer is not available to you.', 'sophosinfo'));
    }
    $targetEntity = (int) $c->fields['entities_id'];
    if (!in_array($targetEntity, $conn->scopeEntities(), true)) {
        $fail(__('The decision could not be saved: that Computer is outside the entities this Sophos connection covers.', 'sophosinfo'));
    }
}

$result = Decision::apply($row, $action, $computer);
if (!$result['ok']) {
    $fail($result['error']);
}

$set = $result['set'];
if ($action !== 'unlock') {
    $set['users_id_decided'] = (int) Session::getLoginUserID();
    $set['decided_at'] = date('Y-m-d H:i:s');
}
$status = (string) ($set['status'] ?? $row['status']);
$cid = array_key_exists('computers_id', $set) ? $set['computers_id'] : $row['computers_id'];
$set['entities_id'] = MatchService::entityFor(
    $cid === null ? null : (int) $cid,
    $status,
    $targetEntity !== null && $cid !== null ? [(int) $cid => $targetEntity] : [],
    (int) $conn->fields['entities_id']
);
$set['date_mod'] = date('Y-m-d H:i:s');

$DB->update('glpi_plugin_sophosinfo_matches', $set, ['id' => $matchId]);

Session::addMessageAfterRedirect(htmlescape(
    $action === 'unlock'
        ? __('Lock released. The next synchronisation links this endpoint again.', 'sophosinfo')
        : __('Decision saved. The Antivirus row follows at the next synchronisation.', 'sophosinfo')
), false, INFO);
Html::back();
