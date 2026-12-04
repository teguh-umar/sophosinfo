<?php

use GlpiPlugin\Sophosinfo\Connection;
use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\SuiteConfig;

include('../../../inc/includes.php');

global $DB;

Session::checkRight(RightDefinition::CONFIG, READ);

$conn = new Connection();
$id   = (int) ($_POST['id'] ?? $_GET['id'] ?? 0);

if (isset($_POST['add'])) {
    $conn->check(-1, CREATE, $_POST);
    $new = $conn->add($_POST);
    // Added from the Setup page: go back to it, where the new connection appears in the list (or the error is shown).
    if (SuiteConfig::returnTarget($_POST) === 'tab') {
        Html::redirect(\GlpiPlugin\Pgnsuite\ConfigTab::getReturnUrl('sophosinfo'));
    }
    Html::redirect($new ? Connection::getFormURLWithID($new) : Connection::getFormURL());
}

if (isset($_POST['update'])) {
    $conn->check($id, UPDATE);
    $conn->update($_POST);
    Html::back();
}

if (isset($_POST['purge'])) {
    $conn->check($id, PURGE);
    $conn->delete(['id' => $id], true);
    Html::redirect(Html::getPrefixedUrl('/plugins/sophosinfo/front/config.php'));
}

// Entities a connection covers besides its own (hub §4 rule 3). Ids only; the user must reach the entity.
if (isset($_POST['add_entity'])) {
    $conn->check($id, UPDATE);
    $entity = (int) ($_POST['entities_id_add'] ?? -1);
    if ($entity >= 0 && Session::haveAccessToEntity($entity)) {
        $DB->updateOrInsert(Connection::ENTITIES_TABLE, ['is_recursive' => ((int) ($_POST['is_recursive_add'] ?? 0)) === 1 ? 1 : 0],
            ['connections_id' => $id, 'entities_id' => $entity]);
        Session::addMessageAfterRedirect(__('Entity added. The next synchronisation also links Computers there.', 'sophosinfo'));
    } else {
        Session::addMessageAfterRedirect(__('That entity is not available to you.', 'sophosinfo'), false, ERROR);
    }
    Html::back();
}
if (isset($_POST['remove_entity'])) {
    $conn->check($id, UPDATE);
    $DB->delete(Connection::ENTITIES_TABLE, ['connections_id' => $id, 'id' => (int) ($_POST['row_id'] ?? 0)]);
    Html::back();
}

$menus = ['central' => [\GlpiPlugin\Pgnsuite\Menu::SECTOR, 'sophosinfo', 'connection'], 'helpdesk' => []];
Connection::displayFullPageForItem($id, $menus, []);
