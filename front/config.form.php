<?php

use GlpiPlugin\Sophosinfo\Config;
use GlpiPlugin\Sophosinfo\Connection;
use GlpiPlugin\Sophosinfo\Cron;
use GlpiPlugin\Sophosinfo\Report;
use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\SuiteConfig;
use GlpiPlugin\Sophosinfo\TestConnection;

include('../../../inc/includes.php');

global $DB;

// This plugin's own controller: core config.form.php would not check this plugin's right.
Session::checkRight(RightDefinition::CONFIG, UPDATE);

if (isset($_POST['update'])) {
    $errors = Config::save($_POST);
    if ($errors === []) {
        Session::addMessageAfterRedirect(__('Settings saved', 'sophosinfo'));
    } else {
        foreach ($errors as $error) {
            Session::addMessageAfterRedirect(htmlescape($error), false, ERROR);
        }
    }
} elseif (isset($_POST['sync_now'])) {
    // Queue only. The task runs on the next scheduler tick; a browser request cannot outlive a pull.
    $queued = Cron::queueNow();
    if ($queued === 'queued') {
        Session::addMessageAfterRedirect(__('Synchronisation queued. It runs at the next automatic-actions tick; see Setup > Automatic actions.', 'sophosinfo'));
    } elseif ($queued === 'disabled') {
        Session::addMessageAfterRedirect(__('The Sync automatic action is disabled. Enable it under Setup > Automatic actions first.', 'sophosinfo'), false, WARNING);
    } else {
        Session::addMessageAfterRedirect(__('The Sync automatic action is not registered. Reinstall the plugin.', 'sophosinfo'), false, ERROR);
    }
} elseif (isset($_POST['test'])) {
    $conn = new Connection();
    $id   = (int) ($_POST['connection_id'] ?? 0);
    if ($id > 0 && $conn->getFromDB($id) && $conn->can($id, READ)) {
        $result = TestConnection::run($id, (string) $conn->fields['client_id'], $conn->secret());
        $result['message'] = sprintf('%s: %s', (string) $conn->fields['name'], $result['message']);
    } else {
        $result = ['ok' => false, 'message' => __('No such connection, or you may not use it.', 'sophosinfo')];
    }
    $_SESSION[SuiteConfig::RESULT_KEY] = $result;
} elseif (isset($_POST['save_covers'])) {
    // Only licences visible in the user's entities can be changed.
    $allowed = array_map(static fn (array $l): int => (int) $l['id'], Report::licenses());
    $choices = SuiteConfig::coverChoices(is_array($_POST['covers'] ?? null) ? $_POST['covers'] : [], $allowed);
    foreach ($choices as $id => $set) {
        $DB->update('glpi_plugin_sophosinfo_licenses', $set + ['date_mod' => date('Y-m-d H:i:s')], ['id' => $id]);
    }
    Session::addMessageAfterRedirect(__('Licence coverage saved. Antivirus rows follow at the next synchronisation.', 'sophosinfo'));
}

if (SuiteConfig::returnTarget($_POST) === 'tab') {
    Html::redirect(\GlpiPlugin\Pgnsuite\ConfigTab::getReturnUrl('sophosinfo'));
}
Html::back();
