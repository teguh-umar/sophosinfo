<?php

use GlpiPlugin\Sophosinfo\RightDefinition;

/**
 * Removes everything the plugin made (charter §7, spec C15): its own "Sophos Central" Antivirus
 * rows (by remembered id, never by name), its tables, cron task, rights and settings.
 */
function plugin_sophosinfo_uninstall()
{
    global $DB;

    // First, while the assets table still exists: delete only the rows this plugin created.
    // A row must still be the plugin's (same Computer, not dynamic) - a person may have re-used the id.
    $assets = 'glpi_plugin_sophosinfo_assets';
    if ($DB->tableExists($assets)) {
        foreach ($DB->request([
            'SELECT' => ['itemtype', 'items_id', 'itemantiviruses_id'],
            'FROM'   => $assets,
            'WHERE'  => ['NOT' => ['itemantiviruses_id' => null]],
        ]) as $row) {
            $av = new ItemAntivirus();
            if (
                $av->getFromDB((int) $row['itemantiviruses_id'])
                && $av->fields['itemtype'] === $row['itemtype']
                && (int) $av->fields['items_id'] === (int) $row['items_id']
                && (int) $av->fields['is_dynamic'] === 0
            ) {
                $av->delete(['id' => (int) $row['itemantiviruses_id']], true);
            }
        }
    }

    // By prefix, so a table added by a later version is never left behind.
    $tables = $DB->doQuery("SHOW TABLES LIKE 'glpi\\_plugin\\_sophosinfo\\_%'");
    foreach ($tables as $row) {
        $DB->doQuery('DROP TABLE `' . array_values($row)[0] . '`');
    }

    CronTask::unregister('sophosinfo');

    ProfileRight::deleteProfileRights(array_values(RightDefinition::names()));

    $DB->delete('glpi_configs', ['context' => 'plugin:sophosinfo']);

    return true;
}
