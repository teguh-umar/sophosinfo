<?php

require __DIR__ . '/bootstrap.php';
require SOPHOS_ROOT . '/install/install.php';

$ddl = plugin_sophosinfo_schema_ddl('utf8mb4', 'utf8mb4_unicode_ci');

$expected = ['connections', 'connections_entities', 'endpoints', 'matches', 'assets', 'alerts', 'licenses', 'events', 'tickets', 'exceptions'];
check('ten tables, all glpi_plugin_sophosinfo_*',
    array_keys($ddl) === array_map(fn($t) => 'glpi_plugin_sophosinfo_' . $t, $expected));

$bad_keys = $bad_dates = $bad_name = [];
foreach ($ddl as $table => $sql) {
    if (!str_contains($sql, "CREATE TABLE `$table`")) {
        $bad_name[] = $table;
    }
    foreach (explode("\n", $sql) as $line) {
        if (!preg_match('~^\s*`([a-z_]+)`\s+([A-Z]+[^,]*)~', $line, $m)) {
            continue;
        }
        [$col, $type] = [$m[1], $m[2]];
        // Keys: id and every *s_id / *_id column. sophos_id / endpoint_sophos_id / tenant_id / client_id / last_event_id are vendor strings.
        $is_vendor = in_array($col, ['sophos_id', 'endpoint_sophos_id', 'tenant_id', 'client_id', 'last_event_id'], true);
        if (($col === 'id' || str_ends_with($col, '_id')) && !$is_vendor && !str_starts_with($type, 'INT UNSIGNED')) {
            $bad_keys[] = "$table.$col";
        }
        if (str_contains($type, 'DATETIME') || (str_starts_with($type, 'TIMESTAMP') && !str_starts_with($type, 'TIMESTAMP NULL'))) {
            $bad_dates[] = "$table.$col";
        }
    }
}
check('CREATE names match the keys', $bad_name === [], implode(', ', $bad_name));
check('every key column is INT UNSIGNED', $bad_keys === [], implode(', ', $bad_keys));
check('every date is TIMESTAMP NULL, never DATETIME', $bad_dates === [], implode(', ', $bad_dates));

$all = implode("\n", $ddl);
check('charset and collation applied', substr_count($all, 'DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci') === 10);
check('events: one row per connection, endpoint and type', str_contains($ddl['glpi_plugin_sophosinfo_events'], 'UNIQUE KEY `endpoint_type` (`connections_id`, `endpoint_sophos_id`, `type`)'));
check('events keep no user, location, IP or hash', !preg_match('~`(user_id|location|ip|source_info|appSha256|group)`~', $ddl['glpi_plugin_sophosinfo_events']));
check('no sentinel default on a nullable link (computers_id NULL)',
    str_contains($ddl['glpi_plugin_sophosinfo_matches'], '`computers_id` INT UNSIGNED NULL DEFAULT NULL'));
check('endpoints unique per connection and Sophos id',
    str_contains($ddl['glpi_plugin_sophosinfo_endpoints'], 'UNIQUE KEY `sophos` (`connections_id`, `sophos_id`)'));
check('matches unique per connection and Sophos id',
    str_contains($ddl['glpi_plugin_sophosinfo_matches'], 'UNIQUE KEY `sophos` (`connections_id`, `sophos_id`)'));
check('alerts unique per connection and Sophos id',
    str_contains($ddl['glpi_plugin_sophosinfo_alerts'], 'UNIQUE KEY `sophos` (`connections_id`, `sophos_id`)'));
check('licenses unique per connection and Sophos id',
    str_contains($ddl['glpi_plugin_sophosinfo_licenses'], 'UNIQUE KEY `sophos` (`connections_id`, `sophos_id`)'));
check('assets: one row per item, with itemtype/items_id for the search join',
    str_contains($ddl['glpi_plugin_sophosinfo_assets'], 'UNIQUE KEY `item` (`itemtype`, `items_id`)'));
check('assets remember the Antivirus row id', str_contains($ddl['glpi_plugin_sophosinfo_assets'], '`itemantiviruses_id` INT UNSIGNED NULL'));
check('raw JSON kept on endpoints, alerts, licences (C13)',
    str_contains($ddl['glpi_plugin_sophosinfo_endpoints'], '`raw` MEDIUMTEXT')
    && str_contains($ddl['glpi_plugin_sophosinfo_alerts'], '`raw` MEDIUMTEXT')
    && str_contains($ddl['glpi_plugin_sophosinfo_licenses'], '`raw` MEDIUMTEXT'));
$entity_tables = ['connections', 'connections_entities', 'endpoints', 'matches', 'assets', 'alerts', 'licenses', 'events', 'tickets', 'exceptions'];
$no_entity = array_filter($entity_tables, fn($t) => !str_contains($ddl['glpi_plugin_sophosinfo_' . $t], 'KEY `entities_id` (`entities_id`)'));
check('every table carries an indexed entities_id', $no_entity === [], implode(', ', $no_entity));
check('the secret column exists and is TEXT (GLPIKey ciphertext)',
    str_contains($ddl['glpi_plugin_sophosinfo_connections'], '`client_secret` TEXT NULL'));
check('no tamper-protection anything in the schema', stripos($all, 'password') === false && stripos($all, 'tamper_pass') === false);

// Columns added after a table shipped: also in the CREATE, with the same definition (minus AFTER).
$drift = [];
foreach (plugin_sophosinfo_schema_added_columns() as $table => $cols) {
    foreach ($cols as $col => $def) {
        $plain = trim((string) preg_replace('/\s+AFTER\s+`[a-z_]+`$/', '', $def));
        if (!isset($ddl[$table]) || !str_contains($ddl[$table], "`$col` $plain,")) {
            $drift[] = "$table.$col";
        }
    }
}
check('added columns match the CREATE statement', $drift === [], implode(', ', $drift));
check('rc3 package columns on endpoints', isset(plugin_sophosinfo_schema_added_columns()['glpi_plugin_sophosinfo_endpoints']['package_status']));

$inst = (string) file_get_contents(SOPHOS_ROOT . '/install/install.php');
check('install adds a missing column, never drops or modifies one',
    str_contains($inst, '$DB->fieldExists($table, $column, false)') && !preg_match('~DROP COLUMN|MODIFY|CHANGE COLUMN~i', $inst));
check('install creates only missing tables', str_contains($inst, 'if (!$DB->tableExists($table))'));
check('install seeds from DB profiles, never $_SESSION', !str_contains($inst, '$_SESSION'));
check('Super-Admin grant is not behind a new-rights check',
    preg_match('~foreach \(RightSeeder::seed\(\$existing, \$profiles\)~', $inst) === 1);
check('cron hourly, external mode',
    str_contains($inst, "CronTask::register('GlpiPlugin\\\\Sophosinfo\\\\Cron', 'Sync', HOUR_TIMESTAMP")
    && str_contains($inst, 'CronTask::MODE_EXTERNAL'));

$un = (string) file_get_contents(SOPHOS_ROOT . '/install/uninstall.php');
check('uninstall drops tables by prefix', str_contains($un, "SHOW TABLES LIKE 'glpi\\\\_plugin\\\\_sophosinfo\\\\_%'"));
check('uninstall deletes own Antivirus rows by remembered id, before dropping',
    strpos($un, 'itemantiviruses_id') !== false && strpos($un, 'itemantiviruses_id') < strpos($un, 'DROP TABLE'));
check('uninstall never deletes Antivirus rows by name', !str_contains($un, "'name' => 'Sophos Central'"));
check('uninstall checks the row still belongs to the Computer and is not dynamic',
    str_contains($un, "\$av->fields['items_id']") && str_contains($un, "\$av->fields['is_dynamic']"));
check('uninstall unregisters cron', str_contains($un, "CronTask::unregister('sophosinfo')"));
check('uninstall removes rights', str_contains($un, 'ProfileRight::deleteProfileRights(array_values(RightDefinition::names()))'));
check('uninstall removes settings', str_contains($un, "['context' => 'plugin:sophosinfo']"));

done();
