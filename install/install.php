<?php

use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\RightSeeder;

/**
 * DDL for the seven tables, keyed by table name. Pure, so tests can assert on it.
 * Suite schema rules (hub §4): keys INT UNSIGNED written literally, dates TIMESTAMP NULL only,
 * no sentinel values in key columns (NULL means "none", never 0).
 *
 * @return array<string, string>
 */
function plugin_sophosinfo_schema_ddl(string $charset, string $collation): array
{
    $engine = "ENGINE=InnoDB DEFAULT CHARSET=$charset COLLATE=$collation";

    return [
        // One Sophos Central tenant per row. Tenant id and region host come from whoami, never typed.
        // client_secret is encrypted with GLPIKey and listed in secured_fields.
        'glpi_plugin_sophosinfo_connections' => "CREATE TABLE `glpi_plugin_sophosinfo_connections` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `name` VARCHAR(255) NOT NULL DEFAULT '',
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `is_recursive` TINYINT NOT NULL DEFAULT 0,
            `is_active` TINYINT NOT NULL DEFAULT 1,
            `client_id` VARCHAR(255) NOT NULL DEFAULT '',
            `client_secret` TEXT NULL,
            `tenant_id` VARCHAR(64) NOT NULL DEFAULT '',
            `id_type` VARCHAR(16) NOT NULL DEFAULT '',
            `region_host` VARCHAR(255) NOT NULL DEFAULT '',
            `last_sync_start` TIMESTAMP NULL DEFAULT NULL,
            `last_sync_end` TIMESTAMP NULL DEFAULT NULL,
            `last_sync_status` VARCHAR(32) NOT NULL DEFAULT '',
            `last_sync_reason` TEXT NULL,
            `last_counts` VARCHAR(255) NOT NULL DEFAULT '',
            `events_cursor` TEXT NULL,
            `events_at` TIMESTAMP NULL DEFAULT NULL,
            `events_reason` VARCHAR(500) NOT NULL DEFAULT '',
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            KEY `entities_id` (`entities_id`)
        ) $engine",

        // Entities a connection covers besides its own (and its children when recursive), hub §4 rule 3.
        'glpi_plugin_sophosinfo_connections_entities' => "CREATE TABLE `glpi_plugin_sophosinfo_connections_entities` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `connections_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `is_recursive` TINYINT NOT NULL DEFAULT 0,
            PRIMARY KEY (`id`),
            UNIQUE KEY `pair` (`connections_id`, `entities_id`),
            KEY `entities_id` (`entities_id`)
        ) $engine",

        // Cache of Sophos endpoints. entities_id is stamped at ingest (spec §8).
        'glpi_plugin_sophosinfo_endpoints' => "CREATE TABLE `glpi_plugin_sophosinfo_endpoints` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `connections_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `sophos_id` VARCHAR(64) NOT NULL DEFAULT '',
            `hostname` VARCHAR(255) NOT NULL DEFAULT '',
            `type` VARCHAR(16) NOT NULL DEFAULT '',
            `is_server` TINYINT NOT NULL DEFAULT 0,
            `os_platform` VARCHAR(32) NOT NULL DEFAULT '',
            `os_name` VARCHAR(255) NOT NULL DEFAULT '',
            `os_version` VARCHAR(64) NOT NULL DEFAULT '',
            `ipv4` VARCHAR(1024) NOT NULL DEFAULT '',
            `macs` VARCHAR(1024) NOT NULL DEFAULT '',
            `serial` VARCHAR(255) NOT NULL DEFAULT '',
            `agent_version` VARCHAR(64) NOT NULL DEFAULT '',
            `products` VARCHAR(1024) NOT NULL DEFAULT '',
            `protection_version` VARCHAR(64) NOT NULL DEFAULT '',
            `is_protected` TINYINT NOT NULL DEFAULT 0,
            `package_name` VARCHAR(64) NOT NULL DEFAULT '',
            `package_status` VARCHAR(16) NOT NULL DEFAULT '',
            `is_package_offered` TINYINT NULL DEFAULT NULL,
            `health_overall` VARCHAR(16) NOT NULL DEFAULT '',
            `health_threats` VARCHAR(16) NOT NULL DEFAULT '',
            `health_services` VARCHAR(16) NOT NULL DEFAULT '',
            `services_down` VARCHAR(1024) NOT NULL DEFAULT '',
            `tamper_enabled` TINYINT NULL DEFAULT NULL,
            `isolation` VARCHAR(16) NOT NULL DEFAULT '',
            `is_online` TINYINT NULL DEFAULT NULL,
            `group_name` VARCHAR(255) NOT NULL DEFAULT '',
            `person_login` VARCHAR(255) NOT NULL DEFAULT '',
            `is_cloned` TINYINT NOT NULL DEFAULT 0,
            `last_seen_at` TIMESTAMP NULL DEFAULT NULL,
            `registered_at` TIMESTAMP NULL DEFAULT NULL,
            `raw` MEDIUMTEXT NULL,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `sophos` (`connections_id`, `sophos_id`),
            KEY `entities_id` (`entities_id`),
            KEY `hostname` (`hostname`),
            KEY `type` (`type`)
        ) $engine",

        // Endpoint <-> Computer. Human decisions live here and survive every sync, keyed on the Sophos id.
        // computers_id NULL = no Computer (unmatched, ambiguous, rejected, or deliberately not mapped when locked).
        'glpi_plugin_sophosinfo_matches' => "CREATE TABLE `glpi_plugin_sophosinfo_matches` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `connections_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `sophos_id` VARCHAR(64) NOT NULL DEFAULT '',
            `computers_id` INT UNSIGNED NULL DEFAULT NULL,
            `match_method` VARCHAR(16) NOT NULL DEFAULT 'none',
            `status` VARCHAR(16) NOT NULL DEFAULT 'none',
            `candidates` VARCHAR(255) NOT NULL DEFAULT '',
            `is_locked` TINYINT NOT NULL DEFAULT 0,
            `is_contradicted` TINYINT NOT NULL DEFAULT 0,
            `users_id_decided` INT UNSIGNED NULL DEFAULT NULL,
            `decided_at` TIMESTAMP NULL DEFAULT NULL,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `sophos` (`connections_id`, `sophos_id`),
            KEY `computers_id` (`computers_id`),
            KEY `entities_id` (`entities_id`),
            KEY `status` (`status`)
        ) $engine",

        // One row per Computer carrying the plugin's "Sophos Central" ItemAntivirus row, found by id (spec C10).
        // itemtype + items_id for the itemtype_item search join.
        'glpi_plugin_sophosinfo_assets' => "CREATE TABLE `glpi_plugin_sophosinfo_assets` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `itemtype` VARCHAR(100) NOT NULL DEFAULT 'Computer',
            `items_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `itemantiviruses_id` INT UNSIGNED NULL DEFAULT NULL,
            `endpoints_id` INT UNSIGNED NULL DEFAULT NULL,
            `health` VARCHAR(16) NOT NULL DEFAULT '',
            `last_seen_at` TIMESTAMP NULL DEFAULT NULL,
            `match_method` VARCHAR(16) NOT NULL DEFAULT '',
            `values_hash` VARCHAR(64) NOT NULL DEFAULT '',
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `item` (`itemtype`, `items_id`),
            KEY `itemantiviruses_id` (`itemantiviruses_id`),
            KEY `entities_id` (`entities_id`)
        ) $engine",

        // Open alerts only: the Sophos API returns what is still open, so this is the current set.
        'glpi_plugin_sophosinfo_alerts' => "CREATE TABLE `glpi_plugin_sophosinfo_alerts` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `connections_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `sophos_id` VARCHAR(64) NOT NULL DEFAULT '',
            `endpoint_sophos_id` VARCHAR(64) NOT NULL DEFAULT '',
            `endpoint_name` VARCHAR(255) NOT NULL DEFAULT '',
            `endpoint_type` VARCHAR(16) NOT NULL DEFAULT '',
            `category` VARCHAR(64) NOT NULL DEFAULT '',
            `type` VARCHAR(255) NOT NULL DEFAULT '',
            `severity` VARCHAR(16) NOT NULL DEFAULT '',
            `product` VARCHAR(64) NOT NULL DEFAULT '',
            `description` TEXT NULL,
            `raised_at` TIMESTAMP NULL DEFAULT NULL,
            `raw` MEDIUMTEXT NULL,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `sophos` (`connections_id`, `sophos_id`),
            KEY `endpoint_sophos_id` (`endpoint_sophos_id`),
            KEY `entities_id` (`entities_id`),
            KEY `severity` (`severity`)
        ) $engine",

        // Licences belong to the connection's entity. covers = workstation / server / both (spec C12);
        // is_covers_locked keeps an admin's choice over the name-derived default.
        'glpi_plugin_sophosinfo_licenses' => "CREATE TABLE `glpi_plugin_sophosinfo_licenses` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `connections_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `sophos_id` VARCHAR(64) NOT NULL DEFAULT '',
            `identifier` VARCHAR(64) NOT NULL DEFAULT '',
            `product_code` VARCHAR(64) NOT NULL DEFAULT '',
            `product_name` VARCHAR(255) NOT NULL DEFAULT '',
            `type` VARCHAR(32) NOT NULL DEFAULT '',
            `quantity` INT UNSIGNED NULL DEFAULT NULL,
            `usage_count` INT UNSIGNED NULL DEFAULT NULL,
            `usage_at` TIMESTAMP NULL DEFAULT NULL,
            `start_at` TIMESTAMP NULL DEFAULT NULL,
            `end_at` TIMESTAMP NULL DEFAULT NULL,
            `is_perpetual` TINYINT NOT NULL DEFAULT 0,
            `is_unlimited` TINYINT NOT NULL DEFAULT 0,
            `covers` VARCHAR(16) NOT NULL DEFAULT '',
            `is_covers_locked` TINYINT NOT NULL DEFAULT 0,
            `raw` MEDIUMTEXT NULL,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `sophos` (`connections_id`, `sophos_id`),
            KEY `entities_id` (`entities_id`)
        ) $engine",

        // 0.1.0-rc4: recent Sophos events per endpoint, one row per event type, repeats merged
        // (repeat_count since first_at). Only the newest few types per endpoint are kept (EventFold::KEEP).
        'glpi_plugin_sophosinfo_events' => "CREATE TABLE `glpi_plugin_sophosinfo_events` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `connections_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `endpoint_sophos_id` VARCHAR(64) NOT NULL DEFAULT '',
            `type` VARCHAR(128) NOT NULL DEFAULT '',
            `name` TEXT NULL,
            `severity` VARCHAR(16) NOT NULL DEFAULT '',
            `repeat_count` INT UNSIGNED NOT NULL DEFAULT 0,
            `first_at` TIMESTAMP NULL DEFAULT NULL,
            `last_at` TIMESTAMP NULL DEFAULT NULL,
            `last_event_id` VARCHAR(64) NOT NULL DEFAULT '',
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `endpoint_type` (`connections_id`, `endpoint_sophos_id`, `type`),
            KEY `endpoint_sophos_id` (`endpoint_sophos_id`),
            KEY `entities_id` (`entities_id`)
        ) $engine",

        // 0.3.0: tickets a person created from a Sophos finding (Computer, finding, ticket). Dedup of the
        // "Create ticket" button and the source of Api::ticketSummary(). The ticket itself stays in core.
        'glpi_plugin_sophosinfo_tickets' => "CREATE TABLE `glpi_plugin_sophosinfo_tickets` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `computers_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `finding` VARCHAR(16) NOT NULL DEFAULT '',
            `tickets_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `users_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            KEY `computer_finding` (`computers_id`, `finding`),
            KEY `tickets_id` (`tickets_id`),
            KEY `entities_id` (`entities_id`)
        ) $engine",

        // 0.3.0-rc2: Computers that cannot run Sophos (HCI host, appliance...). One row per Computer; reason is a
        // fixed key, note short plain text. They leave "Computers without Sophos" and the Api's count.
        'glpi_plugin_sophosinfo_exceptions' => "CREATE TABLE `glpi_plugin_sophosinfo_exceptions` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `computers_id` INT UNSIGNED NOT NULL,
            `entities_id` INT UNSIGNED NOT NULL DEFAULT 0,
            `reason` VARCHAR(16) NOT NULL DEFAULT '',
            `note` VARCHAR(255) NOT NULL DEFAULT '',
            `users_id` INT UNSIGNED NULL DEFAULT NULL,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `computers_id` (`computers_id`),
            KEY `entities_id` (`entities_id`)
        ) $engine",
    ];
}

/**
 * Columns added after a table first shipped: table => column => definition (same as in the CREATE).
 * install --force adds the missing ones; it never drops or changes a column.
 *
 * @return array<string, array<string, string>>
 */
function plugin_sophosinfo_schema_added_columns(): array
{
    return [
        // 0.1.0-rc3: the protection package Sophos assigned (licence package).
        'glpi_plugin_sophosinfo_endpoints' => [
            'package_name'       => "VARCHAR(64) NOT NULL DEFAULT '' AFTER `is_protected`",
            'package_status'     => "VARCHAR(16) NOT NULL DEFAULT '' AFTER `package_name`",
            'is_package_offered' => 'TINYINT NULL DEFAULT NULL AFTER `package_status`',
        ],
        // 0.1.0-rc4: where the event step stopped (cursor), when it last read, and why it last failed.
        'glpi_plugin_sophosinfo_connections' => [
            'events_cursor' => 'TEXT NULL AFTER `last_counts`',
            'events_at'     => 'TIMESTAMP NULL DEFAULT NULL AFTER `events_cursor`',
            'events_reason' => "VARCHAR(500) NOT NULL DEFAULT '' AFTER `events_at`",
        ],
    ];
}

function plugin_sophosinfo_install()
{
    global $DB;

    $ddl = plugin_sophosinfo_schema_ddl(DBConnection::getDefaultCharset(), DBConnection::getDefaultCollation());
    foreach ($ddl as $table => $sql) {
        if (!$DB->tableExists($table)) {
            $DB->doQuery($sql);
        }
    }
    foreach (plugin_sophosinfo_schema_added_columns() as $table => $columns) {
        foreach ($columns as $column => $definition) {
            if (!$DB->fieldExists($table, $column, false)) {
                $DB->doQuery('ALTER TABLE ' . $DB->quoteName($table) . ' ADD ' . $DB->quoteName($column) . ' ' . $definition);
            }
        }
    }

    // Rights created in THIS run. Upgrades run install again; an existing right keeps what an
    // admin set in the matrix.
    $all_names  = array_values(RightDefinition::names());
    $new_rights = array_values(array_diff($all_names, array_keys(ProfileRight::getAllPossibleRights())));
    if ($new_rights !== []) {
        ProfileRight::addProfileRights($new_rights);
    }

    // All profiles from the DB - never the session (a CLI install has none).
    $profiles = [];
    foreach ($DB->request(['SELECT' => ['id', 'interface'], 'FROM' => 'glpi_profiles']) as $row) {
        $profiles[(int) $row['id']] = ['interface' => (string) $row['interface'], 'config' => 0, 'computer' => 0];
    }
    foreach ($DB->request([
        'SELECT' => ['profiles_id', 'name', 'rights'],
        'FROM'   => 'glpi_profilerights',
        'WHERE'  => ['name' => ['config', 'computer']],
    ]) as $row) {
        $pid = (int) $row['profiles_id'];
        if (isset($profiles[$pid])) {
            $profiles[$pid][(string) $row['name']] = (int) $row['rights'];
        }
    }

    // Not behind an "any new rights?" check: the Super-Admin grant runs on every install and
    // upgrade. seed() applies the new-rights-only rule to ordinary profiles itself.
    $existing = array_values(array_diff($all_names, $new_rights));
    foreach (RightSeeder::seed($existing, $profiles) as $pid => $rights) {
        ProfileRight::updateProfileRights($pid, $rights);
    }

    // Hourly. External mode: never run from a web request (a pull can outlive the ~490 s limit).
    // register() is idempotent; an upgrade keeps the admin's chosen frequency.
    CronTask::register('GlpiPlugin\\Sophosinfo\\Cron', 'Sync', HOUR_TIMESTAMP, [
        'comment' => 'Pull each Sophos Central tenant, correlate endpoints with Computers, write the Antivirus row',
        'mode'    => CronTask::MODE_EXTERNAL,
    ]);

    return true;
}
