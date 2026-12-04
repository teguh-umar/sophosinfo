<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Search options added to Computer (IDs 8400-8409, allocated in hub §2 on 2026-12-04; 8400-8402 used).
 * Pure: hook.php's plugin_sophosinfo_getAddSearchOptionsNew() checks the view right and returns these.
 * Read from the plugin's assets table (one row per Computer carrying the Sophos Antivirus row), joined
 * with itemtype + items_id, so core search, saved searches and dashboards can filter on them.
 */
final class SearchOptions
{
    public const TABLE = 'glpi_plugin_sophosinfo_assets';
    public const IDS = [8400, 8401, 8402];

    /** @return list<array<string, mixed>> */
    public static function forItemtype(string $itemtype): array
    {
        if ($itemtype !== 'Computer') {
            return [];
        }

        $base = [
            'table'         => self::TABLE,
            'forcegroupby'  => true,
            'massiveaction' => false,
            'joinparams'    => ['jointype' => 'itemtype_item'],
        ];

        return [
            ['id' => 8400, 'field' => 'health', 'name' => __('Sophos - Health', 'sophosinfo'), 'datatype' => 'string'] + $base,
            ['id' => 8401, 'field' => 'last_seen_at', 'name' => __('Sophos - Last seen', 'sophosinfo'), 'datatype' => 'datetime'] + $base,
            ['id' => 8402, 'field' => 'match_method', 'name' => __('Sophos - Link method', 'sophosinfo'), 'datatype' => 'string'] + $base,
        ];
    }
}
