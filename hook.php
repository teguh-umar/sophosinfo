<?php

// GLPI calls plugin_sophosinfo_install() / plugin_sophosinfo_uninstall() from this file.
require_once __DIR__ . '/install/install.php';
require_once __DIR__ . '/install/uninstall.php';

use GlpiPlugin\Sophosinfo\RightDefinition;
use GlpiPlugin\Sophosinfo\SearchOptions;

/**
 * Sophos search options on Computer (IDs 8400-8409, allocated in hub §2 on 2026-12-04). Core calls this
 * by name (Plugin::getAddSearchOptionsNew); there is no $PLUGIN_HOOKS entry for it.
 */
function plugin_sophosinfo_getAddSearchOptionsNew($itemtype)
{
    if (!Session::haveRight(RightDefinition::VIEW, READ)) {
        return [];
    }
    return SearchOptions::forItemtype((string) $itemtype);
}
