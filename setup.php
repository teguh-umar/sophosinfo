<?php

/**
 * Sophos Info (sophosinfo) - Sophos Central endpoints, licences and alerts on GLPI Computers
 * (GLPI plugin suite plugin #16).
 *
 * @author  Teguh DHAMAR
 * @license GPL-3.0-or-later
 */

define('PLUGIN_SOPHOSINFO_VERSION', '0.2.0-rc1');
define('PLUGIN_SOPHOSINFO_MIN_GLPI', '11.0');
define('PLUGIN_SOPHOSINFO_MAX_GLPI', '11.99.99');

function plugin_version_sophosinfo()
{
    return [
        'name'         => 'Sophos Info',
        'version'      => PLUGIN_SOPHOSINFO_VERSION,
        'author'       => 'Teguh DHAMAR',
        'license'      => 'GPL-3.0-or-later',
        'homepage'     => '',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_SOPHOSINFO_MIN_GLPI,
                'max' => PLUGIN_SOPHOSINFO_MAX_GLPI,
            ],
        ],
    ];
}

function plugin_sophosinfo_check_prerequisites()
{
    return true;
}

function plugin_sophosinfo_check_config()
{
    return true;
}

function plugin_init_sophosinfo()
{
    global $PLUGIN_HOOKS;

    // GLPI 11's CheckCsrfListener validates and consumes CSRF tokens: never checkCSRF() ourselves.
    $PLUGIN_HOOKS['csrf_compliant']['sophosinfo'] = true;

    // Only GLPIKey::getFields() reads this, to re-encrypt the column when the GLPI key is rotated.
    // It neither encrypts nor masks: Connection encrypts, and no form ever renders the value.
    $PLUGIN_HOOKS['secured_fields']['sophosinfo'] = ['glpi_plugin_sophosinfo_connections.client_secret'];

    // Shared suite classes (hub §5): the first plugin that loads supplies each class.
    // class_exists(..., false) skips the autoloader, which would look for a nonexistent plugins/pgnsuite/.
    if (!class_exists(\GlpiPlugin\Pgnsuite\Menu::class, false)) {
        require_once __DIR__ . '/lib/pgnsuite/Menu.php';
    }
    \GlpiPlugin\Pgnsuite\Menu::register('sophosinfo');
    $PLUGIN_HOOKS[\GlpiPlugin\Pgnsuite\Menu::HOOK]['sophosinfo'] = 'GlpiPlugin\Sophosinfo\Menu::entry';

    if (!class_exists(\GlpiPlugin\Pgnsuite\ConfigTab::class, false)) {
        require_once __DIR__ . '/lib/pgnsuite/ConfigTab.php';
    }
    \GlpiPlugin\Pgnsuite\ConfigTab::register();
    // The wrench in Setup > Plugins opens the shared settings page on this plugin's section (hub §4).
    $PLUGIN_HOOKS['config_page']['sophosinfo'] = 'front/pgnsuite.settings.php?section=sophosinfo';
    $PLUGIN_HOOKS[\GlpiPlugin\Pgnsuite\ConfigTab::HOOK]['sophosinfo'] = 'GlpiPlugin\Sophosinfo\SuiteConfig::section';

    if (!class_exists(\GlpiPlugin\Pgnsuite\AssetTab::class, false)) {
        require_once __DIR__ . '/lib/pgnsuite/AssetTab.php';
    }
    // A plain string: the Computer check is made again in AssetSection::sections() at render time.
    \GlpiPlugin\Pgnsuite\AssetTab::register(['Computer']);
    $PLUGIN_HOOKS[\GlpiPlugin\Pgnsuite\AssetTab::HOOK]['sophosinfo'] = 'GlpiPlugin\Sophosinfo\AssetSection::sections';

    // The rights matrix on Administration > Profiles.
    Plugin::registerClass(\GlpiPlugin\Sophosinfo\Profile::class, ['addtabon' => 'Profile']);

    // Search options on Computer: plugin_sophosinfo_getAddSearchOptionsNew() in hook.php (core calls it by name).
}
