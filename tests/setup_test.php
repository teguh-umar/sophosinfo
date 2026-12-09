<?php

require __DIR__ . '/bootstrap.php';

$src = (string) file_get_contents(SOPHOS_ROOT . '/setup.php');

check('version is 0.3.0-rc1', preg_match("~define\('PLUGIN_SOPHOSINFO_VERSION',\s*'0\.3\.0-rc1'\)~", $src) === 1);
check('author is Teguh DHAMAR (charter §1)', str_contains($src, "'author'       => 'Teguh DHAMAR'"));
check('licence GPL-3.0-or-later', str_contains($src, "'license'      => 'GPL-3.0-or-later'"));
check('csrf_compliant', str_contains($src, "\$PLUGIN_HOOKS['csrf_compliant']['sophosinfo'] = true;"));
check('secured_fields names the client secret column',
    str_contains($src, "\$PLUGIN_HOOKS['secured_fields']['sophosinfo'] = ['glpi_plugin_sophosinfo_connections.client_secret'];"));
check('menu provider registered', str_contains($src, "Menu::HOOK]['sophosinfo'] = 'GlpiPlugin\\Sophosinfo\\Menu::entry'"));
check('config section provider registered', str_contains($src, "ConfigTab::HOOK]['sophosinfo'] = 'GlpiPlugin\\Sophosinfo\\SuiteConfig::section'"));
check('wrench opens the shared settings page', str_contains($src, "'front/pgnsuite.settings.php?section=sophosinfo'"));
check('asset tab registered on Computer only', str_contains($src, "AssetTab::register(['Computer']);"));
check('asset section provider registered', str_contains($src, "AssetTab::HOOK]['sophosinfo'] = 'GlpiPlugin\\Sophosinfo\\AssetSection::sections'"));
check('profile tab registered', str_contains($src, "Plugin::registerClass(\\GlpiPlugin\\Sophosinfo\\Profile::class, ['addtabon' => 'Profile']);"));

$hook = (string) file_get_contents(SOPHOS_ROOT . '/hook.php');
check('hook.php loads install and uninstall', str_contains($hook, "/install/install.php") && str_contains($hook, "/install/uninstall.php"));
check('search options gated on the view right', str_contains($hook, 'RightDefinition::VIEW, READ'));

// Every class named by a hook in setup.php / hook.php exists, with the named method (no fatal at plugin_init).
$named = [
    'Menu::entry', 'SuiteConfig::section', 'SuiteConfig::render', 'AssetSection::sections', 'AssetSection::render',
    'SearchOptions::forItemtype', 'Cron::cronSync', 'Cron::cronInfo', 'Profile::getTabNameForItem',
];
foreach ($named as $ref) {
    [$class, $method] = explode('::', $ref);
    $file = SOPHOS_ROOT . '/src/' . $class . '.php';
    check("hook target exists: $ref", is_file($file) && preg_match('~function ' . preg_quote($method, '~') . '\(~', (string) file_get_contents($file)) === 1);
}
check('cron registered under the class and task cronSync() serves',
    str_contains((string) file_get_contents(SOPHOS_ROOT . '/install/install.php'), "CronTask::register('GlpiPlugin\\\\Sophosinfo\\\\Cron', 'Sync'")
    && str_contains((string) file_get_contents(SOPHOS_ROOT . '/src/Cron.php'), "public const TASK = 'Sync';"));

$composer = json_decode((string) file_get_contents(SOPHOS_ROOT . '/composer.json'), true);
check('composer PSR-4 maps GlpiPlugin\\Sophosinfo\\ to src/', ($composer['autoload']['psr-4']['GlpiPlugin\\Sophosinfo\\'] ?? '') === 'src/');

done();
