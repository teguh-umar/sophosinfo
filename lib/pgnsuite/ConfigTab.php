<?php

/**
 * PGN Suite — shared settings page, one entry in the Setup sidebar (revision r6).
 * Its title is the customisable suite label (default "ICT Tools"), the same one the
 * Tools ICT menu uses, edited in this page's own "General" section.
 *
 * r6 (2026-12-09, user request): installed versions on this page, so an admin need not
 * open Setup > Plugins. Each plugin's entry in the sub-nav shows its installed version,
 * and a "Versions" section lists every suite plugin that registered a section, with
 * name, key, installed version and the ConfigTab revision its copy ships. Read-only;
 * the section hook and every public method are unchanged (CONTRACT_VERSION stays 1).
 *
 * r5 (2026-10-27, user decision): the settings moved OUT of Setup > General (they
 * were a tab there up to r4) into their own Setup entry. The section hook below is
 * unchanged, so a plugin's own settings code needs no change; it ships this file and
 * front/pgnsuite.settings.php (byte-identical, see shared/pgnsuite/front/).
 *
 * CANONICAL COPY: …/Documents/PGN GLPI Suite/shared/pgnsuite/ConfigTab.php
 * Every PGN plugin ships this file byte-identical at lib/pgnsuite/ConfigTab.php.
 * Never edit a plugin's copy on its own — change the canonical copy, bump
 * CONTRACT_VERSION if the API changes, and redistribute to every plugin (hub §5).
 */

namespace GlpiPlugin\Pgnsuite;

use CommonGLPI;
use Config;
use Html;
use Plugin;
use Session;

final class ConfigTab extends CommonGLPI
{
    public const CONTRACT_VERSION = 1;

    /** Revision of this shared file (r6). Shown in the "Versions" section. */
    public const REVISION = 6;

    public const HOOK = 'pgnsuite_config_section';

    /** Same context, key and default as Menu and AssetTab (each reads it itself). */
    public const CONFIG_CONTEXT = 'pgnsuite';
    public const DEFAULT_LABEL  = 'ICT Tools';
    public const LABEL_MAX      = 40;

    /** Every plugin ships this controller; the menu points at the first one found. */
    public const PAGE_FILE = 'front/pgnsuite.settings.php';

    /** Core's Setup sector key. */
    private const SECTOR = 'config';

    private const SESSION_KEY = 'pgnsuite_active_section';

    /** Not valid plugin keys (those match /^[a-z0-9]+$/), so they never collide. */
    private const GENERAL  = '_general';
    private const VERSIONS = '_versions';

    /** Revision marker every copy carries in its header comment ("(revision rN)"). */
    private const REVISION_PATTERN = '/\(revision r(\d+)\)/';

    /**
     * Call from plugin_init_<plugin>(), as before (no argument: the r4 call sites stay).
     * Adds this class to the Setup sector for the calling plugin, read from the calling
     * setup.php's path because every plugin calls this before it sets its section hook,
     * and for every plugin that has registered a section so far. Repeated calls are
     * harmless: core keys the entry by class name, so the sidebar shows one entry.
     */
    public static function register(): void
    {
        global $PLUGIN_HOOKS;

        $plugins = array_keys($PLUGIN_HOOKS[self::HOOK] ?? []);
        $caller  = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 1)[0]['file'] ?? '';
        if (preg_match('#[\\\\/](?:plugins|marketplace)[\\\\/]([a-z0-9]+)[\\\\/]setup\.php$#', (string) $caller, $m)) {
            $plugins[] = $m[1];
        }

        foreach (array_unique($plugins) as $plugin) {
            if (!is_string($plugin) || !preg_match('/^[a-z0-9]+$/', $plugin)) {
                continue;
            }
            $current = $PLUGIN_HOOKS['menu_toadd'][$plugin][self::SECTOR] ?? [];
            $current = is_array($current) ? $current : [$current];
            if (!in_array(self::class, $current, true)) {
                $current[] = self::class;
            }
            $PLUGIN_HOOKS['menu_toadd'][$plugin][self::SECTOR] = $current;
        }
    }

    public static function label(): string
    {
        static $label = null;
        if ($label === null) {
            $value = Config::getConfigurationValues(self::CONFIG_CONTEXT, ['label'])['label'] ?? '';
            $label = is_string($value) && trim($value) !== '' ? trim($value) : self::DEFAULT_LABEL;
        }
        return $label;
    }

    public static function getTypeName($nb = 0)
    {
        return self::label();
    }

    public static function getIcon()
    {
        return 'ti ti-adjustments-alt';
    }

    /**
     * One entry under Setup. Hidden for a user who may see no section, and while no
     * active plugin ships the page controller (e.g. mid-rollout).
     *
     * @return array|false
     */
    public static function getMenuContent()
    {
        $page = self::pagePath();
        if ($page === null || self::allSections() === []) {
            return false;
        }
        return [
            'title' => self::label(),
            'page'  => $page,
            'icon'  => self::getIcon(),
        ];
    }

    /**
     * The settings page itself. Called by every plugin's front/pgnsuite.settings.php.
     */
    public static function displayPage(): void
    {
        $sections = self::allSections();
        if ($sections === []) {
            Html::displayRightError();
            return;
        }
        Html::header(self::label(), '', self::SECTOR, strtolower(self::class));
        self::renderSections($sections);
        Html::footer();
    }

    /**
     * URL a plugin's config controller redirects to after saving, landing back
     * on this page with the plugin's own section selected.
     */
    public static function getReturnUrl(string $section): string
    {
        $_SESSION[self::SESSION_KEY] = $section;
        $page = self::pagePath();
        return $page !== null ? Html::getPrefixedUrl($page) : Config::getFormURL();
    }

    /**
     * The suite's own "General" section: the label form. Posts to core
     * config.form.php with config_context, which saves through configUpdate() below.
     */
    public static function renderGeneral(): void
    {
        $stored = Config::getConfigurationValues(self::CONFIG_CONTEXT, ['label'])['label'] ?? '';

        echo '<form method="post" action="' . htmlescape(Config::getFormURL()) . '">';
        echo '<div class="card"><div class="card-body">';
        echo '<div class="mb-3" style="max-width:32rem">';
        echo '<label class="form-label" for="pgnsuite-label">' . htmlescape(__('Name')) . '</label>';
        echo sprintf(
            '<input type="text" class="form-control" id="pgnsuite-label" name="label" value="%s" maxlength="%d" placeholder="%s">',
            htmlescape(is_string($stored) ? $stored : ''),
            self::LABEL_MAX,
            htmlescape(self::DEFAULT_LABEL)
        );
        echo '<div class="form-text">'
            . htmlescape(sprintf(
                'Shown as the sidebar menu, this settings page under Setup and the asset tab. '
                . 'Leave empty for "%s". Other users see a new name after they log in again.',
                self::DEFAULT_LABEL
            ))
            . '</div>';
        echo '</div>';
        echo Html::hidden('config_context', ['value' => self::CONFIG_CONTEXT]);
        echo Html::hidden('config_class', ['value' => self::class]);
        echo Html::submit(_sx('button', 'Save'), ['name' => 'update', 'class' => 'btn btn-primary']);
        echo '</div></div>';
        Html::closeForm();
    }

    /**
     * Called by core Config::prepareInputForUpdate() (config_class). Its return value
     * is exactly what gets stored, so only "label" can be written through this form.
     * core config.form.php checks only config READ, so UPDATE is enforced here.
     * Core redirects back to the referer, which is this settings page.
     */
    public static function configUpdate(array $input): array
    {
        if (!Session::haveRight('config', UPDATE)) {
            return [];
        }
        $label = preg_replace('/[\p{C}]+/u', '', (string) ($input['label'] ?? ''));
        $label = trim(preg_replace('/\s+/u', ' ', (string) $label) ?? '');
        $label = mb_substr($label, 0, self::LABEL_MAX);

        // The sidebar is cached per session: rebuild it for this admin now.
        unset($_SESSION['glpimenu']);
        $_SESSION[self::SESSION_KEY] = self::GENERAL;

        return ['label' => $label];
    }

    /**
     * "/plugins/<key>/front/pgnsuite.settings.php" of the first active plugin that
     * ships the controller, in the order plugins registered their sections.
     */
    private static function pagePath(): ?string
    {
        global $PLUGIN_HOOKS;

        static $page = false;
        if ($page !== false) {
            return $page;
        }
        foreach (array_keys($PLUGIN_HOOKS[self::HOOK] ?? []) as $plugin) {
            if (!is_string($plugin) || !preg_match('/^[a-z0-9]+$/', $plugin) || !Plugin::isPluginActive($plugin)) {
                continue;
            }
            $dir = Plugin::getPhpDir($plugin);
            if (is_string($dir) && is_file($dir . '/' . self::PAGE_FILE)) {
                return $page = '/plugins/' . $plugin . '/' . self::PAGE_FILE;
            }
        }
        return $page = null;
    }

    /**
     * @param array<string, array{title: string, icon: string, order: int, render: string}> $sections
     */
    private static function renderSections(array $sections): void
    {
        $requested = $_GET['section'] ?? null;
        $active    = is_string($requested) ? $requested : ($_SESSION[self::SESSION_KEY] ?? null);
        unset($_SESSION[self::SESSION_KEY]);
        if (!isset($sections[$active])) {
            $active = array_key_first($sections);
        }

        // Not .nav-pills: its primary-tinted active state (#FEC95C on the default palette)
        // is unreadable. Core's --glpi-tabs-* variables match GLPI's own vertical tabs in
        // every palette; the active marker uses the active text color, which each
        // palette pairs with its active background.
        echo '<style>'
            . '.pgnsuite-subnav .nav-link{background:var(--glpi-tabs-bg);color:var(--glpi-tabs-fg);'
            . 'border:1px solid var(--glpi-tabs-border-color);border-left:5px solid transparent;'
            . 'border-radius:0;margin-bottom:-1px;text-align:left}'
            . '.pgnsuite-subnav .nav-link:hover{color:var(--glpi-tabs-active-fg)}'
            . '.pgnsuite-subnav .nav-link.active{background:var(--glpi-tabs-active-bg);'
            . 'color:var(--glpi-tabs-active-fg);border-left-color:var(--glpi-tabs-active-fg);font-weight:bold}'
            // The sub-nav is as wide as its longest title (capped), not a quarter of the page.
            . '.pgnsuite-config-nav{flex:0 0 auto}'
            . '.pgnsuite-config-nav .nav-link{white-space:nowrap}'
            . '@media (min-width:768px){.pgnsuite-config-nav{width:max-content;max-width:16rem}'
            . '.pgnsuite-config-nav .nav-link{overflow:hidden;text-overflow:ellipsis}}'
            . '.pgnsuite-config-body{flex:1 1 auto;min-width:0}'
            . '.pgnsuite-version{font-weight:normal;opacity:.7}'
            . '</style>';
        echo '<div class="d-flex flex-column flex-md-row gap-3 pgnsuite-config">';
        echo '<div class="pgnsuite-config-nav"><div class="nav flex-column pgnsuite-subnav" role="tablist">';
        $installed = self::installedPlugins(array_keys($sections));
        foreach ($sections as $key => $section) {
            $is_active = $key === $active;
            $version   = $installed[$key]['version'] ?? '';
            echo sprintf(
                '<button type="button" class="nav-link%s" data-bs-toggle="pill" data-bs-target="#pgnsuite-%s" role="tab" aria-selected="%s" title="%s"><i class="%s me-2"></i>%s%s</button>',
                $is_active ? ' active' : '',
                htmlescape($key),
                $is_active ? 'true' : 'false',
                htmlescape($version !== '' ? $section['title'] . ' ' . $version : $section['title']),
                htmlescape($section['icon']),
                htmlescape($section['title']),
                $version !== '' ? '<small class="pgnsuite-version ms-2">' . htmlescape($version) . '</small>' : ''
            );
        }
        echo '</div></div>';

        echo '<div class="pgnsuite-config-body"><div class="tab-content">';
        foreach ($sections as $key => $section) {
            echo sprintf(
                '<div class="tab-pane fade%s" id="pgnsuite-%s" role="tabpanel">',
                $key === $active ? ' show active' : '',
                htmlescape($key)
            );
            call_user_func($section['render']);
            echo '</div>';
        }
        echo '</div></div></div>';
    }

    private static function canEditLabel(): bool
    {
        return Session::haveRight('config', UPDATE);
    }

    /**
     * The suite's "Versions" section: every active suite plugin that registered a section
     * (whether or not this user may see it), its installed version as in Setup > Plugins,
     * and the ConfigTab revision its own copy ships. Read-only.
     */
    public static function renderVersions(): void
    {
        $keys = self::registeredPlugins();
        $installed = self::installedPlugins($keys);
        uasort(
            $installed,
            static fn(array $a, array $b): int => strcasecmp($a['name'], $b['name'])
        );

        echo '<div class="card"><div class="card-body">';
        echo '<table class="table table-sm table-hover mb-2"><thead><tr>'
            . '<th>' . htmlescape(__('Plugin')) . '</th>'
            . '<th>' . htmlescape(__('Directory')) . '</th>'
            . '<th>' . htmlescape(__('Version')) . '</th>'
            . '<th>ConfigTab</th>'
            . '</tr></thead><tbody>';
        foreach ($installed as $key => $plugin) {
            $revision = self::copyRevision($key);
            echo '<tr>'
                . '<td>' . htmlescape($plugin['name']) . '</td>'
                . '<td><code>' . htmlescape($key) . '</code></td>'
                . '<td>' . htmlescape($plugin['version']) . '</td>'
                . '<td>' . htmlescape($revision !== null ? 'r' . $revision : '≤ r4') . '</td>'
                . '</tr>';
        }
        echo '</tbody></table>';
        echo '<div class="form-text">'
            . htmlescape(sprintf(
                'Installed versions, as in Setup > Plugins. This page runs ConfigTab r%d; '
                . 'a plugin with an older copy gets the current one in its next release.',
                self::REVISION
            ))
            . '</div>';
        echo '</div></div>';
    }

    /**
     * Active plugins that registered a section, in registration order.
     *
     * @return list<string>
     */
    private static function registeredPlugins(): array
    {
        global $PLUGIN_HOOKS;

        $keys = [];
        foreach (array_keys($PLUGIN_HOOKS[self::HOOK] ?? []) as $plugin) {
            if (is_string($plugin) && preg_match('/^[a-z0-9]+$/', $plugin) && Plugin::isPluginActive($plugin)) {
                $keys[] = $plugin;
            }
        }
        return $keys;
    }

    /**
     * Name and installed version (glpi_plugins) per plugin key, one query per request.
     *
     * @param list<string> $keys
     * @return array<string, array{name: string, version: string}>
     */
    private static function installedPlugins(array $keys): array
    {
        global $DB;

        static $cache = [];
        $missing = array_values(array_diff(
            array_filter($keys, static fn($k): bool => is_string($k) && preg_match('/^[a-z0-9]+$/', $k) === 1),
            array_keys($cache)
        ));
        if ($missing !== []) {
            foreach ($missing as $key) {
                $cache[$key] = null;
            }
            foreach ($DB->request([
                'SELECT' => ['directory', 'name', 'version'],
                'FROM'   => Plugin::getTable(),
                'WHERE'  => ['directory' => $missing],
            ]) as $row) {
                $cache[(string) $row['directory']] = [
                    'name'    => (string) $row['name'],
                    'version' => (string) $row['version'],
                ];
            }
        }

        $out = [];
        foreach ($keys as $key) {
            if (is_string($key) && isset($cache[$key])) {
                $out[$key] = $cache[$key];
            }
        }
        return $out;
    }

    /** The revision a plugin's own copy of this file declares, or null before r5. */
    private static function copyRevision(string $plugin): ?int
    {
        $dir = Plugin::getPhpDir($plugin);
        if (!is_string($dir)) {
            return null;
        }
        $head = @file_get_contents($dir . '/lib/pgnsuite/ConfigTab.php', false, null, 0, 1024);
        if (!is_string($head) || preg_match(self::REVISION_PATTERN, $head, $m) !== 1) {
            return null;
        }
        return (int) $m[1];
    }

    /**
     * Plugin sections, the suite's Versions section, and, for core config UPDATE
     * holders, the suite's General section.
     *
     * @return array<string, array{title: string, icon: string, order: int, render: string}>
     */
    private static function allSections(): array
    {
        $sections = self::sections();
        if ($sections !== []) {
            $sections[self::VERSIONS] = [
                'title'  => __('Versions'),
                'icon'   => 'ti ti-versions',
                'order'  => PHP_INT_MAX - 1,
                'render' => self::class . '::renderVersions',
            ];
        }
        if ($sections !== [] && self::canEditLabel()) {
            $sections[self::GENERAL] = [
                'title'  => __('General'),
                'icon'   => 'ti ti-tag',
                'order'  => PHP_INT_MAX,
                'render' => self::class . '::renderGeneral',
            ];
        }
        return $sections;
    }

    /**
     * @return array<string, array{title: string, icon: string, order: int, render: string}>
     */
    private static function sections(): array
    {
        global $PLUGIN_HOOKS;

        $sections = [];
        foreach ($PLUGIN_HOOKS[self::HOOK] ?? [] as $plugin => $provider) {
            if (
                !is_string($plugin)
                || !preg_match('/^[a-z0-9]+$/', $plugin)
                || !is_string($provider)
                || !Plugin::isPluginActive($plugin)
                || !is_callable($provider)
            ) {
                continue;
            }
            // A provider returns null when the current user may not see its section.
            $section = call_user_func($provider);
            if (
                !is_array($section)
                || !is_string($section['title'] ?? null)
                || !is_string($section['render'] ?? null)
                || !is_callable($section['render'])
            ) {
                continue;
            }
            $sections[$plugin] = [
                'title'  => $section['title'],
                'icon'   => is_string($section['icon'] ?? null) ? $section['icon'] : 'ti ti-settings',
                'order'  => (int) ($section['order'] ?? 500),
                'render' => $section['render'],
            ];
        }

        uasort(
            $sections,
            static fn(array $a, array $b): int => [$a['order'], $a['title']] <=> [$b['order'], $b['title']]
        );

        return $sections;
    }
}
