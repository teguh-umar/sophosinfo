<?php

namespace GlpiPlugin\Sophosinfo;

use Session;

/**
 * This plugin's entry in the shared ICT Tools sidebar sector (hub §5).
 * Registered in setup.php as the string 'GlpiPlugin\Sophosinfo\Menu::entry'.
 * Order 95 is the slot allocated to this plugin by the suite orchestrator (2026-12-04).
 */
final class Menu
{
    public const ORDER = 95;

    private const BASE = '/plugins/sophosinfo/front/';

    /**
     * Provider for the shared Menu: null when the user may see nothing here. The view right opens the
     * pages; the config right opens Setup. They are independent.
     */
    public static function entry(): ?array
    {
        $view = Session::haveRight(RightDefinition::VIEW, READ);
        $config = Session::haveRight(RightDefinition::CONFIG, READ);
        if (!$view && !$config) {
            return null;
        }

        $options = [];
        if ($view) {
            $options['overview'] = ['title' => __('Overview', 'sophosinfo'), 'icon' => 'ti ti-chart-bar', 'page' => self::BASE . 'overview.php', 'links' => []];
            $options['endpoint'] = ['title' => __('Endpoints', 'sophosinfo'), 'icon' => 'ti ti-devices', 'page' => self::BASE . 'endpoint.php', 'links' => []];
            $options['coverage'] = ['title' => __('Coverage', 'sophosinfo'), 'icon' => 'ti ti-chart-pie', 'page' => self::BASE . 'coverage.php', 'links' => []];
            $options['alert']    = ['title' => __('Alerts', 'sophosinfo'), 'icon' => 'ti ti-alert-triangle', 'page' => self::BASE . 'alert.php', 'links' => []];
            $options['manual']   = ['title' => __('Manual', 'sophosinfo'), 'icon' => 'ti ti-book', 'page' => self::BASE . 'manual.php', 'links' => []];
        }
        // The key must equal the third element of Connection::getSectorizedDetails(): the connection form uses it.
        if ($config) {
            $options['connection'] = ['title' => __('Settings and connections', 'sophosinfo'), 'icon' => 'ti ti-settings', 'page' => self::BASE . 'config.php', 'links' => []];
        }

        return [
            'title'   => __('Sophos Info', 'sophosinfo'),
            'icon'    => 'ti ti-shield-check',
            'page'    => $view ? self::BASE . 'overview.php' : self::BASE . 'config.php',
            'order'   => self::ORDER,
            'links'   => [],
            'options' => $options,
        ];
    }

    /** @return array|false the entry, or false so the sector hides */
    public static function getMenuContent()
    {
        return self::entry() ?? false;
    }
}
