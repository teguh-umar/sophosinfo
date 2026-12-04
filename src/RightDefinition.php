<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Single source of truth for the plugin's profile rights.
 *
 * | right                    | mask          | gates                                                         |
 * |--------------------------|---------------|---------------------------------------------------------------|
 * | plugin_sophosinfo_config | READ | UPDATE | Setup section, connections, Sync now, link decisions          |
 * | plugin_sophosinfo_view   | READ          | pages, the Computer section, search options                    |
 */
final class RightDefinition
{
    public const CONFIG = 'plugin_sophosinfo_config';
    public const VIEW   = 'plugin_sophosinfo_view';

    /** right name => the full mask a super-admin receives */
    public const ALL = [
        self::CONFIG => READ | UPDATE,
        self::VIEW   => READ,
    ];

    /** @return array{config: string, view: string} */
    public static function names(): array
    {
        return ['config' => self::CONFIG, 'view' => self::VIEW];
    }

    /** @return array<int, string> column labels for Profile::displayRightsChoiceMatrix */
    public static function rightsMatrix(string $name): array
    {
        return match ($name) {
            self::CONFIG => [READ => __('Read'), UPDATE => __('Update')],
            self::VIEW   => [READ => __('Read')],
            default      => [],
        };
    }
}
