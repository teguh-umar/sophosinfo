<?php

namespace GlpiPlugin\Sophosinfo;

/**
 * Pure plan for which profile rights to write on install/upgrade (hub §4).
 * `plugin:install --force` re-runs install on every upgrade, so:
 * - ordinary profiles receive only the rights created in THIS run, never a re-derived value;
 * - the super-admin (the profile holding UPDATE on core `config`, found by right, never by name
 *   or id) receives the full mask on EVERY run, including when no right is new.
 * If no profile holds that right, nobody gets extra rights.
 */
final class RightSeeder
{
    /**
     * @param string[]                                                         $existing_rights right names already registered
     * @param array<int, array{interface: string, config: int, computer: int}> $profiles        profile id => core masks
     * @return array<int, array<string, int>> profile id => right name => mask to write
     */
    public static function seed(array $existing_rights, array $profiles): array
    {
        $new = array_values(array_diff(array_values(RightDefinition::names()), $existing_rights));

        $out = [];
        foreach ($profiles as $id => $profile) {
            if (($profile['config'] & UPDATE) === UPDATE) {
                $out[$id] = RightDefinition::ALL;
                continue;
            }
            if ($new === [] || $profile['interface'] !== 'central') {
                continue;
            }
            $rights = [];
            foreach ($new as $name) {
                $rights[$name] = match ($name) {
                    RightDefinition::CONFIG => $profile['config'] & (READ | UPDATE),
                    // Who may read Computers may read their protection state.
                    RightDefinition::VIEW   => $profile['computer'] & READ,
                    default                 => 0,
                };
            }
            $out[$id] = $rights;
        }
        return $out;
    }
}
