<?php

namespace GlpiPlugin\Sophosinfo\Sophos;

/**
 * One open Sophos alert -> one row of glpi_plugin_sophosinfo_alerts (without connections_id /
 * entities_id). Pure and shape-tolerant. Display only (D3): nothing here ever acts on an alert.
 */
final class AlertMapper
{
    public const SEVERITIES = ['high', 'medium', 'low'];

    /**
     * @param array<mixed> $a
     * @return array<string, mixed>|null null when the record has no usable id
     */
    public static function map(array $a): ?array
    {
        $id = Shape::str($a, 'id', '', 64);
        if (!preg_match(EndpointMapper::ID_PATTERN, $id)) {
            return null;
        }
        $endpoint = Shape::str($a, 'managedAgent.id', '', 64);
        if (!preg_match(EndpointMapper::ID_PATTERN, $endpoint)) {
            $endpoint = '';
        }
        $severity = strtolower(Shape::str($a, 'severity', '', 16));
        $raw = json_encode($a, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);

        return [
            'sophos_id'          => $id,
            'endpoint_sophos_id' => $endpoint,
            'endpoint_name'      => Shape::str($a, 'managedAgent.name'),
            'endpoint_type'      => strtolower(Shape::str($a, 'managedAgent.type', '', 16)),
            'category'           => Shape::str($a, 'category', '', 64),
            'type'               => Shape::str($a, 'type'),
            'severity'           => in_array($severity, self::SEVERITIES, true) ? $severity : ($severity === '' ? '' : 'other'),
            'product'            => Shape::str($a, 'product', '', 64),
            'description'        => Shape::str($a, 'description', '', 2000),
            'raised_at'          => Shape::time($a, 'raisedAt'),
            'raw'                => $raw === false ? '' : $raw,
        ];
    }

    /** Servers / workstations split for the Alerts page; an alert without an endpoint type is neither. */
    public static function kindOf(array $row): string
    {
        return match ($row['endpoint_type'] ?? '') {
            'server'   => 'server',
            'computer' => 'workstation',
            default    => 'other',
        };
    }
}
