<?php

namespace GlpiPlugin\Sophosinfo\Sophos;

/**
 * One Sophos SIEM event -> the few fields the plugin keeps. Who, where and which file stay in
 * Sophos: no user, location, IP or hash is stored (the endpoint row already has its host facts).
 * Pure and shape-tolerant; an event without an endpoint (a tenant health check) is skipped.
 */
final class EventMapper
{
    public const TYPE_PATTERN = '/^[A-Za-z0-9:_.\-]{1,128}$/';

    /**
     * @param array<mixed> $e
     * @return array{sophos_id: string, endpoint_sophos_id: string, type: string, name: string, severity: string, created_at: ?string}|null
     */
    public static function map(array $e): ?array
    {
        $id = Shape::str($e, 'id', '', 64);
        $endpoint = Shape::str($e, 'endpoint_id', '', 64);
        $type = Shape::str($e, 'type', '', 128);
        if (!preg_match(EndpointMapper::ID_PATTERN, $id) || !preg_match(EndpointMapper::ID_PATTERN, $endpoint) || !preg_match(self::TYPE_PATTERN, $type)) {
            return null;
        }
        // Control characters become one space; runs of spaces collapse.
        $name = trim((string) preg_replace(['/[^\P{C}]+/u', '/ {2,}/'], ' ', Shape::str($e, 'name', '', 1000)));
        return [
            'sophos_id'          => $id,
            'endpoint_sophos_id' => $endpoint,
            'type'               => $type,
            'name'               => $name,
            'severity'           => strtolower(Shape::str($e, 'severity', '', 16)),
            'created_at'         => Shape::time($e, 'created_at'),
        ];
    }

    /** "Event::Endpoint::UpdateSuccess" -> "UpdateSuccess", for display when an event has no name. */
    public static function shortType(string $type): string
    {
        $pos = strrpos($type, '::');
        return $pos === false ? $type : substr($type, $pos + 2);
    }
}
