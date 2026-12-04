<?php

namespace GlpiPlugin\Sophosinfo\Sophos;

/**
 * A failed Sophos call. The message is safe to show in Setup: it never holds a token or a secret
 * (the client redacts both), only the HTTP status, Sophos's own message and its correlation id.
 */
final class SophosException extends \RuntimeException
{
    public function __construct(string $message, private int $status = 0, private string $reason = 'response')
    {
        parent::__construct($message, $status);
    }

    public function status(): int
    {
        return $this->status;
    }

    /** Short key: transport, auth, forbidden, not_found, rate_limited, server, response, not_tenant, region, incomplete, http */
    public function reason(): string
    {
        return $this->reason;
    }
}
