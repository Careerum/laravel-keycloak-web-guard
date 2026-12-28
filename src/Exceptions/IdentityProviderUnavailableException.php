<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

use RuntimeException;

/**
 * Keycloak could not be reached or answered with a server error: a temporary
 * outage, not a problem with the user, the code or the token.
 */
abstract class IdentityProviderUnavailableException extends RuntimeException
{
    public function __construct(
        string $message,
        ?\Throwable $previous = null,
        private readonly ?int $upstreamStatus = null,
        private readonly bool $retryable = true,
    ) {
        // Keep the transport cause for callers; sanitize it at telemetry boundaries.
        parent::__construct($message, 0, $previous);
    }

    /** A stable label of the failed step, safe to export to logs and error trackers. */
    abstract public function operation(): string;

    public function getUpstreamStatus(): ?int
    {
        return $this->upstreamStatus;
    }

    public function retryable(): bool
    {
        return $this->retryable;
    }
}
