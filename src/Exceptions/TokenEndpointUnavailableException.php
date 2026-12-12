<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

use RuntimeException;

/**
 * The token endpoint could not be reached or reported an outage (#778).
 *
 * Thrown instead of returning an empty token array: an empty token from a
 * transport failure made the callback redirect to login, which restarted the
 * whole flow and looped while the identity provider was down. A 4xx answer
 * (invalid/expired code) is NOT a token endpoint outage and keeps returning
 * an empty token so the existing single retry can run.
 */
class TokenEndpointUnavailableException extends RuntimeException
{
    private ?int $upstreamStatus;
    private bool $retryable;

    public function __construct(?\Throwable $previous = null, ?int $upstreamStatus = null, bool $retryable = true)
    {
        $this->upstreamStatus = $upstreamStatus;
        $this->retryable = $retryable;
        // Keep the transport cause for callers; sanitize it at telemetry boundaries.
        parent::__construct('Token endpoint is unavailable.', 0, $previous);
    }

    public function getUpstreamStatus(): ?int
    {
        return $this->upstreamStatus;
    }

    public function operation(): string
    {
        return 'token_exchange';
    }

    public function retryable(): bool
    {
        return $this->retryable;
    }
}