<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

/** The authorization code could not be exchanged because the token endpoint is down. */
class TokenEndpointUnavailableException extends IdentityProviderUnavailableException
{
    public function __construct(?\Throwable $previous = null, ?int $upstreamStatus = null)
    {
        parent::__construct('Token endpoint is unavailable.', $previous, $upstreamStatus);
    }

    public function operation(): string
    {
        return 'token_exchange';
    }
}
