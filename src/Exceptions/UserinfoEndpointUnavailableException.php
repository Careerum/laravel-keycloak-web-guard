<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

/** The user profile could not be loaded because the userinfo endpoint is down. */
class UserinfoEndpointUnavailableException extends IdentityProviderUnavailableException
{
    public function __construct(?\Throwable $previous = null, ?int $upstreamStatus = null)
    {
        parent::__construct('Userinfo endpoint is unavailable.', $previous, $upstreamStatus);
    }

    public function operation(): string
    {
        return 'userinfo';
    }
}
