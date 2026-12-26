<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

/** The OpenID discovery document could not be safely obtained. */
class OpenIdConfigurationUnavailableException extends IdentityProviderUnavailableException
{
    public function __construct(?\Throwable $previous = null, ?int $upstreamStatus = null, bool $retryable = true)
    {
        parent::__construct('OpenID configuration is unavailable.', $previous, $upstreamStatus, $retryable);
    }

    public function operation(): string
    {
        return 'openid_discovery';
    }
}
