<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

class InvalidCallbackStateException extends KeycloakCallbackException
{
    public function __construct(public readonly InvalidStateReason $reason = InvalidStateReason::Unknown)
    {
        parent::__construct('Invalid state');
    }
}
