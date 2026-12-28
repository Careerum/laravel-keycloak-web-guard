<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

/** Keycloak answered, but the token or the profile it returned cannot identify a user. */
class InvalidUserProfileException extends KeycloakCallbackException
{
    public function __construct()
    {
        parent::__construct('User cannot be authenticated.');
    }

    /** A stable label of the failed step, safe to export to logs and error trackers. */
    public function operation(): string
    {
        return 'user_profile';
    }
}
