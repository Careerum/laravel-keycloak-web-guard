<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

/**
 * The user profile could not be obtained from the identity provider for an
 * established token (#779).
 *
 * The previous behavior branched on app.debug: a debug app threw
 * KeycloakCallbackException while production silently returned "not
 * authenticated", hiding a data defect behind a login redirect loop. The
 * control flow is now identical regardless of APP_DEBUG — this exception is
 * always thrown. APP_DEBUG may only change how much safe diagnostics the
 * application adds at its own telemetry/rendering boundary, never the
 * exception type or control flow.
 */
class InvalidUserProfileException extends KeycloakCallbackException
{
    public function __construct()
    {
        parent::__construct('User cannot be authenticated.');
    }

    /** Operation label for telemetry tagging. */
    public function operation(): string
    {
        return 'user_profile';
    }
}