<?php

namespace Careerum\KeycloakWebGuard\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static getLoginUrl()
 * @method static getLogoutUrl()
 * @method static getAccessToken(string $code)
 * @method static getUserProfile(array $credentials)
 * @method static forgetToken()
 * @method static saveState()
 * @method static bool validateState(mixed $state)
 * @method static bool consumeState(mixed $state)
 * @method static forgetState()
 */
class KeycloakWeb extends Facade
{
    /**
     * Get the registered name of the component.
     *
     * @return string
     */
    protected static function getFacadeAccessor()
    {
        return 'keycloak-web';
    }
}
