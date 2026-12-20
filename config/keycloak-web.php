<?php

return [
    /**
     * Keycloak Url
     *
     * Generally https://your-server.com/auth
     */
    'base_url' => env('KEYCLOAK_BASE_URL', ''),

    /**
     * Keycloak Realm
     *
     * Default is master
     */
    'realm' => env('KEYCLOAK_REALM', 'master'),

    /**
     * The Keycloak Server realm public key (string).
     *
     * @see Keycloak >> Realm Settings >> Keys >> RS256 >> Public Key
     */
    'realm_public_key' => env('KEYCLOAK_REALM_PUBLIC_KEY', null),

    /**
     * Keycloak Client ID
     *
     * @see Keycloak >> Clients >> Installation
     */
    'client_id' => env('KEYCLOAK_CLIENT_ID', null),

    /**
     * Keycloak Client Secret
     *
     * @see Keycloak >> Clients >> Installation
     */
    'client_secret' => env('KEYCLOAK_CLIENT_SECRET', null),

    /**
     * We can cache the OpenId Configuration
     * The result from /realms/{realm-name}/.well-known/openid-configuration
     *
     * @link https://www.keycloak.org/docs/3.2/securing_apps/topics/oidc/oidc-generic.html
     */
    'cache_openid' => env('KEYCLOAK_CACHE_OPENID', false),

    // Use a shared atomic-lock-capable cache store in multi-replica deployments.
    'openid_cache_store' => env('KEYCLOAK_OPENID_CACHE_STORE', null),
    // Seconds: stale_ttl is the additional lifetime after fresh_ttl.
    'openid_fresh_ttl' => env('KEYCLOAK_OPENID_FRESH_TTL', 300),
    'openid_stale_ttl' => env('KEYCLOAK_OPENID_STALE_TTL', 3600),
    // Maximum discovery GET retry budget in seconds (capped at eight).
    'openid_retry_budget' => env('KEYCLOAK_OPENID_RETRY_BUDGET', 6),

    /**
     * Seconds a started sign-in stays valid for its callback. Each sign-in
     * (e.g. one per tab) keeps its own state until used or expired; keep this
     * at least as long as the realm's "Login timeout" (30 minutes by default).
     */
    'state_ttl' => (int) env('KEYCLOAK_STATE_TTL', 1800),

    /**
     * Page to redirect after callback if there's no "intent"
     *
     * @see Careerum\KeycloakWebGuard\Controllers\AuthController::callback()
     */
    'redirect_url' => '/admin',

    /**
     * The routes for authenticate
     *
     * Accept a string as the first parameter of route() or false to disable the route.
     *
     * The routes will receive the name "keycloak.{route}" and login/callback are required.
     * So, if you make it false, you shoul register a named 'keycloak.login' route and extend
     * the Careerum\KeycloakWebGuard\Controllers\AuthController controller.
     */
    'routes' => [
        'login' => 'login',
        'logout' => 'logout',
        'callback' => 'callback',
    ],

    /**
    * GuzzleHttp Client options
    *
    * @link http://docs.guzzlephp.org/en/stable/request-options.html
    */
   'guzzle_options' => [],

    'session_name' => 'session',
];
