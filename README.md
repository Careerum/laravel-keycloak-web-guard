Fork of [https://github.com/mariovalney/laravel-keycloak-web-guard](https://github.com/mariovalney/laravel-keycloak-web-guard)

# Keycloak Web Guard for Laravel

This packages allow you authenticate users with [Keycloak Server](https://www.keycloak.org).

It works on front. For APIs we recommend [laravel-keycloak-guard](https://github.com/robsontenorio/laravel-keycloak-guard).

## Requirements

* Have a Keycloak Server.
* Have a realm configured and a client that accepts authentication.

### Support

This package was tested with:

* Laravel: 10 / 11 / 12
* Keycloak: 18.0.0 / 26.x

Any other version is not guaranteed to work. The refresh-safety prerequisites
below additionally require a Laravel version whose `StartSession` supports
configurable session blocking (Laravel 10+); older releases cannot guarantee
request serialization for token refresh.

*This is project is open source and maintained on my free time. So, if you have any problem you can open a Issue with all details (laravel version, keycloak version, the description of problem...) and I'll be happy to try to help.*

## The flow

1. User access a guarded route and is redirected to Keycloak login.
1. User signin and obtains a code.
1. He's redirected to callback page and we change the code for a access token.
1. We store it on session and validate user.
1. User is logged.
1. We redirect the user to "redirect_url" route (see config) or the intended one.

## Install

Require the package

```
composer require careerum/laravel-keycloak-web-guard
```

If you want to change routes or the default values for Keycloak, publish the config file:

```
php artisan vendor:publish  --provider="Careerum\KeycloakWebGuard\KeycloakWebGuardServiceProvider"

```

## Configuration

### Session concurrency for token refresh

The guard refreshes expired access tokens stored in the Laravel session. Hosts must enable Laravel's global session blocking (`session.block = true`) with a shared lock store available to every application replica. The lock must cover the entire HTTP request, from the initial session read through its final save. Apply this to all routes that use the session, including login callback, logout, and routes that write session data without calling the guard. A guard-local refresh lock does not protect against another request overwriting the refreshed session with an older snapshot.

Use a distributed lock backend (for example, a database cache lock table shared by all replicas), and configure the lock lease longer than the maximum request duration with an appropriate wait timeout. Laravel versions before 10 hard-code or lack the blocking lease and wait settings, so this requirement is only satisfiable on Laravel 10+. If lock acquisition fails or times out, the request must stop before its controller runs; do not treat this as a token refresh failure or clear the user's session. Refresh safety is not guaranteed if the host does not provide these session-blocking prerequisites.

After publishing `config/keycloak-web.php` file, you can change the routes:

```php
'redirect_url' => '/admin',

'routes' => [
    'login' => 'login',
    'logout' => 'logout',
    'callback' => 'callback',
]
```

Change any value to change the URL.

Other configurations can be changed to have a new default value, but we recommend to use `.env` file:

*  `KEYCLOAK_BASE_URL`

The Keycloak Server url. Generally is something like: `https://your-domain.com/auth`.

*  `KEYCLOAK_REALM`

The Keycloak realm. The default is `master`.

*  `KEYCLOAK_REALM_PUBLIC_KEY`

The Keycloak Server realm public key (string).

In dashboard go to: Keycloak >> Realm Settings >> Keys >> RS256 >> Public Key.

*  `KEYCLOAK_CLIENT_ID`

Keycloak Client ID.

In dashboard go to: Keycloak >> Clients >> Installation.

*  `KEYCLOAK_CLIENT_SECRET`

Keycloak Client Secret. If empty we'll not send it to Token Endpoint.

In dashboard go to: Keycloak >> Clients >> Installation.

*  `KEYCLOAK_CACHE_OPENID`

Enable shared caching for the validated OpenID discovery document (disabled by default). Discovery requires an exact issuer match and HTTPS endpoints on the issuer host; invalid responses never replace a previously valid entry. Old unbounded cache keys are not reused. HTTPS is required even when caching is disabled.

*  `KEYCLOAK_OPENID_CACHE_STORE` (default: Laravel's default cache store)
*  `KEYCLOAK_OPENID_FRESH_TTL` (default: 300 seconds)
*  `KEYCLOAK_OPENID_STALE_TTL` (default: 3600 additional seconds after freshness)
*  `KEYCLOAK_OPENID_RETRY_BUDGET` (default: 6 seconds, capped at 8 seconds)

When caching is enabled, use a **shared cache store with atomic locks** across all replicas (Redis or a configured database lock store). Do not use array/file/local stores in a multi-replica deployment. A fresh document is returned immediately; one lock owner refreshes stale data while other requests can use the last validated document until the hard expiry. A failed refresh may use existing stale data, but never extends its age. On a cold cache, callers wait for the lock for up to one second and recheck the entry. Cache outages and lock backend timeouts must be bounded by the host's backend configuration; Guzzle timeouts alone cannot guarantee an end-to-end deadline. The lock lease is ten seconds. This discovery lock does **not** replace the host's session-blocking requirement described above.

Only discovery GET is retried (up to three attempts for connection failures and HTTP 502/503/504); code exchange, token refresh and other requests are never retried. Discovery failures throw `Careerum\KeycloakWebGuard\Exceptions\OpenIdConfigurationUnavailableException`, whose `getUpstreamStatus(): ?int`, `operation(): string` (`openid_discovery`) and `retryable(): bool` expose safe classification. Its message is fixed; `getPrevious()` retains the transport exception for compatibility, so error reporting systems must sanitize the chained exception and its request URL/response body before export. Applications should return a temporary error without logging out the user when discovery is unavailable. A connection failure or HTTP 5xx during code exchange throws `TokenEndpointUnavailableException` (`token_exchange`), while HTTP 4xx still means a rejected code. The same failure of the profile request during sign-in throws `UserinfoEndpointUnavailableException` (`userinfo`). All three extend `IdentityProviderUnavailableException`, so an application can handle every Keycloak outage in one place. When Keycloak answers but the token or profile cannot identify a user, the callback throws `InvalidUserProfileException` (`user_profile`) regardless of `APP_DEBUG`; outside the callback such a stored token is dropped and the visitor becomes a guest. The HTTP request timeouts are bounded independently of `guzzle_options`; custom handlers must honor them.

## Laravel Auth

You should add Keycloak Web guard to your `config/auth.php`.

Just add **keycloak-web** to "driver" option on configurations you want.

As my default is web, I add to it:

```php
'guards' => [
    'web' => [
        'driver' => 'keycloak-web',
        'provider' => 'users',
    ],

    // ...
],
```

And change your provider config too:

```php
'providers' => [
    'users' => [
        'driver' => 'keycloak-users',
        'model' => App\User::class,
        'modelSearchField' => 'kc_id',  // field in User model for searching
        'keyCloakSearchField' => 'sub',
        'userCreator' => App\Keycloak\UserCreator::class,  // class should implement Careerum\KeycloakWebGuard\Contracts\CreateUserInterface
        'syncUser' => App\Keycloak\SyncUser::class,  // class should implement Careerum\KeycloakWebGuard\Contracts\SyncUserInterface
    ],

    // ...
]
```

## API

We implement the `Illuminate\Contracts\Auth\StatefulGuard`. So, all Laravel default methods will be available.

Ex: `Auth::user()` returns the authenticated user.

## Roles

You can check user has a role simply by `Auth::hasRole('role')`;

This method accept two parameters: the first is the role (string or array of strings) and the second is the resource.

If not provided, resource will be the client_id, which is the regular check if you authenticating into this client to your front.

### Keycloak Web Gate

You can use [Laravel Authorization Gate](https://laravel.com/docs/7.x/authorization#gates) to check user against one or more roles (and resources).

For example, in your Controller you can check **one role**:

```php
if (Gate::denies('keycloak-web', 'manage-account')) {
  return abort(403);
}
```

Or **multiple roles**:

```php
if (Gate::denies('keycloak-web', ['manage-account'])) {
  return abort(403);
}
```

And **roles for a resource**:

```php
if (Gate::denies('keycloak-web', 'manage-account', 'another-resource')) {
  return abort(403);
}
```

*This last use is not trivial, but you can extend the Guard to request authentication/authorization to multiple resources. By default, we request only the current client.*

### Keycloak Can Middleware

If you do not want to use the Gate or already implemented middlewares, you can check user against one or more roles using the `keycloak-web-can` Middleware.

Add this to your Controller's `__construct` method:

```php
$this->middleware('keycloak-web-can:manage-something-cool');

// For multiple roles, separate with '|'
$this->middleware('keycloak-web-can:manage-something-cool|manage-something-nice|manage-my-application');
```

This middleware works searching for all roles on default resource (client_id).

You can extend it and register your own middleware on Kernel.php or just use `Auth::hasRole($roles, $resource)` on your Controller.

## FAQ

### I cannot find my login form.

We register a `login` route to redirect to Keycloak Server. After login we'll receive and proccess the token to authenticate your user.

There's no login/registration form.

### How can I protect a route?

Just add the `keycloak-web` middleware:

```php
// On RouteServiceProvider.php for example

Route::prefix('admin')
  ->middleware('keycloak-web')
  ->namespace($this->namespace)
  ->group(base_path('routes/web.php'));

// Or with Route facade in another place

Route::group(['middleware' => 'keycloak-web'], function () {
    Route::get('/admin', 'Controller@admin');
});
```

### Where the access/refresh tokens and state are persisted?

On session. We recommend implementing the database driver if you have load balancing. On authenticated requests the guard refreshes an expired access token using the stored refresh token. If refresh fails, the local login session is cleared and the user must sign in again (including when Keycloak is temporarily unavailable). Sessions created without Keycloak token credentials retain their existing behavior.

### What's a state?

State is a unique and non-guessable string used to mitigate CSRF attacks.

We associate each authentication request about to be initiated with one random state and check on callback. You should do it if you are extending/implementing your own Auth controller.

Use `KeycloakWeb::saveState()` method to save the already generated state to session and `KeycloakWeb::validateState()` to check the current state against the saved one.

When the automatic retry is exhausted, `Careerum\KeycloakWebGuard\Exceptions\InvalidCallbackStateException` carries the cause of the last rejection in its `reason` property. The `InvalidStateReason` enum is a closed list without request data, so its value is safe to export to logs and error trackers.

| Value | Meaning |
| --- | --- |
| `missing` | The callback has no usable `state` parameter |
| `used` | An earlier callback in this session has already consumed the state, whether or not that sign-in succeeded |
| `expired` | The sign-in took longer than 30 minutes |
| `evicted` | 20 newer sign-ins were started in this session |
| `not_started` | The session has no pending sign-in, e.g. the browser reopened an old Keycloak URL |
| `unknown` | The session has pending sign-ins, but has never seen this state |

### I'm having problems with session (stuck on login loop)

For some reason Laravel can present a problem with EncryptCookies middleware changing the session ID.

In this case, we will always try to login, as tokens cannot be retrieved.

You can remove session_id cookie from encryption:

```php
// On your EncryptCookies middleware

class EncryptCookies extends Middleware
{
    protected $except = [];

    public function __construct(EncrypterContract $encrypter)
    {
        parent::__construct($encrypter);

        /**
         * This will disable in runtime.
         *
         * If you have a "session.cookie" option or don't care about changing the app name
         * (in another environment, for example), you can only add it to "$except" array on top
         */
        $this->disableFor(config('session.cookie'));
    }
}

```

### My client is not public.

If your client is not public, you should provide a `KEYCLOAK_CLIENT_SECRET` on your `.env`.

### How can I override the default Guzzle options?

In some use cases you may need to override the default Guzzle options - likely either to disable SSL verification or to set a Proxy to route all requests through.

Every [Guzzle Request Option](http://docs.guzzlephp.org/en/stable/request-options.html) is supported and is passed directly to the Guzzle Client instance.

Just add the options you would like to `guzzle_options` array on `keycloak-web.php` config file. For example:

```
'guzzle_options' => [
    'verify' => false
]
```

## Developers

* Sergey Nechaev
* Mário Valney [@mariovalney](https://twitter.com/mariovalney)
* [Vizir Software Studio](https://vizir.com.br)

With contributors on GitHub :heart:
