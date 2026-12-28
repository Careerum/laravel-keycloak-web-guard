<?php

namespace Careerum\KeycloakWebGuard\Services;

use Exception;
use InvalidArgumentException;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\RequestException;
use Careerum\KeycloakWebGuard\Exceptions\IdentityProviderUnavailableException;
use Careerum\KeycloakWebGuard\Exceptions\OpenIdConfigurationUnavailableException;
use Careerum\KeycloakWebGuard\Exceptions\InvalidOpenIdConfigurationException;
use Careerum\KeycloakWebGuard\Exceptions\InvalidStateReason;
use Careerum\KeycloakWebGuard\Exceptions\TokenEndpointUnavailableException;
use Careerum\KeycloakWebGuard\Exceptions\UserinfoEndpointUnavailableException;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Config;
use Illuminate\Support\Facades\Route;
use Careerum\KeycloakWebGuard\Auth\KeycloakAccessToken;
use Psr\Http\Message\ResponseInterface;

class KeycloakService
{
    /**
     * The Session key for token
     */
    const KEYCLOAK_SESSION = '_keycloak_token';

    /**
     * The Session key for state
     */
    const KEYCLOAK_SESSION_STATE = '_keycloak_state';
    private const RETIRED_STATES_SESSION = '_keycloak_retired_states';

    const MAX_PENDING_STATES = 20;
    // Short on purpose: with the cookie session driver a full history must still fit into 4 KB.
    private const MAX_RETIRED_STATES = 5;
    const STATE_TTL = 1800;

    /**
     * Keycloak URL
     *
     * @var string
     */
    protected $baseUrl;

    /**
     * Keycloak Realm
     *
     * @var string
     */
    protected $realm;

    /**
     * Keycloak Client ID
     *
     * @var string
     */
    protected $clientId;

    /**
     * Keycloak Client Secret
     *
     * @var string
     */
    protected $clientSecret;

    /**
     * Keycloak OpenId Configuration
     *
     * @var array
     */
    protected $openid;

    /** @var int|null */
    protected $openidFetchedAt;

    /** @var bool */
    private $reuseDiscoveryDuringProfile = false;

    /** @var int|null */
    private $openidHardExpiresAt;

    /**
     * Keycloak OpenId Cache Configuration
     *
     * @var array
     */
    protected $cacheOpenid;

    /**
     * CallbackUrl
     *
     * @var array
     */
    protected $callbackUrl;

    /**
     * RedirectLogout
     *
     * @var array
     */
    protected $redirectLogout;

    /**
     * The state for authorization request
     *
     * @var string
     */
    protected $state;

    /**
     * The HTTP Client
     *
     * @var ClientInterface
     */
    protected $httpClient;

    /**
     * The Constructor
     * You can extend this service setting protected variables before call
     * parent constructor to comunicate with Keycloak smoothly.
     *
     * @param ClientInterface $client
     * @return void
     */
    public function __construct(ClientInterface $client)
    {
        if (is_null($this->baseUrl)) {
            $this->baseUrl = trim(Config::get('keycloak-web.base_url'), '/');
        }

        if (is_null($this->realm)) {
            $this->realm = Config::get('keycloak-web.realm');
        }

        if (is_null($this->clientId)) {
            $this->clientId = Config::get('keycloak-web.client_id');
        }

        if (is_null($this->clientSecret)) {
            $this->clientSecret = Config::get('keycloak-web.client_secret');
        }

        if (is_null($this->cacheOpenid)) {
            $this->cacheOpenid = Config::get('keycloak-web.cache_openid', false);
        }

        if (is_null($this->callbackUrl)) {
            $this->callbackUrl = route('keycloak.callback');
        }

        if (is_null($this->redirectLogout)) {
            $this->redirectLogout = Config::get('keycloak-web.redirect_logout');
        }

        $this->state = $this->generateRandomState();
        $this->httpClient = $client;
    }

    /**
     * Return the login URL
     *
     * @link https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth
     *
     * @return string
     */
    public function getLoginUrl()
    {
        $url = $this->getOpenIdValue('authorization_endpoint');
        // The facade reuses this instance; concurrent sign-ins must not share a state.
        $this->state = $this->generateRandomState();
        $params = [
            'scope' => 'openid',
            'response_type' => 'code',
            'client_id' => $this->getClientId(),
            'redirect_uri' => $this->callbackUrl,
            'state' => $this->getState(),
        ];

        return $this->buildUrl($url, $params);
    }

    /**
     * Return the logout URL
     *
     * @return string
     */
    public function getLogoutUrl()
    {
        $url = $this->getOpenIdValue('end_session_endpoint');

        if (empty($this->redirectLogout)) {
            $this->redirectLogout = url('/');
        }

        $params = [
            'client_id' => $this->getClientId()
        ];
        $token = $this->retrieveToken();
        if (! empty($token['id_token'])) {
            $params['post_logout_redirect_uri'] = $this->redirectLogout;
            $params['id_token_hint'] = $token['id_token'];
        }

        return $this->buildUrl($url, $params);
    }

    /**
     * Return the register URL
     *
     * @link https://stackoverflow.com/questions/51514437/keycloak-direct-user-link-registration
     *
     * @return string
     */
    public function getRegisterUrl()
    {
        $url = $this->getLoginUrl();
        return str_replace('/auth?', '/registrations?', $url);
    }
    /**
     * Get access token from Code
     *
     * @param  string $code
     * @return array Empty when Keycloak rejects the code
     *
     * @throws TokenEndpointUnavailableException
     */
    public function getAccessToken($code)
    {
        $url = $this->getOpenIdValue('token_endpoint');
        $params = [
            'code' => $code,
            'client_id' => $this->getClientId(),
            'grant_type' => 'authorization_code',
            'redirect_uri' => $this->callbackUrl,
        ];

        if (! empty($this->clientSecret)) {
            $params['client_secret'] = $this->clientSecret;
        }

        $response = $this->requestOrReportOutage('POST', $url, ['form_params' => $params], TokenEndpointUnavailableException::class);

        return $response->getStatusCode() === 200
            ? (array) json_decode($response->getBody()->getContents(), true)
            : [];
    }

    /**
     * Send a request to Keycloak and tell an outage from an answer.
     *
     * A connection failure or HTTP 5xx throws $outage; any other response,
     * including HTTP 4xx, is returned whatever the http_errors option says.
     *
     * @param class-string<IdentityProviderUnavailableException> $outage
     */
    private function requestOrReportOutage(string $method, string $url, array $options, string $outage): ResponseInterface
    {
        // A zero Guzzle timeout disables the limit and can stall the entire login.
        foreach (['connect_timeout' => 3.0, 'timeout' => 10.0] as $name => $default) {
            $value = (float) Config::get("keycloak-web.guzzle_options.$name");
            $options[$name] = is_finite($value) && $value > 0 ? $value : $default;
        }

        $error = null;

        try {
            $response = $this->httpClient->request($method, $url, $options);
        } catch (GuzzleException $e) {
            $this->logException($e);
            $error = $e;
            $response = method_exists($e, 'getResponse') ? $e->getResponse() : null;
        }

        $status = $response?->getStatusCode();
        if ($status === null || $status >= 500) {
            throw new $outage($error, $status);
        }

        return $response;
    }

    /**
     * Refresh access token
     *
     * @param  string $refreshToken
     * @return array
     */
    public function refreshAccessToken($credentials)
    {
        if (empty($credentials['refresh_token'])) {
            return [];
        }

        $url = $this->getOpenIdValue('token_endpoint');
        $params = [
            'client_id' => $this->getClientId(),
            'grant_type' => 'refresh_token',
            'refresh_token' => $credentials['refresh_token'],
            'redirect_uri' => $this->callbackUrl,
        ];

        if (! empty($this->clientSecret)) {
            $params['client_secret'] = $this->clientSecret;
        }

        $token = [];

        try {
            $response = $this->httpClient->request('POST', $url, ['form_params' => $params]);

            if ($response->getStatusCode() === 200) {
                $token = $response->getBody()->getContents();
                $token = json_decode($token, true);
            }
        } catch (GuzzleException $e) {
            $this->logException($e);
        }

        return $token;
    }

    /**
     * Invalidate Refresh
     *
     * @param  string $refreshToken
     * @return array
     */
    public function invalidateRefreshToken($refreshToken)
    {
        $url = $this->getOpenIdValue('end_session_endpoint');
        $params = [
            'client_id' => $this->getClientId(),
            'refresh_token' => $refreshToken,
        ];

        if (! empty($this->clientSecret)) {
            $params['client_secret'] = $this->clientSecret;
        }

        try {
            $response = $this->httpClient->request('POST', $url, ['form_params' => $params]);
            return $response->getStatusCode() === 204;
        } catch (GuzzleException $e) {
            $this->logException($e);
        }

        return false;
    }

    /**
     * Get access token from Code
     * @param  array $credentials
     * @return array
     */
    public function getUserProfile($credentials)
    {
        $subclassProvided = $this->openid !== null && $this->openidFetchedAt === null;
        $this->reuseDiscoveryDuringProfile = true;
        $this->openidHardExpiresAt = null;
        try {
            return $this->loadUserProfile($credentials);
        } finally {
            $this->reuseDiscoveryDuringProfile = false;
            if (! $subclassProvided) {
                $this->openid = null;
            }
            $this->openidHardExpiresAt = null;
        }
    }

    private function loadUserProfile($credentials)
    {
        $credentials = $this->refreshTokenIfNeeded($credentials);

        $user = [];
        try {
            // Validate JWT Token
            $token = new KeycloakAccessToken($credentials);

            if (empty($token->getAccessToken())) {
                throw new Exception('Access Token is invalid.');
            }

            $claims = array(
                'aud' => $this->getClientId(),
                'iss' => $this->getOpenIdValue('issuer'),
            );

            $token->validateIdToken($claims);

            // Get userinfo
            $url = $this->getOpenIdValue('userinfo_endpoint');
            $headers = [
                'Authorization' => 'Bearer ' . $token->getAccessToken(),
                'Accept' => 'application/json',
            ];

            $response = $this->requestOrReportOutage('GET', $url, ['headers' => $headers], UserinfoEndpointUnavailableException::class);

            if ($response->getStatusCode() !== 200) {
                throw new Exception('Was not able to get userinfo (not 200)');
            }

            $user = $response->getBody()->getContents();
            $user = json_decode($user, true);

            // Validate retrieved user is owner of token
            $token->validateSub($user['sub'] ?? '');
        } catch (IdentityProviderUnavailableException $e) {
            throw $e;
        } catch (Exception $e) {
            Log::error('[Keycloak Service] ' . $e->getMessage());
        }

        return $user;
    }

    /**
     * Retrieve Token from Session
     *
     * @return array|null
     */
    public function retrieveToken()
    {
        return session()->get(self::KEYCLOAK_SESSION);
    }

    /**
     * Save Token to Session
     *
     * @return void
     */
    public function saveToken($credentials)
    {
        session()->put(self::KEYCLOAK_SESSION, $credentials);
        session()->save();
    }

    /**
     * Remove Token from Session
     *
     * @return void
     */
    public function forgetToken()
    {
        session()->forget(self::KEYCLOAK_SESSION);
        session()->save();
    }

    /**
     * Validate State from Session
     *
     * @return void
     */
    public function validateState($state)
    {
        return is_string($state) && $state !== '' && isset($this->pendingStates()[$state]);
    }

    public function consumeState($state)
    {
        $pending = $this->pendingStates();
        if (! is_string($state) || $state === '' || ! isset($pending[$state])) {
            return false;
        }

        $this->retireStates([$state], InvalidStateReason::Used);
        unset($pending[$state]);
        if ($pending) {
            session()->put(self::KEYCLOAK_SESSION_STATE, $pending);
            session()->save();
        } else {
            $this->forgetState();
        }

        return true;
    }

    public function invalidStateReason($state): InvalidStateReason
    {
        if (! is_string($state) || $state === '') {
            return InvalidStateReason::Missing;
        }

        return InvalidStateReason::tryFrom($this->retiredStates()[$state] ?? '')
            ?? ($this->pendingStates() ? InvalidStateReason::Unknown : InvalidStateReason::NotStarted);
    }

    /**
     * Save State to Session
     *
     * @return void
     */
    public function saveState(?int $issuedAt = null)
    {
        $pending = $this->pendingStates();
        // Re-adding moves a re-saved state to the end, so eviction stays oldest-first.
        unset($pending[$this->state]);
        $pending[$this->state] = $issuedAt ?? now()->getTimestamp();
        $kept = array_slice($pending, -self::MAX_PENDING_STATES, null, true);
        $this->retireStates(array_keys(array_diff_key($pending, $kept)), InvalidStateReason::Evicted);
        session()->put(self::KEYCLOAK_SESSION_STATE, $kept);
        session()->save();
    }

    /**
     * Remove State from Session
     *
     * @return void
     */
    public function forgetState()
    {
        session()->forget(self::KEYCLOAK_SESSION_STATE);
        session()->save();
    }

    private function pendingStates(): array
    {
        $stored = session()->get(self::KEYCLOAK_SESSION_STATE);
        $now = now()->getTimestamp();

        // 3.5.x sessions store a single state string without a timestamp.
        if (is_string($stored) && $stored !== '') {
            return [$stored => $now];
        }

        return is_array($stored)
            ? array_filter($stored, fn ($at) => is_int($at) && $now - $at < self::STATE_TTL)
            : [];
    }

    // Call before overwriting pending states: it also remembers the expired ones.
    private function retireStates(array $states, InvalidStateReason $reason): void
    {
        $retired = array_diff_key($this->retiredStates(), array_flip($states)) + array_fill_keys($states, $reason->value);
        session()->put(self::RETIRED_STATES_SESSION, array_slice($retired, -self::MAX_RETIRED_STATES, null, true));
    }

    private function retiredStates(): array
    {
        $stored = session()->get(self::KEYCLOAK_SESSION_STATE);
        $expired = is_array($stored) ? array_diff_key($stored, $this->pendingStates()) : [];

        return array_replace(
            session()->get(self::RETIRED_STATES_SESSION, []),
            array_fill_keys(array_keys($expired), InvalidStateReason::Expired->value)
        );
    }

    /**
     * Build a URL with params
     *
     * @param  string $url
     * @param  array $params
     * @return string
     */
    public function buildUrl($url, $params)
    {
        $parsedUrl = parse_url($url);
        if (empty($parsedUrl['host'])) {
            return trim($url, '?') . '?' . Arr::query($params);
        }

        if (! empty($parsedUrl['port'])) {
            $parsedUrl['host'] .= ':' . $parsedUrl['port'];
        }

        $parsedUrl['scheme'] = (empty($parsedUrl['scheme'])) ? 'https' : $parsedUrl['scheme'];
        $parsedUrl['path'] = (empty($parsedUrl['path'])) ? '' : $parsedUrl['path'];

        $url = $parsedUrl['scheme'] . '://' . $parsedUrl['host'] . $parsedUrl['path'];
        $query = [];

        if (! empty($parsedUrl['query'])) {
            $parsedUrl['query'] = explode('&', $parsedUrl['query']);

            foreach ($parsedUrl['query'] as $value) {
                $value = explode('=', $value);

                if (count($value) < 2) {
                    continue;
                }

                $key = array_shift($value);
                $value = implode('=', $value);

                $query[$key] = urldecode($value);
            }
        }

        $query = array_merge($query, $params);

        return $url . '?' . Arr::query($query);
    }

    /**
     * Return the client id for requests
     *
     * @return string
     */
    protected function getClientId()
    {
        return $this->clientId;
    }

    /**
     * Return the state for requests
     *
     * @return string
     */
    public function getState()
    {
        return $this->state;
    }

    /**
     * Return a value from the Open ID Configuration
     *
     * @param  string $key
     * @return string
     */
    protected function getOpenIdValue($key)
    {
        // Within one service operation (e.g. getUserProfile) a validated
        // document is reused as-is: one discovery refresh per operation, never
        // a retry cycle per looked-up field. The shared cache entry keeps its
        // original fetched_at, so this does not extend stale lifetime.
        if ($this->openid !== null && $this->openidFetchedAt === null) {
            // A subclass may provide metadata before parent::__construct().
            // Preserve this pre-existing extension point only after validation.
            if (! $this->validDiscovery($this->openid)) {
                throw new InvalidOpenIdConfigurationException();
            }
            return Arr::get($this->openid, $key);
        }

        if ($this->reuseDiscoveryDuringProfile && $this->openid !== null
            && ($this->cacheOpenid
                ? ($this->openidHardExpiresAt !== null && time() < $this->openidHardExpiresAt)
                : ($this->openidFetchedAt !== null
                    && time() < $this->openidFetchedAt + max(1, (int) Config::get('keycloak-web.openid_fresh_ttl', 300))))) {
            return Arr::get($this->openid, $key);
        }

        if ($this->cacheOpenid) {
            $this->openidHardExpiresAt = null;
            $configuration = $this->getOpenIdConfiguration();
        } else {
            $freshTtl = max(1, (int) Config::get('keycloak-web.openid_fresh_ttl', 300));
            if ($this->openid === null || $this->openidFetchedAt === null
                || time() >= $this->openidFetchedAt + $freshTtl) {
                $this->openid = $this->getOpenIdConfiguration();
                $this->openidFetchedAt = time();
            }
            $configuration = $this->openid;
        }

        if ($this->reuseDiscoveryDuringProfile) {
            $this->openid = $configuration;
            $this->openidFetchedAt = time();
        }

        return Arr::get($configuration, $key);
    }

    /**
     * Retrieve OpenId Endpoints
     *
     * @return array
     */
    protected function getOpenIdConfiguration()
    {
        // Uncached path: no shared store or lock involvement.
        if (! $this->cacheOpenid) {
            return $this->fetchOpenIdConfiguration();
        }

        try {
            $cache = Cache::store(Config::get('keycloak-web.openid_cache_store'));
        } catch (InvalidArgumentException $e) {
            throw new OpenIdConfigurationUnavailableException($e, null, false);
        } catch (\Throwable $e) {
            throw new OpenIdConfigurationUnavailableException($e);
        }
        try {
            return $this->getCachedOpenIdConfiguration($cache);
        } catch (OpenIdConfigurationUnavailableException $e) {
            throw $e;
        } catch (\Throwable $e) {
            throw new OpenIdConfigurationUnavailableException($e);
        }
    }

    private function getCachedOpenIdConfiguration($cache): array
    {
        $key = 'keycloak_web_guard_openid_v2_' . hash('sha256', $this->baseUrl . "\0" . $this->realm);
        $freshTtl = max(1, (int) Config::get('keycloak-web.openid_fresh_ttl', 300));
        $staleTtl = max(0, (int) Config::get('keycloak-web.openid_stale_ttl', 3600));
        $entry = $cache->get($key);
        $stale = $this->cachedDiscovery($entry, $freshTtl, $staleTtl);
        $staleFetchedAt = $stale !== null ? $entry['fetched_at'] : null;
        if ($this->reuseDiscoveryDuringProfile && $stale !== null) {
            $this->openidHardExpiresAt = $entry['fetched_at'] + $freshTtl + $staleTtl;
        }

        if ($stale !== null && time() < $entry['fetched_at'] + $freshTtl) {
            return $stale;
        }

        // A shared lock prevents every replica from refreshing at once. A waiter
        // can use verified stale data without blocking its authentication flow.
        try {
            $lock = $cache->lock($key . '_lock', 10);
            if (! $lock->get()) {
                if ($stale !== null && $staleFetchedAt !== null
                    && time() < $staleFetchedAt + $freshTtl + $staleTtl) {
                    return $stale;
                }
                $lock->block(1);
            }
        } catch (\Throwable $e) {
            if ($stale !== null && $staleFetchedAt !== null
                && time() < $staleFetchedAt + $freshTtl + $staleTtl) {
                Log::warning('[Keycloak Service] OpenID discovery lock unavailable; using stale configuration');
                return $stale;
            }
            throw $e;
        }

        try {
            // Another worker may have populated the cache while we waited.
            try {
                $entry = $cache->get($key);
            } catch (\Throwable $e) {
                if ($stale !== null && $staleFetchedAt !== null
                    && time() < $staleFetchedAt + $freshTtl + $staleTtl) {
                    Log::warning('[Keycloak Service] OpenID discovery cache re-read unavailable; using stale configuration');
                    return $stale;
                }
                throw $e;
            }
            $current = $this->cachedDiscovery($entry, $freshTtl, $staleTtl);
            if ($current !== null && time() < $entry['fetched_at'] + $freshTtl) {
                if ($this->reuseDiscoveryDuringProfile) {
                    $this->openidHardExpiresAt = $entry['fetched_at'] + $freshTtl + $staleTtl;
                }
                return $current;
            }
            $stale = $current ?? $stale;
            if ($current !== null) {
                $staleFetchedAt = $entry['fetched_at'];
            }
            if ($this->reuseDiscoveryDuringProfile && $current !== null) {
                $this->openidHardExpiresAt = $entry['fetched_at'] + $freshTtl + $staleTtl;
            }

            try {
                $configuration = $this->fetchOpenIdConfiguration();
            } catch (OpenIdConfigurationUnavailableException $e) {
                if ($stale !== null && $staleFetchedAt !== null
                    && time() < $staleFetchedAt + $freshTtl + $staleTtl
                    && ($e->retryable() || $e instanceof InvalidOpenIdConfigurationException)) {
                    Log::warning('[Keycloak Service] OpenID discovery refresh failed; using stale configuration', [
                        'upstream_status' => $e->getUpstreamStatus(),
                        'retryable' => $e->retryable(),
                    ]);
                    return $stale;
                }
                throw $e;
            }

            $fetchedAt = time();
            try {
                $cache->put($key, ['configuration' => $configuration, 'fetched_at' => $fetchedAt], $freshTtl + $staleTtl);
            } catch (\Throwable $e) {
                Log::warning('[Keycloak Service] OpenID discovery cache write failed');
            }
            if ($this->reuseDiscoveryDuringProfile) {
                $this->openidHardExpiresAt = $fetchedAt + $freshTtl + $staleTtl;
            }
            return $configuration;
        } finally {
            try {
                $lock->release();
            } catch (\Throwable $e) {
                Log::warning('[Keycloak Service] OpenID discovery lock release failed');
            }
        }
    }

    private function cachedDiscovery($entry, int $freshTtl, int $staleTtl): ?array
    {
        if (! is_array($entry) || ! isset($entry['fetched_at'], $entry['configuration'])
            || ! is_int($entry['fetched_at']) || $entry['fetched_at'] > time()
            || time() >= $entry['fetched_at'] + $freshTtl + $staleTtl
            || ! $this->validDiscovery($entry['configuration'])) {
            return null;
        }

        return $entry['configuration'];
    }

    private function fetchOpenIdConfiguration(): array
    {
        $issuer = $this->baseUrl . '/realms/' . rawurlencode($this->realm);
        if (strcasecmp((string) parse_url($issuer, PHP_URL_SCHEME), 'https') !== 0
            || parse_url($issuer, PHP_URL_HOST) === null
            || parse_url($issuer, PHP_URL_USER) !== null
            || parse_url($issuer, PHP_URL_PASS) !== null) {
            throw new InvalidOpenIdConfigurationException();
        }
        $url = $issuer . '/.well-known/openid-configuration';
        $budget = max(1, min(8, (float) Config::get('keycloak-web.openid_retry_budget', 6)));
        $deadline = microtime(true) + $budget;
        $cause = null;
        $retryable = true;

        $status = null;
        for ($attempt = 0; $attempt < 3; $attempt++) {
            $remaining = $deadline - microtime(true);
            if ($remaining <= 0) {
                break;
            }
            try {
                $response = $this->httpClient->request('GET', $url, [
                    'timeout' => min(3, $remaining),
                    'connect_timeout' => min(2, $remaining),
                    'http_errors' => false,
                    'allow_redirects' => false,
                ]);
                if ($response->getStatusCode() === 200) {
                    $configuration = json_decode((string) $response->getBody(), true);
                    if ($this->validDiscovery($configuration)) {
                        return $configuration;
                    }
                    // Invalid configuration is not a transient transport error.
                    throw new InvalidOpenIdConfigurationException(null, 200);
                }
                $status = $response->getStatusCode();
                $retryable = in_array($status, [502, 503, 504], true);
                if (! $retryable) {
                    break;
                }
            } catch (GuzzleException $e) {
                $cause = $e;
                $this->logException($e);
                $response = $e instanceof RequestException && method_exists($e, 'getResponse') ? $e->getResponse() : null;
                $status = $response !== null ? $response->getStatusCode() : null;
                $retryable = $status !== null
                    ? in_array($status, [502, 503, 504], true)
                    : $e instanceof ConnectException;
                if (! $retryable) {
                    break;
                }
            }
            if ($attempt < 2 && $deadline - microtime(true) > 0.2) {
                // Full jitter backoff bounded by the remaining budget.
                usleep(random_int(50000, 200000));
            }
        }

        Log::warning('[Keycloak Service] OpenID discovery unavailable', ['upstream_status' => $status]);
        throw new OpenIdConfigurationUnavailableException($cause, $status, $retryable);
    }

    private function validDiscovery($configuration): bool
    {
        if (! is_array($configuration)) {
            return false;
        }
        $issuer = $this->baseUrl . '/realms/' . rawurlencode($this->realm);
        if (strcasecmp((string) parse_url($issuer, PHP_URL_SCHEME), 'https') !== 0
            || parse_url($issuer, PHP_URL_HOST) === null
            || ($configuration['issuer'] ?? null) !== $issuer) {
            return false;
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'end_session_endpoint', 'jwks_uri'] as $field) {
            $endpoint = $configuration[$field] ?? null;
            if (! is_string($endpoint) || ! filter_var($endpoint, FILTER_VALIDATE_URL)
                || strcasecmp((string) parse_url($endpoint, PHP_URL_SCHEME), 'https') !== 0
                || strcasecmp((string) parse_url($endpoint, PHP_URL_HOST), (string) parse_url($issuer, PHP_URL_HOST)) !== 0
                || (parse_url($endpoint, PHP_URL_PORT) ?? 443) !== (parse_url($issuer, PHP_URL_PORT) ?? 443)
                || parse_url($endpoint, PHP_URL_USER) !== null
                || parse_url($endpoint, PHP_URL_PASS) !== null) {
                return false;
            }
        }
        return true;
    }

    /**
     * Check we need to refresh token and refresh if needed
     *
     * @param  array $credentials
     * @return array
     */
    public function refreshTokenIfNeeded($credentials)
    {
        if (! is_array($credentials) || empty($credentials['access_token']) || empty($credentials['refresh_token'])) {
            return $credentials;
        }

        $token = new KeycloakAccessToken($credentials);
        if (! $token->hasExpired()) {
            return $credentials;
        }

        $renewed = $this->refreshAccessToken($credentials);

        if (empty($renewed['access_token'])) {
            $this->forgetToken();
            return [];
        }

        // A refresh response may omit id_token. Keep the previous one for logout.
        $credentials = array_merge($credentials, $renewed);
        $this->saveToken($credentials);
        return $credentials;
    }

    /**
     * Log a GuzzleException
     *
     * Logs only safe operational metadata. Request/response headers and
     * bodies never reach the log: the requests carry the client secret,
     * authorization codes and refresh tokens, and the token endpoint
     * response carries the issued tokens.
     *
     * @param  GuzzleException $e
     * @return void
     */
    protected function logException(GuzzleException $e)
    {
        $context = [
            'exception' => get_class($e),
        ];

        $request = method_exists($e, 'getRequest') ? $e->getRequest() : null;
        if ($request) {
            $context['request_method'] = $request->getMethod();

            $uri = $request->getUri();
            // Scheme, host, port and path only: no userinfo, query or fragment.
            $context['request_url'] = (string) $uri->withUserInfo('')->withQuery('')->withFragment('');
        }

        $response = method_exists($e, 'getResponse') ? $e->getResponse() : null;
        if ($response) {
            $context['response_status'] = $response->getStatusCode();
        }

        // The exception message is never logged: Guzzle appends a summary of
        // the response body to bad-response messages, and transport errors
        // carry arbitrary handler text including the full request URI.
        Log::error('[Keycloak Service] Keycloak request failed', $context);
    }

    /**
     * Return a random state parameter for authorization
     *
     * @return string
     */
    protected function generateRandomState()
    {
        return bin2hex(random_bytes(16));
    }
}
