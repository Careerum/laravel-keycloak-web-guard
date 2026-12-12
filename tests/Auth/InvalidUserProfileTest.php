<?php

declare(strict_types=1);

namespace Careerum\KeycloakWebGuard\Tests\Auth;

use Careerum\KeycloakWebGuard\Auth\Guard\KeycloakWebGuard;
use Careerum\KeycloakWebGuard\Exceptions\InvalidUserProfileException;
use Careerum\KeycloakWebGuard\Facades\KeycloakWeb;
use Careerum\KeycloakWebGuard\Tests\TestCase;
use GuzzleHttp\Psr7\Response;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;

/**
 * #779: an empty or invalid user profile must produce the same typed
 * failure regardless of APP_DEBUG. The old behavior threw
 * KeycloakCallbackException in debug but silently returned "not
 * authenticated" in production, hiding a data defect behind a login
 * redirect loop and making tests unable to reproduce production.
 */
class InvalidUserProfileTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        // The guard resolves the session off the request.
        $request = Request::create('https://app.example.com/');
        $request->setLaravelSession($this->app['session.store']);
        $this->app->instance('request', $request);
    }

    private function guard(?Authenticatable $user = null): KeycloakWebGuard
    {
        $provider = new class($user) implements UserProvider {
            public function __construct(private ?Authenticatable $user) {}

            public function retrieveById($identifier)
            {
                return $identifier === 'user-uuid' ? $this->user : null;
            }

            public function retrieveByCredentials(array $credentials) { return $this->user; }

            public function validateCredentials(Authenticatable $user, array $credentials) { return true; }

            public function retrieveByToken($identifier, $token) { return null; }

            public function updateRememberToken(Authenticatable $user, $token) {}

            public function rehashPasswordIfRequired(Authenticatable $user, array $credentials, bool $force = false) {}
        };

        return new KeycloakWebGuard('keycloak-web', $provider, $this->app['request']);
    }

    /**
     * A session with a stored token but no locally resolvable user: the
     * guard falls through to authenticateViaKeycloak().
     */
    private function sessionWithTokenButNoUser(): void
    {
        session()->put('login_keycloak-web_' . sha1(KeycloakWebGuard::class), 'user-uuid');
        KeycloakWeb::saveToken([
            'access_token' => $this->jwt(['exp' => time() + 3600, 'sub' => 'keycloak-user']),
            'refresh_token' => 'stored-refresh-token',
        ]);
    }

    /**
     * The userinfo endpoint answers 200 but the payload is empty: the
     * profile is invalid while the transport itself succeeded, so this is
     * a data failure — never a transport outage.
     */
    private function queueEmptyUserinfo(): void
    {
        $this->queueOpenIdConfiguration();
        $this->mockHandler->append(new Response(200, ['Content-Type' => 'application/json'], '[]'));
    }

    private function queueDiscoveryAndUserinfo(string $body): void
    {
        $this->queueOpenIdConfiguration();
        $this->mockHandler->append(new Response(200, ['Content-Type' => 'application/json'], $body));
    }

    public static function debugModes(): array
    {
        return [
            'debug' => [true],
            'production' => [false],
        ];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('debugModes')]
    public function testInvalidProfileThrowsTheSameExceptionTypeRegardlessOfDebug(bool $debug): void
    {
        config()->set('app.debug', $debug);
        $this->sessionWithTokenButNoUser();
        $this->queueEmptyUserinfo();

        $this->expectException(InvalidUserProfileException::class);

        try {
            $this->guard(null)->user();
            $this->fail('An invalid profile must throw, not return "not authenticated".');
        } finally {
            // The stale token is always dropped, so the redirect flow cannot
            // loop on the same broken profile.
            $this->assertNull(KeycloakWeb::retrieveToken());
        }
    }

    /**
     * APP_DEBUG may only change the amount of safe diagnostics; the error
     * message exposed to callers stays identical in both modes.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('debugModes')]
    public function testDiagnosticVolumeIsTheOnlyDebugDependentAspect(bool $debug): void
    {
        config()->set('app.debug', $debug);
        $this->sessionWithTokenButNoUser();
        $this->queueEmptyUserinfo();

        try {
            $this->guard(null)->user();
            $this->fail('An invalid profile must throw.');
        } catch (InvalidUserProfileException $e) {
            $this->assertSame('[Keycloak Error] User cannot be authenticated.', $e->getMessage());
            $this->assertSame('user_profile', $e->operation());
        }
    }

    /**
     * The typed exception keeps the KeycloakCallbackException contract, so
     * applications that only catch the base type (the callback error path)
     * keep working.
     */
    public function testItRemainsCatchableAsKeycloakCallbackException(): void
    {
        $this->sessionWithTokenButNoUser();
        $this->queueEmptyUserinfo();

        $caught = null;
        try {
            $this->guard(null)->user();
        } catch (\Careerum\KeycloakWebGuard\Exceptions\KeycloakCallbackException $e) {
            $caught = $e;
        }

        $this->assertInstanceOf(InvalidUserProfileException::class, $caught);
    }

    /**
     * A successful profile load is unaffected: the user is resolved from the
     * provider and no exception is thrown.
     */
    #[\PHPUnit\Framework\Attributes\DataProvider('debugModes')]
    public function testValidProfileStillAuthenticatesRegardlessOfDebug(bool $debug): void
    {
        config()->set('app.debug', $debug);
        $this->sessionWithTokenButNoUser();

        $user = new class implements Authenticatable {
            public function getAuthIdentifierName() { return 'id'; }

            public function getAuthIdentifier() { return 'user-uuid'; }

            public function getAuthPassword() { return ''; }

            public function getAuthPasswordName() { return 'password'; }

            public function getRememberToken() { return ''; }

            public function setRememberToken($value) {}

            public function getRememberTokenName() { return ''; }
        };

        $this->queueDiscoveryAndUserinfo(json_encode([
            'sub' => 'keycloak-user',
            'email' => 'user@example.com',
            'preferred_username' => 'user',
        ]));

        $resolved = $this->guard($user)->user();

        $this->assertSame($user, $resolved);
    }
}