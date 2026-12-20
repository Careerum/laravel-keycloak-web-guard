<?php

declare(strict_types=1);

namespace Careerum\KeycloakWebGuard\Tests\Auth;

use Careerum\KeycloakWebGuard\Exceptions\KeycloakCallbackException;
use Careerum\KeycloakWebGuard\Services\KeycloakService;
use Careerum\KeycloakWebGuard\Tests\TestCase;
use GuzzleHttp\Psr7\Response;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Mockery;
use Psr\Http\Message\RequestInterface;

/**
 * Several sign-ins pending in one session (one per browser tab) must each be
 * able to complete: a newer /login must not invalidate an older one.
 */
class ConcurrentSignInTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('app.key', 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');
    }

    protected function setUp(): void
    {
        parent::setUp();

        config(['keycloak-web.redirect_url' => '/']);
        Route::middleware('web')->get('/', fn () => response('destination'));
        Route::middleware('web')->get('/lesson/{id}', fn () => response('lesson'));

        // Discovery and token exchange may happen in any order and number.
        $this->mockHandler->append(...array_fill(0, 20, function (RequestInterface $request) {
            if (str_ends_with($request->getUri()->getPath(), '/token')) {
                return new Response(200, [], json_encode([
                    'access_token' => $this->jwt(['exp' => time() + 300]),
                    'id_token' => $this->jwt(['sub' => 'user-uuid']),
                    'refresh_token' => 'refresh-token',
                ]));
            }

            return new Response(200, ['Content-Type' => 'application/json'], json_encode([
                'issuer' => self::BASE_URL . '/realms/' . self::REALM,
                'authorization_endpoint' => self::BASE_URL . '/realms/' . self::REALM . '/protocol/openid-connect/auth',
                'token_endpoint' => self::BASE_URL . '/realms/' . self::REALM . '/protocol/openid-connect/token',
                'userinfo_endpoint' => self::BASE_URL . '/realms/' . self::REALM . '/protocol/openid-connect/userinfo',
                'jwks_uri' => self::BASE_URL . '/realms/' . self::REALM . '/protocol/openid-connect/certs',
                'end_session_endpoint' => self::BASE_URL . '/realms/' . self::REALM . '/protocol/openid-connect/logout',
            ]));
        }));
    }

    private function signedInGuard(int $times): void
    {
        $guard = Mockery::mock(Guard::class);
        $guard->allows(['user' => null, 'check' => false]);
        $guard->shouldReceive('validate')->times($times)->andReturnTrue();
        Auth::extend('test-keycloak', fn () => $guard);
        config(['auth.guards.web.driver' => 'test-keycloak']);
        Auth::forgetGuards();
    }

    private function startSignIn(): string
    {
        $response = $this->get('/login')->assertRedirect();
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);
        $this->assertNotEmpty($query['state'] ?? null);

        return $query['state'];
    }

    private function finishSignIn(string $state): TestResponse
    {
        return $this->get('/callback?' . http_build_query(['state' => $state, 'code' => 'code-' . $state]));
    }

    public function testTwoTabsCompleteSignInInAnyOrder(): void
    {
        $this->signedInGuard(2);

        $first = $this->startSignIn();
        $second = $this->startSignIn();
        $this->assertNotSame($first, $second);

        $this->finishSignIn($second)->assertRedirect('/');
        $this->finishSignIn($first)->assertRedirect('/');

        $this->assertNull(session(KeycloakService::KEYCLOAK_SESSION_STATE));
        $this->assertNull(session('_keycloak_retry_login'));
    }

    public function testUsedStateCannotBeReplayedAndKeepsOtherTabsPending(): void
    {
        $this->signedInGuard(1);

        $first = $this->startSignIn();
        $second = $this->startSignIn();
        $this->finishSignIn($first)->assertRedirect('/');

        // Replay goes through the regular retry, without touching the other tab.
        $this->finishSignIn($first)->assertRedirectContains('?retry_login=');
        $this->assertSame([$second], array_keys(session(KeycloakService::KEYCLOAK_SESSION_STATE)));
    }

    public function testExhaustedRetryInOneTabKeepsOtherTabsPending(): void
    {
        $this->signedInGuard(1);
        $pending = $this->startSignIn();

        $this->finishSignIn('unknown-state')->assertRedirectContains('?retry_login=');
        $this->withoutExceptionHandling();
        try {
            $this->finishSignIn('unknown-state');
            $this->fail('The second invalid callback must exhaust the retry');
        } catch (KeycloakCallbackException) {
        }

        $this->finishSignIn($pending)->assertRedirect('/');
    }

    public function testStateExpiresAfterItsTtl(): void
    {
        config(['keycloak-web.state_ttl' => 600]);
        $this->signedInGuard(1);

        $expired = $this->startSignIn();
        $this->travel(5)->minutes();
        $alive = $this->startSignIn();
        $this->travel(5)->minutes();

        $this->finishSignIn($expired)->assertRedirectContains('?retry_login=');
        $this->finishSignIn($alive)->assertRedirect('/');
    }

    public function testOldestStateIsEvictedAboveTheLimit(): void
    {
        $this->signedInGuard(1);

        $states = array_map(fn () => $this->startSignIn(), range(0, KeycloakService::MAX_PENDING_STATES));

        $pending = session(KeycloakService::KEYCLOAK_SESSION_STATE);
        $this->assertCount(KeycloakService::MAX_PENDING_STATES, $pending);
        $this->assertArrayNotHasKey($states[0], $pending);
        $this->finishSignIn($states[1])->assertRedirect('/');
    }

    public function testStateFromAPreviousReleaseSessionIsAccepted(): void
    {
        $this->signedInGuard(1);
        $this->withSession([KeycloakService::KEYCLOAK_SESSION_STATE => 'legacy-state']);

        $this->finishSignIn('legacy-state')->assertRedirect('/');
        $this->assertNull(session(KeycloakService::KEYCLOAK_SESSION_STATE));
    }

    public function testNewSignInKeepsAStateFromAPreviousReleaseSession(): void
    {
        $this->signedInGuard(2);
        $this->withSession([KeycloakService::KEYCLOAK_SESSION_STATE => 'legacy-state']);

        $fresh = $this->startSignIn();

        $this->finishSignIn('legacy-state')->assertRedirect('/');
        $this->finishSignIn($fresh)->assertRedirect('/');
    }

    public function testNonStringStateIsRejected(): void
    {
        $this->signedInGuard(0);
        $this->startSignIn();

        $this->get('/callback?state[]=x&code=code')->assertRedirectContains('?retry_login=');
    }

    public function testSignInResponsesAreNeverStored(): void
    {
        $this->signedInGuard(1);

        $login = $this->get('/login');
        $this->assertTrue($login->headers->hasCacheControlDirective('no-store'));

        parse_str((string) parse_url((string) $login->headers->get('Location'), PHP_URL_QUERY), $query);
        $success = $this->finishSignIn($query['state']);
        $retry = $this->finishSignIn('unknown-state');
        $this->withSession(['_keycloak_retry_login' => time()]);
        $exhausted = $this->finishSignIn('unknown-state');
        $providerError = $this->get('/callback?error=access_denied');

        foreach ([$success, $retry, $exhausted, $providerError] as $response) {
            $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));
        }
        $retry->assertRedirectContains('?retry_login=');
        $exhausted->assertServerError();
        $providerError->assertServerError();
    }
}
