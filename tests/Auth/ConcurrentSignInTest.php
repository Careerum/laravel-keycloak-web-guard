<?php

declare(strict_types=1);

namespace Careerum\KeycloakWebGuard\Tests\Auth;

use Careerum\KeycloakWebGuard\Exceptions\InvalidCallbackStateException;
use Careerum\KeycloakWebGuard\Exceptions\InvalidStateReason;
use Careerum\KeycloakWebGuard\Facades\KeycloakWeb;
use Careerum\KeycloakWebGuard\Services\KeycloakService;
use Careerum\KeycloakWebGuard\Tests\TestCase;
use Closure;
use GuzzleHttp\Psr7\Response;
use Illuminate\Support\Facades\Auth;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;

class ConcurrentSignInTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();

        config(['app.key' => 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=']);
        Auth::partialMock()->allows('validate')->andReturnTrue();

        $this->queueOpenIdConfiguration();
        $this->mockHandler->append(...array_fill(0, 3, fn () => new Response(200, [], '{"access_token":"t"}')));
    }

    private function startSignIn(): string
    {
        $response = $this->get('/login')->assertRedirect();
        parse_str((string) parse_url((string) $response->headers->get('Location'), PHP_URL_QUERY), $query);

        return $query['state'];
    }

    private function finishSignIn(string $state): TestResponse
    {
        return $this->get('/callback?' . http_build_query(['state' => $state, 'code' => 'code-' . $state]));
    }

    public function testTwoTabsCompleteSignInInAnyOrder(): void
    {
        $first = $this->startSignIn();
        $second = $this->startSignIn();
        $this->assertNotSame($first, $second);
        $this->assertTrue(KeycloakWeb::validateState($first));

        $this->finishSignIn($second)->assertRedirect('/admin');
        $this->finishSignIn($first)->assertRedirect('/admin');

        $this->assertNull(session(KeycloakService::KEYCLOAK_SESSION_STATE));
    }

    public function testFailedAndReplayedCallbacksKeepOtherTabsPending(): void
    {
        $first = $this->startSignIn();
        $second = $this->startSignIn();
        $this->finishSignIn($first)->assertRedirect('/admin');

        $this->finishSignIn($first)->assertRedirectContains('/protocol/openid-connect/auth?');
        $exhausted = $this->get('/callback?state[]=x&code=code')->assertServerError();
        $this->assertInstanceOf(InvalidCallbackStateException::class, $exhausted->exception);

        $this->finishSignIn($second)->assertRedirect('/admin');
    }

    public function testResavedStateMovesToEndOfEvictionQueue(): void
    {
        parse_str((string) parse_url(KeycloakWeb::getLoginUrl(), PHP_URL_QUERY), $query);
        $resaved = $query['state'];
        $others = array_map(fn ($i) => 'other-' . $i, range(1, KeycloakService::MAX_PENDING_STATES - 1));
        $this->withSession([KeycloakService::KEYCLOAK_SESSION_STATE => [$resaved => now()->getTimestamp()]
            + array_fill_keys($others, now()->getTimestamp())]);

        KeycloakWeb::saveState();
        $this->startSignIn();

        $pending = session(KeycloakService::KEYCLOAK_SESSION_STATE);
        $this->assertArrayHasKey($resaved, $pending);
        $this->assertArrayNotHasKey($others[0], $pending);
    }

    public function testStateExpiresAfterTtl(): void
    {
        $expired = $this->startSignIn();
        $this->travel(intdiv(KeycloakService::STATE_TTL, 2))->seconds();
        $alive = $this->startSignIn();
        $this->travel(intdiv(KeycloakService::STATE_TTL, 2))->seconds();

        $this->finishSignIn($expired)->assertRedirectContains('/protocol/openid-connect/auth?');
        $this->finishSignIn($alive)->assertRedirect('/admin');
    }

    public function testOldestStateIsEvictedAboveLimit(): void
    {
        $states = array_map(fn () => $this->startSignIn(), range(0, KeycloakService::MAX_PENDING_STATES));

        $pending = session(KeycloakService::KEYCLOAK_SESSION_STATE);
        $this->assertCount(KeycloakService::MAX_PENDING_STATES, $pending);
        $this->assertArrayNotHasKey($states[0], $pending);
        $this->finishSignIn($states[1])->assertRedirect('/admin');
    }

    #[DataProvider('invalidStateReasons')]
    public function testExhaustedRetryExplainsWhyStateWasRejected(InvalidStateReason $expected, Closure $makeState): void
    {
        $state = $makeState->call($this);
        $url = '/callback?' . http_build_query(['state' => $state, 'code' => 'private-code']);
        if ($expected !== InvalidStateReason::Missing) {
            $this->get($url)->assertRedirectContains('/protocol/openid-connect/auth?');
        }
        if ($expected === InvalidStateReason::NotStarted) {
            KeycloakWeb::forgetState();
        }

        $exception = $this->get($url)->assertServerError()->exception;

        $this->assertInstanceOf(InvalidCallbackStateException::class, $exception);
        $this->assertSame($expected, $exception->reason);
        $this->assertSame('[Keycloak Error] Invalid state', $exception->getMessage());
    }

    public static function invalidStateReasons(): iterable
    {
        yield 'no state' => [InvalidStateReason::Missing, fn () => null];
        yield 'malformed state' => [InvalidStateReason::Missing, fn () => ['x']];
        yield 'replayed callback' => [InvalidStateReason::Used, function () {
            $this->finishSignIn($state = $this->startSignIn());

            return $state;
        }];
        yield 'expired state' => [InvalidStateReason::Expired, function () {
            $state = $this->startSignIn();
            $this->travel(KeycloakService::STATE_TTL)->seconds();

            return $state;
        }];
        yield 'expired state after a new sign-in' => [InvalidStateReason::Expired, function () {
            $state = $this->startSignIn();
            $this->travel(KeycloakService::STATE_TTL)->seconds();
            $this->startSignIn();

            return $state;
        }];
        yield 'renewed state after its callback' => [InvalidStateReason::Used, function () {
            KeycloakWeb::saveState();
            $this->travel(KeycloakService::STATE_TTL)->seconds();
            KeycloakWeb::saveState();
            $this->finishSignIn($state = array_key_last(session(KeycloakService::KEYCLOAK_SESSION_STATE)));

            return $state;
        }];
        yield 'evicted state' => [InvalidStateReason::Evicted, function () {
            $state = $this->startSignIn();
            array_map(fn () => $this->startSignIn(), range(1, KeycloakService::MAX_PENDING_STATES));

            return $state;
        }];
        yield 'old Keycloak URL without a sign-in' => [InvalidStateReason::NotStarted, fn () => 'old-state'];
        yield 'foreign state during a sign-in' => [InvalidStateReason::Unknown, function () {
            $this->startSignIn();

            return 'foreign-state';
        }];
    }

    public function testRetiredStatesAreBounded(): void
    {
        array_map(fn () => $this->startSignIn(), range(1, 3 * KeycloakService::MAX_PENDING_STATES));

        $this->assertCount(5, session('_keycloak_retired_states'));
    }

    public function testLegacySingleStringStateSurvivesUpgradeAndNewSignIn(): void
    {
        $this->withSession([KeycloakService::KEYCLOAK_SESSION_STATE => 'legacy-only']);
        $this->finishSignIn('legacy-only')->assertRedirect('/admin');
        $this->assertNull(session(KeycloakService::KEYCLOAK_SESSION_STATE));

        $this->withSession([KeycloakService::KEYCLOAK_SESSION_STATE => 'legacy-kept']);
        $fresh = $this->startSignIn();
        $this->finishSignIn('legacy-kept')->assertRedirect('/admin');
        $this->finishSignIn($fresh)->assertRedirect('/admin');
    }

    public function testSignInResponsesAreNeverStored(): void
    {
        $state = $this->startSignIn();

        foreach ([
            $this->get('/login')->assertRedirect(),
            $this->finishSignIn($state)->assertRedirect('/admin'),
            $this->finishSignIn('unknown-state')->assertRedirectContains('/protocol/openid-connect/auth?'),
            $this->get('/callback?error=access_denied')->assertServerError(),
        ] as $response) {
            $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));
        }
    }
}
