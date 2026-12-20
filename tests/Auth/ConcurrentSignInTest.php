<?php

declare(strict_types=1);

namespace Careerum\KeycloakWebGuard\Tests\Auth;

use Careerum\KeycloakWebGuard\Exceptions\InvalidCallbackStateException;
use Careerum\KeycloakWebGuard\Facades\KeycloakWeb;
use Careerum\KeycloakWebGuard\Services\KeycloakService;
use Careerum\KeycloakWebGuard\Tests\TestCase;
use GuzzleHttp\Psr7\Response;
use Illuminate\Support\Facades\Auth;
use Illuminate\Testing\TestResponse;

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

        $this->finishSignIn($first)->assertRedirectContains('?retry_login=');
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

        $this->finishSignIn($expired)->assertRedirectContains('?retry_login=');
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
            $this->finishSignIn('unknown-state')->assertRedirectContains('?retry_login='),
            $this->get('/callback?error=access_denied')->assertServerError(),
        ] as $response) {
            $this->assertTrue($response->headers->hasCacheControlDirective('no-store'));
        }
    }
}
