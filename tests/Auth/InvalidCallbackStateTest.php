<?php

declare(strict_types=1);

namespace Careerum\KeycloakWebGuard\Tests\Auth;

use Careerum\KeycloakWebGuard\Exceptions\InvalidCallbackStateException;
use Careerum\KeycloakWebGuard\Exceptions\InvalidStateReason;
use Careerum\KeycloakWebGuard\Exceptions\KeycloakCallbackException;
use Careerum\KeycloakWebGuard\Facades\KeycloakWeb;
use Careerum\KeycloakWebGuard\Services\KeycloakService;
use Careerum\KeycloakWebGuard\Tests\TestCase;
use GuzzleHttp\Psr7\Response;
use Illuminate\Support\Facades\Auth;

class InvalidCallbackStateTest extends TestCase
{
    protected function defineEnvironment($app): void
    {
        parent::defineEnvironment($app);

        $app['config']->set('app.key', 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');
    }

    public function testEachTabCanRetryOnceWithoutChangingTheIntendedDestination(): void
    {
        $this->queueOpenIdConfiguration();
        $this->withSession(['url.intended' => '/saved-page']);
        $first = $this->retryState('stale-first');
        $second = $this->retryState('stale-second');

        $this->assertNotSame($first, $second);
        $this->assertTrue(KeycloakWeb::validateState($first));
        $this->assertTrue(KeycloakWeb::validateState($second));
        $this->assertSame('/saved-page', session('url.intended'));

        foreach (['stale-first', 'stale-second'] as $stale) {
            $exception = $this->get('/callback?state='.$stale)->assertServerError()->exception;
            $this->assertInstanceOf(InvalidCallbackStateException::class, $exception);
        }

        // If the retried login loses its pending state, it still cannot start a second retry.
        KeycloakWeb::forgetState();
        $exception = $this->get('/callback?state='.$first)->assertServerError()->exception;
        $this->assertInstanceOf(InvalidCallbackStateException::class, $exception);
        $this->assertSame(InvalidStateReason::NotStarted, $exception->reason);
    }

    public function testRetryCallbackWithoutCodeCannotStartAnotherLogin(): void
    {
        $this->queueOpenIdConfiguration();
        $state = $this->retryState('stale');

        $exception = $this->get('/callback?state='.$state)->assertServerError()->exception;
        $this->assertInstanceOf(KeycloakCallbackException::class, $exception);
    }

    public function testRetryStopsWhenItsMarkerExpiresDuringTokenExchange(): void
    {
        $this->queueOpenIdConfiguration();
        $state = $this->retryState('stale');
        $issuedAt = session(KeycloakService::KEYCLOAK_SESSION_STATE)[$state];
        $expiresAt = session('_keycloak_retried_states')[hash('sha256', $state)];
        $this->assertSame($issuedAt + KeycloakService::STATE_TTL, $expiresAt);

        $this->travel(KeycloakService::STATE_TTL - 1)->seconds();
        $this->mockHandler->append(function () {
            $this->travel(2)->seconds();

            return new Response(400);
        });
        Auth::partialMock()->shouldReceive('validate')->with([])->once()->andReturnFalse();

        $exception = $this->get('/callback?state='.$state.'&code=test')->assertServerError()->exception;
        $this->assertInstanceOf(KeycloakCallbackException::class, $exception);
    }

    private function retryState(string $stale): string
    {
        $response = $this->get('/callback?state='.$stale)
            ->assertRedirectContains('/protocol/openid-connect/auth?')
            ->assertHeader('Cache-Control', 'no-store, private');

        parse_str((string) parse_url($response->headers->get('Location'), PHP_URL_QUERY), $query);

        return $query['state'];
    }

    public function testIdentityProviderErrorKeepsTheGeneralException(): void
    {
        $this->withoutExceptionHandling();
        $this->expectException(KeycloakCallbackException::class);
        $this->expectExceptionMessage('[Keycloak Error] provider rejected request');

        $this->get('/callback?error=provider%20rejected%20request');
    }
}
