<?php

declare(strict_types=1);

namespace Careerum\KeycloakWebGuard\Tests\Auth;

use Careerum\KeycloakWebGuard\Exceptions\InvalidUserProfileException;
use Careerum\KeycloakWebGuard\Exceptions\UserinfoEndpointUnavailableException;
use Careerum\KeycloakWebGuard\Facades\KeycloakWeb;
use Careerum\KeycloakWebGuard\Tests\TestCase;
use Closure;
use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\RequestInterface;

class InvalidUserProfileTest extends TestCase
{
    private bool $httpErrors = true;

    protected function httpClient(): ClientInterface
    {
        return new Client([
            'handler' => HandlerStack::create($this->mockHandler),
            'http_errors' => $this->httpErrors,
        ]);
    }

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'app.key' => 'base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
            'auth.guards.web' => ['driver' => 'keycloak-web', 'provider' => 'nobody'],
            'auth.providers.nobody' => ['driver' => 'nobody'],
        ]);
        Auth::provider('nobody', fn () => $this->createStub(UserProvider::class));
        Route::middleware('web')->get('/public', fn () => Auth::check() ? 'user' : 'guest');
    }

    /** Runs the real callback up to the userinfo request, which gets the given answer. */
    private function finishSignIn(Closure|Response $userinfo, array $idToken = []): TestResponse
    {
        $this->queueOpenIdConfiguration();
        $this->mockHandler->append(new Response(200, [], json_encode($this->credentials($idToken))), $userinfo);

        return $this->withSession(['_keycloak_state' => 'expected'])->get('/callback?state=expected&code=auth-code');
    }

    private function credentials(array $idToken = []): array
    {
        return [
            'access_token' => $this->jwt(['exp' => time() + 3600]),
            'refresh_token' => 'refresh-token',
            'id_token' => $this->jwt($idToken + [
                'exp' => time() + 3600,
                'aud' => self::CLIENT_ID,
                'iss' => self::BASE_URL . '/realms/' . self::REALM,
                'sub' => 'user-uuid',
            ]),
        ];
    }

    #[DataProvider('invalidProfileProvider')]
    public function testSignInWithAnInvalidProfileFailsTheSameWayInEveryDebugMode(
        bool $debug,
        Response $userinfo,
        array $idToken = [],
    ): void {
        config(['app.debug' => $debug]);

        $exception = $this->finishSignIn($userinfo, $idToken)->exception;

        $this->assertInstanceOf(InvalidUserProfileException::class, $exception);
        $this->assertSame('[Keycloak Error] User cannot be authenticated.', $exception->getMessage());
        $this->assertSame('user_profile', $exception->operation());
        $this->assertNull(KeycloakWeb::retrieveToken());
    }

    public static function invalidProfileProvider(): iterable
    {
        foreach (['debug' => true, 'production' => false] as $mode => $debug) {
            yield "empty profile, $mode" => [$debug, new Response(200, [], '[]')];
            yield "not JSON, $mode" => [$debug, new Response(200, [], '<html>')];
            yield "rejected token, $mode" => [$debug, new Response(401, [], '{}')];
            yield "foreign ID token, $mode" => [$debug, new Response(200, [], '{"sub":"user-uuid"}'), ['aud' => 'other-client']];
        }
    }

    #[DataProvider('outageProvider')]
    public function testUserinfoOutageIsNotAnInvalidProfile(Closure|Response $userinfo, ?int $status, bool $httpErrors): void
    {
        $this->httpErrors = $httpErrors;

        $exception = $this->finishSignIn($userinfo)->exception;

        $this->assertInstanceOf(UserinfoEndpointUnavailableException::class, $exception);
        $this->assertSame('Userinfo endpoint is unavailable.', $exception->getMessage());
        $this->assertSame('userinfo', $exception->operation());
        $this->assertSame($status, $exception->getUpstreamStatus());

        // The user was not signed in, so public pages must keep working during the outage.
        $this->get('/public')->assertOk()->assertSee('guest');
    }

    public static function outageProvider(): array
    {
        return [
            'connection failure' => [
                fn (RequestInterface $request) => throw new ConnectException('cURL error 7', $request),
                null,
                true,
            ],
            'server error' => [new Response(503), 503, true],
            'server error with http_errors disabled' => [new Response(503), 503, false],
        ];
    }

    #[DataProvider('debugModes')]
    public function testAnUnusableStoredTokenMakesTheVisitorAGuest(bool $debug): void
    {
        config(['app.debug' => $debug]);
        $this->queueOpenIdConfiguration();
        $this->mockHandler->append(new Response(200, [], '[]'));

        $this->withSession(['_keycloak_token' => $this->credentials()])
            ->get('/public')
            ->assertOk()
            ->assertSee('guest');

        $this->assertSame(0, $this->mockHandler->count());
        $this->assertNull(KeycloakWeb::retrieveToken());
    }

    public static function debugModes(): array
    {
        return ['debug' => [true], 'production' => [false]];
    }
}
