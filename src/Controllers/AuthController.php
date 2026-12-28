<?php

namespace Careerum\KeycloakWebGuard\Controllers;

use Careerum\KeycloakWebGuard\Services\RetryService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Routing\Controller;
use Illuminate\Support\Facades\Auth;
use Careerum\KeycloakWebGuard\Exceptions\KeycloakCallbackException;
use Careerum\KeycloakWebGuard\Facades\KeycloakWeb;

class AuthController extends Controller
{
    private RetryService $retryService;

    public function __construct(RetryService $retryService)
    {
        $this->retryService = $retryService;

        // A cached redirect would replay a single-use OAuth state; cache.headers skips redirects.
        $this->middleware(function ($request, $next) {
            $response = $next($request);
            $response->headers->set('Cache-Control', 'no-store');

            return $response;
        })->only(['login', 'callback']);
    }

    /**
     * Redirect to login
     *
     * @return view
     */
    public function login()
    {
        $url = KeycloakWeb::getLoginUrl();
        KeycloakWeb::saveState();

        return redirect($url);
    }

    /**
     * Redirect to logout
     *
     * @return view
     */
    public function logout()
    {
        $url = KeycloakWeb::getLogoutUrl();
        Auth::logout();
        return redirect($url);
    }

    /**
     * Keycloak callback page
     *
     * @throws KeycloakCallbackException
     *
     * @return view|RedirectResponse
     */
    public function callback(Request $request)
    {
        // Check for errors from Keycloak
        if (! empty($request->input('error'))) {
            $error = $request->input('error_description');
            $error = ($error) ?: $request->input('error');

            throw new KeycloakCallbackException($error);
        }

        // Check given state to mitigate CSRF attack
        $state = $request->input('state');
        if (! KeycloakWeb::consumeState($state)) {
            return $this->retryService->retry(KeycloakWeb::invalidStateReason($state), $state);
        }

        $hasRetried = $this->retryService->hasRetried($state);

        // Change code for token
        $code = $request->input('code');
        if (! empty($code)) {
            $token = KeycloakWeb::getAccessToken($code);

            if (Auth::validate($token)) {
                $url = config('keycloak-web.redirect_url', '/admin');

                return redirect()->intended($url);
            }
        }

        if ($hasRetried) {
            throw new KeycloakCallbackException('Sign-in retry did not complete');
        }

        return redirect(route('keycloak.login'));
    }
}
