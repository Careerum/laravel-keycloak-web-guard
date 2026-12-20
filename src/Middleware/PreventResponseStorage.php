<?php

namespace Careerum\KeycloakWebGuard\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Forbids any cache from storing the response. Sign-in redirects carry a
 * single-use OAuth state: replayed from the browser cache (restored tabs,
 * history navigation) they would send a state that is no longer pending.
 * Laravel's cache.headers middleware cannot do this, it skips redirects.
 */
class PreventResponseStorage
{
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
