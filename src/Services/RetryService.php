<?php

namespace Careerum\KeycloakWebGuard\Services;

use Careerum\KeycloakWebGuard\Exceptions\InvalidCallbackStateException;
use Careerum\KeycloakWebGuard\Exceptions\InvalidStateReason;
use Careerum\KeycloakWebGuard\Facades\KeycloakWeb;
use Illuminate\Http\RedirectResponse;

class RetryService
{
    private const RETRIED_STATES_SESSION = '_keycloak_retried_states';

    public function retry(InvalidStateReason $reason, mixed $state): RedirectResponse
    {
        if (! is_string($state) || $state === '') {
            throw new InvalidCallbackStateException($reason);
        }

        $retried = $this->retriedStates();
        $key = hash('sha256', $state);
        // Keep existing markers until expiry. Evicting one would reopen a spent retry.
        if (isset($retried[$key]) || count($retried) >= 2 * KeycloakService::MAX_PENDING_STATES) {
            throw new InvalidCallbackStateException($reason);
        }

        $url = KeycloakWeb::getLoginUrl();
        $issuedAt = now()->getTimestamp();
        $deadline = $issuedAt + KeycloakService::STATE_TTL;
        $retried[$key] = $deadline;
        $retried[hash('sha256', KeycloakWeb::getState())] = $deadline;
        session()->put(self::RETRIED_STATES_SESSION, $retried);
        KeycloakWeb::saveState($issuedAt);

        return redirect($url);
    }

    public function hasRetried(string $state): bool
    {
        return isset($this->retriedStates()[hash('sha256', $state)]);
    }

    private function retriedStates(): array
    {
        $now = now()->getTimestamp();

        return array_filter(session()->get(self::RETRIED_STATES_SESSION, []), fn (int $until) => $until > $now);
    }
}
