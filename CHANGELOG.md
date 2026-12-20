# CHANGELOG

All notable changes to this project will be documented in this file.

### [3.6.0] Unreleased

* Fix: several sign-ins pending in one session (e.g. two tabs) no longer invalidate each other. The session keeps a bounded map of pending states (at most 20, each valid for `state_ttl` seconds, default 1800); the callback accepts any of them and removes only the used one. A failed callback, including an exhausted retry, no longer clears other pending states
* Fix: each `getLoginUrl()` call generates a new state, even when the service instance is reused
* `login` and `callback` responses are sent with `Cache-Control: no-store`, so the browser cannot replay a redirect with an outdated state
* Add `KeycloakWeb::consumeState($state)` and the `state_ttl` config option (`KEYCLOAK_STATE_TTL`)
* Compatibility: a pending state stored by 3.5.x or older is still accepted after upgrade

### [3.4.0] Unreleased

* Support Guzzle 8 (`^7.0 || ^8.0`)
* Drop Guzzle 6 (end of life since 2022): CI covers Guzzle 7 and 8 only, so the constraint no longer advertises an untested major
* Security: Keycloak HTTP failures no longer log request/response headers or bodies (client secret, authorization codes, tokens); only the exception class, method, URL without query and status code are logged
* Fix: logging a transport failure without a response no longer throws
* Add PHPUnit test suite and CI on Guzzle 7 and 8

### [3.2.3] 2023-04-19

* Retry logic improved
* Removed url saving logic for return. This is added in laravel 6+ already

### [3.2.2] 2023-03-21

* Remove session instead forget (fix orphan sessions after auth)
* Auto retry on incorrect state

### [3.2.1] 2023-03-21

* Disable recreating session on login

### [3.2.0] 2023-02-15

* Stateful auth

### [3.1.1] 2023-01-26

* Fixed return back logic

### [3.1.0] 2022-11-07

* User auto sync interface integration
* User auto create interface integration
* Save intended url for login redirect

### [3.0.1] - 2022-09-28

* Fix #79 (looping on KeycloakCan error). (props: @andrex47)

### [3.0.0] - 2022-09-23

* Support to Keycloak >= 18. (props: @serumk)

### [2.3.3] - 2022-03-20

* Support to Laravel 9.0. (props: @alvarofelipems)
* Allow access list roles in the Guard. (props: @socieboy)
* A typo in docs. (props: @atyakresna)

### [2.3.2] - 2021-01-27

* Support to Guzzle 7.

### [2.3.1] - 2021-01-27

* Fixed a problem in the expired check. (props: @gorkagv)

### [2.3.0] - 2020-10-30

* Support to Laravel 8.0. (props: @matthewhall-ca)
* Support to Laravel Gate.

### [2.2.0] - 2020-09-13

* Implementing more auth checks. (props for code review: @cyrillbolliger)
* Support to Laravel Gate.

### [2.1.1] - 2020-09-01

* Implementing state check on authorization flow. (props for code review: @cyrillbolliger)

Cyrill Bolliger alerted us today we were not using 'state' param on authentication request.
He did a responsible disclosure to sending a e-mail and we are very grateful (I hope pay him a beer/coffee someday).

### [2.1.0] - 2020-08-26

* ClientID as method to allow override

### [2.0.0] - 2020-06-01

* OpenID configuration refactored.

We'll request only if necessary.
It's a breaking change if you extend **Services/KeycloakService.php**.

Props: @matthewhall-ca

### [1.0.0 ~ 2.0.0] - 2020-06-05

We start CHANGELOG on 2.0.0 ...
So, here is a lot of changes to make the plugin stable.

* Configurations
* Auth based on Laravel
* Check of a role from Keycloak user profile
* Middleware for route access based on role
* Guzzle client options

### [1.0.0] - 2019-06-05

It's alive!

