<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

/**
 * Why a callback state was rejected. A closed list without request data: safe to export to logs and error trackers.
 */
enum InvalidStateReason: string
{
    /** The callback has no usable state parameter. */
    case Missing = 'missing';
    /** An earlier callback in this session has already consumed the state, whether or not that sign-in succeeded. */
    case Used = 'used';
    /** The sign-in took longer than the state lifetime. */
    case Expired = 'expired';
    /** Newer sign-ins pushed the state out of the pending list. */
    case Evicted = 'evicted';
    /** This session has no pending sign-in at all, e.g. the browser reopened an old Keycloak URL. */
    case NotStarted = 'not_started';
    /** This session has pending sign-ins, but has never seen this state. */
    case Unknown = 'unknown';
}
