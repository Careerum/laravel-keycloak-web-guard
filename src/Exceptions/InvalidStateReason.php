<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

// A closed list without request data: safe to export to logs and error trackers.
enum InvalidStateReason: string
{
    case Missing = 'missing';
    case Used = 'used';
    case Expired = 'expired';
    case Evicted = 'evicted';
    case NotStarted = 'not_started';
    case Unknown = 'unknown';
}
