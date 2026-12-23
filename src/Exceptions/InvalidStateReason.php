<?php

namespace Careerum\KeycloakWebGuard\Exceptions;

enum InvalidStateReason: string
{
    case Missing = 'missing';
    case Used = 'used';
    case Expired = 'expired';
    case Evicted = 'evicted';
    case NotStarted = 'not_started';
    case Unknown = 'unknown';
}
