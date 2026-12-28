<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Status of one signature or digest */
enum VerifyStatus: string
{
    case UNDEFINED = 'UNDEFINED';
    case NOT_PRESENT = 'NOT PRESENT';
    case INDETERMINATE = 'INDETERMINATE';
    case FAILED = 'FAILED';
    case INVALID = 'INVALID';
    case VALID_WITHOUT_KEYUSAGE = 'VALID WITHOUT KEYUSAGE';
    case VALID = 'VALID';
}
