<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Status of signed data (validation types STRUCT, CHAIN, FULL) */
enum SignatureStatus: string
{
    case UNDEFINED = 'UNDEFINED';
    case INDETERMINATE = 'INDETERMINATE';
    case TOTAL_FAILED = 'TOTAL-FAILED';
    case TOTAL_VALID = 'TOTAL-VALID';
}
