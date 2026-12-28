<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/**
 * What VERIFY checks: the structure and the signature, also the chain, also the revocation status; FULL-ETSI is a
 * report by ETSI EN 319 102-1
 */
enum ValidationType: string
{
    case STRUCT = 'STRUCT';
    case CHAIN = 'CHAIN';
    case FULL = 'FULL';
    case FULL_ETSI = 'FULL-ETSI';
}
