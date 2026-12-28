<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Revocation status of a certificate */
enum CertStatus: string
{
    case UNDEFINED = 'UNDEFINED';
    case GOOD = 'GOOD';
    case REVOKED = 'REVOKED';
    case UNKNOWN = 'UNKNOWN';
}
