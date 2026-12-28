<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** How VERIFY_CERT gets the revocation status */
enum CertValidationType: string
{
    case CRL = 'CRL';
    case OCSP = 'OCSP';
}
