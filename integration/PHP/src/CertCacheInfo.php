<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** State of the certificate cache */
final class CertCacheInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'countTrustedCerts' => 'int',
        'countCerts' => 'int',
    ];

    /**
     * @param int $countTrustedCerts Number of trusted certificates in the certificate cache
     * @param int $countCerts Total number of certificates in the certificate cache
     */
    public function __construct(
        public int $countTrustedCerts,
        public int $countCerts,
    ) {
    }
}
