<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Certificate cache */
final class CertCacheParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'path' => 'string?',
        'trustedCerts' => 'bytes[]?',
    ];

    /**
     * @param string|null $path Directory of the cache; without it the cache is only in memory
     * @param list<string>|null $trustedCerts Trusted certificates
     */
    public function __construct(
        public ?string $path = null,
        public ?array $trustedCerts = null,
    ) {
    }
}
