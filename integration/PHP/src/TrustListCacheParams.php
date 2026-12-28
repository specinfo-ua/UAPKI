<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Trusted lists */
final class TrustListCacheParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'path' => 'string?',
        'trustListSignerCerts' => 'bytes[]?',
        'trustListUrls' => 'string[]?',
    ];

    /**
     * @param string|null $path Directory of the accepted trusted lists
     * @param list<string>|null $trustListSignerCerts Certificates that sign trusted lists: a list is accepted only if
     *     it is signed by one of them
     * @param list<string>|null $trustListUrls Addresses (http:// or https://) the library itself downloads trusted
     *     lists from and keeps them up to date; they need trustListSignerCerts
     */
    public function __construct(
        public ?string $path = null,
        public ?array $trustListSignerCerts = null,
        public ?array $trustListUrls = null,
    ) {
    }
}
