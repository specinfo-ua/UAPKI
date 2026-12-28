<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A CRL that is needed and is not in the cache */
final class ExpectedCrlInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'authorityKeyId' => 'hex',
        'issuer' => 'string{}?',
        'url' => 'string?',
        'full' => 'CrlFullInfo?',
    ];

    /**
     * @param string $authorityKeyId Issuer key identifier
     * @param array<string, string>|null $issuer Issuer of the CRL
     * @param string|null $url CRL storage URL
     * @param CrlFullInfo|null $full Information about the full CRL
     */
    public function __construct(
        public string $authorityKeyId,
        public ?array $issuer = null,
        public ?string $url = null,
        public ?CrlFullInfo $full = null,
    ) {
    }
}
