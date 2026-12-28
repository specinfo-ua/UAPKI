<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of signing */
final class SignResult
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'digestAlgo' => 'HashAlgo',
        'signerCertId' => 'string?',
        'signatures' => 'SignedDocument[]',
    ];

    /**
     * @param HashAlgo|string $digestAlgo Identifier of the digest algorithm that was used
     * @param list<SignedDocument> $signatures In the order of the data
     * @param string|null $signerCertId Certificate of the signer; absent - signed without a certificate
     */
    public function __construct(
        public HashAlgo|string $digestAlgo,
        public array $signatures,
        public ?string $signerCertId = null,
    ) {
    }
}
