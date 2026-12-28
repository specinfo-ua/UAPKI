<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** References to revocation data */
final class RevocationRefInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlIds' => 'CrlId[]?',
        'ocspIds' => 'OcspId[]?',
        'otherRev' => 'AttributeInfo?',
    ];

    /**
     * @param list<CrlId>|null $crlIds CRL references
     * @param list<OcspId>|null $ocspIds References to OCSP responses
     * @param AttributeInfo|null $otherRev References of another kind
     */
    public function __construct(
        public ?array $crlIds = null,
        public ?array $ocspIds = null,
        public ?AttributeInfo $otherRev = null,
    ) {
    }
}
