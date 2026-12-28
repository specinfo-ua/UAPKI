<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A reference to an OCSP response */
final class OcspId
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'ocspIdentifier' => 'OcspIdentifier',
        'ocspHash' => 'HashInfo?',
    ];

    /**
     * @param OcspIdentifier $ocspIdentifier OCSP response identifier
     * @param HashInfo|null $ocspHash Information about the OCSP response hash
     */
    public function __construct(
        public OcspIdentifier $ocspIdentifier,
        public ?HashInfo $ocspHash = null,
    ) {
    }
}
