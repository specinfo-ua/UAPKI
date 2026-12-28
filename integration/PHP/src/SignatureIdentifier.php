<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Identifier of a signature (ETSI TS 119 102-2) */
final class SignatureIdentifier
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'digestAlgAndValue' => 'DigestAlgAndValue?',
        'signatureValue' => 'bytes?',
        'hashOnly' => 'bool',
        'docHashOnly' => 'bool',
    ];

    /**
     * @param bool $hashOnly Only the hash of the data to be signed was processed (always false)
     * @param bool $docHashOnly The hash of the signed data was given instead of the data
     * @param DigestAlgAndValue|null $digestAlgAndValue The hash of the signed attributes
     * @param string|null $signatureValue The signature value
     */
    public function __construct(
        public bool $hashOnly,
        public bool $docHashOnly,
        public ?DigestAlgAndValue $digestAlgAndValue = null,
        public ?string $signatureValue = null,
    ) {
    }
}
