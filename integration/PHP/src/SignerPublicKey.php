<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Public key of the signer: one of the fields */
final class SignerPublicKey
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'certificate' => 'bytes?',
        'certId' => 'string?',
        'spki' => 'bytes?',
    ];

    /**
     * @param string|null $certificate Certificate
     * @param string|null $certId Certificate in the cache
     * @param string|null $spki SubjectPublicKeyInfo (DER)
     */
    public function __construct(
        public ?string $certificate = null,
        public ?string $certId = null,
        public ?string $spki = null,
    ) {
    }
}
