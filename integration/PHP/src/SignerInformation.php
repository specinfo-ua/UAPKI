<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The signer */
final class SignerInformation
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signerCertificate' => 'string',
        'signer' => 'string?',
    ];

    /**
     * @param string $signerCertificate The certificate of the signer
     * @param string|null $signer Name of the signer
     */
    public function __construct(
        public string $signerCertificate,
        public ?string $signer = null,
    ) {
    }
}
