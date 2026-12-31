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
        'pseudonym' => 'bool?',
    ];

    /**
     * @param string $signerCertificate The certificate of the signer
     * @param string|null $signer Name of the signer
     * @param bool|null $pseudonym true: the subject name of the certificate has the pseudonym attribute
     */
    public function __construct(
        public string $signerCertificate,
        public ?string $signer = null,
        public ?bool $pseudonym = null,
    ) {
    }
}
