<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Certificate chain: identifiers of the validation objects */
final class CertificateChainRefs
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signingCertificate' => 'string',
        'intermediateCertificates' => 'string[]?',
        'trustAnchor' => 'string?',
    ];

    /**
     * @param string $signingCertificate The certificate of the signer
     * @param list<string>|null $intermediateCertificates The certificates of the CAs
     * @param string|null $trustAnchor The trust anchor
     */
    public function __construct(
        public string $signingCertificate,
        public ?array $intermediateCertificates = null,
        public ?string $trustAnchor = null,
    ) {
    }
}
