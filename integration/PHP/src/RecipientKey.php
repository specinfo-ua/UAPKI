<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The key of a recipient: by the issuer and the serial number of the certificate or by the key identifier */
final class RecipientKey
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'issuer' => 'string{}?',
        'issuerBytes' => 'bytes?',
        'serialNumber' => 'hex?',
        'keyId' => 'hex?',
        'certId' => 'string?',
    ];

    /**
     * @param array<string, string>|null $issuer Description of the certificate issuer
     * @param string|null $issuerBytes The name of the issuer (DER)
     * @param string|null $serialNumber Serial number of the recipient certificate
     * @param string|null $keyId Recipient key identifier
     * @param string|null $certId The certificate of the recipient, if it is in the cache
     */
    public function __construct(
        public ?array $issuer = null,
        public ?string $issuerBytes = null,
        public ?string $serialNumber = null,
        public ?string $keyId = null,
        public ?string $certId = null,
    ) {
    }
}
