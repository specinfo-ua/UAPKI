<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate that is needed and is not in the cache */
final class ExpectedCertInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'entity' => 'string',
        'issuer' => 'string{}?',
        'serialNumber' => 'hex?',
        'issuerBytes' => 'bytes?',
        'keyId' => 'hex?',
        'responderId' => 'hex|string{}?',
    ];

    /**
     * @param string $entity Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT"
     * @param array<string, string>|null $issuer Issuer of the certificate
     * @param string|null $serialNumber Certificate serial number
     * @param string|null $issuerBytes The name of the issuer (DER)
     * @param string|null $keyId Key identifier
     * @param string|array<string, string>|null $responderId The certificate of an OCSP responder: the name or the key
     *     identifier of the responder
     */
    public function __construct(
        public string $entity,
        public ?array $issuer = null,
        public ?string $serialNumber = null,
        public ?string $issuerBytes = null,
        public ?string $keyId = null,
        public string|array|null $responderId = null,
    ) {
    }
}
