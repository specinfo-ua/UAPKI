<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A reference to a certificate */
final class CertRefInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'certHash' => 'HashInfo?',
        'issuer' => 'string{}?',
        'serialNumber' => 'hex?',
        'status' => 'VerifyStatus?',
    ];

    /**
     * @param HashInfo|null $certHash Information about the certificate hash
     * @param array<string, string>|null $issuer Issuer of the certificate
     * @param string|null $serialNumber Certificate serial number
     * @param VerifyStatus|string|null $status Status of the match between the certificate hash and the certificate
     */
    public function __construct(
        public ?HashInfo $certHash = null,
        public ?array $issuer = null,
        public ?string $serialNumber = null,
        public VerifyStatus|string|null $status = null,
    ) {
    }
}
