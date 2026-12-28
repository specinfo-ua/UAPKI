<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A signature of signed data */
final class SignatureInfoEx
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'version' => 'int',
        'serialNumber' => 'hex?',
        'issuerBytes' => 'bytes?',
        'issuer' => 'string{}?',
        'keyId' => 'hex?',
        'signAlgo' => 'SignAlgo?',
        'digestAlgo' => 'HashAlgo?',
        'contentType' => 'string?',
        'messageDigest' => 'bytes?',
        'bytes' => 'bytes?',
    ];

    /**
     * @param int $version SignerInfo version
     * @param string|null $serialNumber Serial number of the certificate of the signer
     * @param string|null $issuerBytes Issuer of the certificate of the signer (DER)
     * @param array<string, string>|null $issuer Issuer of the certificate of the signer
     * @param string|null $keyId Key identifier of the signer
     * @param SignAlgo|string|null $signAlgo Signature algorithm identifier
     * @param HashAlgo|string|null $digestAlgo Hash algorithm identifier
     * @param string|null $contentType Content type identifier
     * @param string|null $messageDigest Message (content) digest value
     * @param string|null $bytes DER-encoded SignerInfo structure
     */
    public function __construct(
        public int $version,
        public ?string $serialNumber = null,
        public ?string $issuerBytes = null,
        public ?array $issuer = null,
        public ?string $keyId = null,
        public SignAlgo|string|null $signAlgo = null,
        public HashAlgo|string|null $digestAlgo = null,
        public ?string $contentType = null,
        public ?string $messageDigest = null,
        public ?string $bytes = null,
    ) {
    }
}
