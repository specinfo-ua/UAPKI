<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A recipient */
final class EncryptRecipient
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'certId' => 'string',
        'kdfAlgo' => 'string?',
        'keyWrapAlgo' => 'string?',
        'keyEncryptionAlgo' => 'string?',
        'digestAlgo' => 'HashAlgo?',
    ];

    /**
     * @param string $certId Certificate of the recipient in the cache
     * @param string|null $kdfAlgo Key derivation function (OID)
     * @param string|null $keyWrapAlgo Key wrap algorithm (OID)
     * @param string|null $keyEncryptionAlgo RSA: "1.2.840.113549.1.1.7" (OAEP, by default) or "1.2.840.113549.1.1.1"
     *     (PKCS #1 v1.5)
     * @param HashAlgo|string|null $digestAlgo RSA OAEP: hash algorithm; SHA256 by default
     */
    public function __construct(
        public string $certId,
        public ?string $kdfAlgo = null,
        public ?string $keyWrapAlgo = null,
        public ?string $keyEncryptionAlgo = null,
        public HashAlgo|string|null $digestAlgo = null,
    ) {
    }
}
