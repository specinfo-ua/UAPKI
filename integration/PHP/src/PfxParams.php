<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** How a new PKCS #12 file is encrypted: all the fields or none */
final class PfxParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bagCipher' => 'CipherAlgo',
        'bagKdf' => 'string',
        'macAlgo' => 'HashAlgo',
        'iterations' => 'int',
    ];

    /**
     * @param CipherAlgo|string $bagCipher Encryption of the keys; AES256_CBC by default
     * @param string $bagKdf Function of PBKDF2 (OID); HMAC-SHA-512 by default
     * @param HashAlgo|string $macAlgo Hash of the MAC; SHA512 by default
     * @param int $iterations Number of iterations; 10000 by default
     */
    public function __construct(
        public CipherAlgo|string $bagCipher,
        public string $bagKdf,
        public HashAlgo|string $macAlgo,
        public int $iterations,
    ) {
    }
}
