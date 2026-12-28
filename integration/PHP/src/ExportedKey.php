<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An exported key: PKCS #8 EncryptedPrivateKeyInfo and the algorithms (OID) it is encrypted with */
final class ExportedKey
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes',
        'cipher' => 'CipherAlgo?',
        'kdf' => 'string?',
        'iterations' => 'int?',
    ];

    /**
     * @param string $bytes PrivateKeyInfo or, with a password, EncryptedPrivateKeyInfo
     * @param CipherAlgo|string|null $cipher Encryption algorithm, with a password
     * @param string|null $kdf Function of PBKDF2 (OID), with a password
     * @param int|null $iterations Number of iterations, with a password
     */
    public function __construct(
        public string $bytes,
        public CipherAlgo|string|null $cipher = null,
        public ?string $kdf = null,
        public ?int $iterations = null,
    ) {
    }
}
