<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The encrypted data, their algorithm (OID) and its parameters */
final class EncryptedContent
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'algorithm' => 'string?',
        'parameters' => 'bytes?',
        'dataEncryptionKey' => 'bytes?',
    ];

    /**
     * @param string|null $bytes Encrypted data, with returnEncryptedContent
     * @param string|null $algorithm Encryption algorithm identifier
     * @param string|null $parameters Encryption parameters
     * @param string|null $dataEncryptionKey Encryption key, with returnEncryptionKey
     */
    public function __construct(
        public ?string $bytes = null,
        public ?string $algorithm = null,
        public ?string $parameters = null,
        public ?string $dataEncryptionKey = null,
    ) {
    }
}
