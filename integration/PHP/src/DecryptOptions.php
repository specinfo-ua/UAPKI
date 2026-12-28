<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Options of the decryption */
final class DecryptOptions
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'noDecrypt' => 'bool?',
        'returnEncryptedContent' => 'bool?',
        'returnEncryptionKey' => 'bool?',
    ];

    /**
     * @param bool|null $noDecrypt Only the information about the recipients
     * @param bool|null $returnEncryptedContent Return the encrypted data
     * @param bool|null $returnEncryptionKey Return the encryption key
     */
    public function __construct(
        public ?bool $noDecrypt = null,
        public ?bool $returnEncryptedContent = null,
        public ?bool $returnEncryptionKey = null,
    ) {
    }
}
