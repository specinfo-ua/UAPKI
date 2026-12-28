<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Data to be encrypted */
final class ContentToEncrypt
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'file' => 'string?',
        'ptr' => 'address?',
        'size' => 'int?',
        'type' => 'string?',
        'encryptionAlgo' => 'CipherAlgo?',
        'encryptionAlgoParams' => 'bytes?',
        'dataEncryptionKey' => 'bytes?',
    ];

    /**
     * @param string|null $bytes The data
     * @param string|null $file The data: a file
     * @param \FFI\CData|null $ptr The data: an address in the memory of the process, with size
     * @param int|null $size The data: number of bytes at ptr
     * @param string|null $type Content type (OID); data by default
     * @param CipherAlgo|string|null $encryptionAlgo Encryption algorithm; by the key of the first recipient by default
     * @param string|null $encryptionAlgoParams Its parameters (DER); random by default
     * @param string|null $dataEncryptionKey Encryption key; random by default
     */
    public function __construct(
        public ?string $bytes = null,
        public ?string $file = null,
        public ?\FFI\CData $ptr = null,
        public ?int $size = null,
        public ?string $type = null,
        public CipherAlgo|string|null $encryptionAlgo = null,
        public ?string $encryptionAlgoParams = null,
        public ?string $dataEncryptionKey = null,
    ) {
    }
}
