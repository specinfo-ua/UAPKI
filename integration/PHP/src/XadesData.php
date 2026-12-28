<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A document of an XAdES signature */
final class XadesData
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'file' => 'string?',
        'ptr' => 'address?',
        'size' => 'int?',
        'uri' => 'string?',
        'mimeType' => 'string?',
        'isDigest' => 'bool?',
        'digestAlgo' => 'HashAlgo?',
    ];

    /**
     * @param string|null $bytes The data
     * @param string|null $file The data: a file
     * @param \FFI\CData|null $ptr The data: an address in the memory of the process, with size
     * @param int|null $size The data: number of bytes at ptr
     * @param string|null $uri URI of the document in the signature
     * @param string|null $mimeType MIME type
     * @param bool|null $isDigest bytes is the hash of the document; false by default
     * @param HashAlgo|string|null $digestAlgo Verification: hash algorithm of bytes with isDigest; by default it is
     *     told by the length of the hash
     */
    public function __construct(
        public ?string $bytes = null,
        public ?string $file = null,
        public ?\FFI\CData $ptr = null,
        public ?int $size = null,
        public ?string $uri = null,
        public ?string $mimeType = null,
        public ?bool $isDigest = null,
        public HashAlgo|string|null $digestAlgo = null,
    ) {
    }
}
