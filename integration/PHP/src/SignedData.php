<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A signature and, if it is detached, the data */
final class SignedData
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes',
        'content' => 'bytes?',
        'file' => 'string?',
        'ptr' => 'address?',
        'size' => 'int?',
        'isDigest' => 'bool?',
        'digestAlgo' => 'HashAlgo?',
        'references' => 'XadesData[]?',
    ];

    /**
     * @param string $bytes The signature: CMS, an XML document or a RAW signature
     * @param string|null $content The data
     * @param string|null $file The data: a file
     * @param \FFI\CData|null $ptr The data: an address in the memory of the process, with size
     * @param int|null $size The data: number of bytes at ptr
     * @param bool|null $isDigest content is the hash of the data; false by default
     * @param HashAlgo|string|null $digestAlgo Hash algorithm of the content with isDigest; by default it is told by
     *     the length of the hash
     * @param list<XadesData>|null $references XAdES: the documents
     */
    public function __construct(
        public string $bytes,
        public ?string $content = null,
        public ?string $file = null,
        public ?\FFI\CData $ptr = null,
        public ?int $size = null,
        public ?bool $isDigest = null,
        public HashAlgo|string|null $digestAlgo = null,
        public ?array $references = null,
    ) {
    }
}
