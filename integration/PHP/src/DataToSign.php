<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Data to be signed */
final class DataToSign
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string?',
        'bytes' => 'bytes?',
        'file' => 'string?',
        'ptr' => 'address?',
        'size' => 'int?',
        'type' => 'string?',
        'isDigest' => 'bool?',
        'signedAttributes' => 'AttributeInfo[]?',
        'unsignedAttributes' => 'AttributeInfo[]?',
        'uri' => 'string?',
        'mimeType' => 'string?',
        'references' => 'XadesData[]?',
    ];

    /**
     * @param string|null $id Identifier of the data, returned with the signature
     * @param string|null $bytes The data
     * @param string|null $file The data: a file
     * @param \FFI\CData|null $ptr The data: an address in the memory of the process, with size
     * @param int|null $size The data: number of bytes at ptr
     * @param string|null $type CMS, CAdES: content type (OID); data by default
     * @param bool|null $isDigest bytes is the hash of the data; false by default
     * @param list<AttributeInfo>|null $signedAttributes CMS, CAdES: signed attributes
     * @param list<AttributeInfo>|null $unsignedAttributes CMS, CAdES: unsigned attributes
     * @param string|null $uri XAdES: URI of the data in the signature
     * @param string|null $mimeType XAdES: MIME type of the data
     * @param list<XadesData>|null $references XAdES: several documents under one signature, in place of the data above
     */
    public function __construct(
        public ?string $id = null,
        public ?string $bytes = null,
        public ?string $file = null,
        public ?\FFI\CData $ptr = null,
        public ?int $size = null,
        public ?string $type = null,
        public ?bool $isDigest = null,
        public ?array $signedAttributes = null,
        public ?array $unsignedAttributes = null,
        public ?string $uri = null,
        public ?string $mimeType = null,
        public ?array $references = null,
    ) {
    }
}
