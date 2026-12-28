<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What an XAdES signature signs (VERIFY): the document, an element of it or external data */
final class XadesReference
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'uri' => 'string?',
        'scope' => 'string',
        'element' => 'string?',
        'type' => 'string?',
        'mimeType' => 'string?',
        'description' => 'string?',
        'digestAlgo' => 'HashAlgo',
        'digestValue' => 'bytes?',
        'status' => 'VerifyStatus',
        'inManifest' => 'bool?',
        'bytes' => 'bytes?',
        'sameDataAs' => 'int?',
    ];

    /**
     * @param string $scope What the reference names: "DOCUMENT", "ELEMENT" or "EXTERNAL"; "NONE" - the transforms
     *     leave nothing of the document, it is not signed
     * @param HashAlgo|string $digestAlgo Hash algorithm
     * @param VerifyStatus|string $status Status of the hash of the data
     * @param string|null $uri URI of the reference
     * @param string|null $element The name of the signed element (ELEMENT)
     * @param string|null $type Type of the reference (URI)
     * @param string|null $mimeType MIME type (DataObjectFormat)
     * @param string|null $description Description (DataObjectFormat)
     * @param string|null $digestValue Hash from the signature
     * @param bool|null $inManifest The data are named by a signed ds:Manifest, not by the signature itself
     * @param string|null $bytes The signed octets, after the transforms (not for external data)
     * @param int|null $sameDataAs Instead of bytes: the index of the item of references (the first one is 0) that has
     *     the same data
     */
    public function __construct(
        public string $scope,
        public HashAlgo|string $digestAlgo,
        public VerifyStatus|string $status,
        public ?string $uri = null,
        public ?string $element = null,
        public ?string $type = null,
        public ?string $mimeType = null,
        public ?string $description = null,
        public ?string $digestValue = null,
        public ?bool $inManifest = null,
        public ?string $bytes = null,
        public ?int $sameDataAs = null,
    ) {
    }
}
