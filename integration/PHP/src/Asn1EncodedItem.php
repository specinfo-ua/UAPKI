<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An encoded value */
final class Asn1EncodedItem
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string?',
        'bytes' => 'bytes?',
        'error' => 'bool?',
    ];

    /**
     * @param string|null $id Identifier from the request
     * @param string|null $bytes DER
     * @param bool|null $error The value is not encoded
     */
    public function __construct(
        public ?string $id = null,
        public ?string $bytes = null,
        public ?bool $error = null,
    ) {
    }
}
