<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A decoded value */
final class Asn1DecodedItem
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string?',
        'tag' => 'any?',
        'value' => 'any?',
        'integer' => 'int?',
        'bytes' => 'bytes?',
        'error' => 'bool?',
    ];

    /**
     * @param string|null $id Identifier from the request
     * @param mixed $tag Type: a name or, for a type without a name, a number
     * @param mixed $value Value: a string, a boolean; Base64 for binary data
     * @param int|null $integer Value of a small integer
     * @param string|null $bytes Value of a binary type
     * @param bool|null $error The data are not decoded
     */
    public function __construct(
        public ?string $id = null,
        public mixed $tag = null,
        public mixed $value = null,
        public ?int $integer = null,
        public ?string $bytes = null,
        public ?bool $error = null,
    ) {
    }
}
