<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A value for ASN1_ENCODE: tag and value or integer */
final class Asn1Item
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string?',
        'tag' => 'string',
        'value' => 'any?',
        'integer' => 'int?',
    ];

    /**
     * @param string $tag Type: "BOOLEAN", "INTEGER", "BIT_STRING", "OCTET_STRING", "NULL", "OID", "ENUMERATED",
     *     "UTF8_STRING", "PRINTABLE_STRING", "IA5_STRING", "BMP_STRING", "UTC_TIME", "GENERALIZED_TIME", "SEQUENCE",
     *     "SET"
     * @param string|null $id Identifier of the value, returned with the result
     * @param mixed $value Value: a string, a boolean
     * @param int|null $integer Value of a small integer
     */
    public function __construct(
        public string $tag,
        public ?string $id = null,
        public mixed $value = null,
        public ?int $integer = null,
    ) {
    }
}
