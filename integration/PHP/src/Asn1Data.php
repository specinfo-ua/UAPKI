<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** DER for ASN1_DECODE */
final class Asn1Data
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string?',
        'bytes' => 'bytes',
    ];

    /**
     * @param string $bytes DER
     * @param string|null $id Identifier, returned with the result
     */
    public function __construct(
        public string $bytes,
        public ?string $id = null,
    ) {
    }
}
