<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** otherName of GeneralName */
final class OtherName
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'typeId' => 'string',
        'value' => 'bytes?',
    ];

    /**
     * @param string $typeId Type of the name (OID)
     * @param string|null $value The value (DER)
     */
    public function __construct(
        public string $typeId,
        public ?string $value = null,
    ) {
    }
}
