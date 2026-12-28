<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An attribute */
final class AttributeInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'type' => 'string',
        'bytes' => 'bytes?',
    ];

    /**
     * @param string $type Attribute type (OID)
     * @param string|null $bytes Attribute value (DER)
     */
    public function __construct(
        public string $type,
        public ?string $bytes = null,
    ) {
    }
}
