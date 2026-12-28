<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A value with its type */
final class TypedData
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'type' => 'string',
        'value' => 'string',
    ];

    /**
     * @param string $type Type
     * @param string $value Value
     */
    public function __construct(
        public string $type,
        public string $value,
    ) {
    }
}
