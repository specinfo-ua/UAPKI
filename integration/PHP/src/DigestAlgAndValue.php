<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A digest */
final class DigestAlgAndValue
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'digestMethod' => 'string',
        'digestValue' => 'bytes?',
    ];

    /**
     * @param string $digestMethod Hash algorithm identifier
     * @param string|null $digestValue Hash value
     */
    public function __construct(
        public string $digestMethod,
        public ?string $digestValue = null,
    ) {
    }
}
