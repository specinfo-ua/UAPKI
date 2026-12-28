<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A decoded extension */
final class DecodedExtension
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string',
        'value' => 'DecodedExtensionValue?',
    ];

    /**
     * @param string $id Extension name
     * @param DecodedExtensionValue|null $value Extension value
     */
    public function __construct(
        public string $id,
        public ?DecodedExtensionValue $value = null,
    ) {
    }
}
