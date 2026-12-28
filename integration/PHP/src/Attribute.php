<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An attribute of the extension subjectDirectoryAttributes */
final class Attribute
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'type' => 'string',
        'value' => 'string?',
        'bytes' => 'bytes?',
        'friendlyName' => 'string?',
    ];

    /**
     * @param string $type Attribute type (OID)
     * @param string|null $value Value, if it is a string; otherwise it is in bytes
     * @param string|null $bytes The value (DER)
     * @param string|null $friendlyName "DRFO", "EDRPOU", "EDDR"
     */
    public function __construct(
        public string $type,
        public ?string $value = null,
        public ?string $bytes = null,
        public ?string $friendlyName = null,
    ) {
    }
}
