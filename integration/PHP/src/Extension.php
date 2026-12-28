<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An extension of a certificate */
final class Extension
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'extnId' => 'string',
        'critical' => 'bool?',
        'extnValue' => 'bytes',
        'decoded' => 'DecodedExtension?',
    ];

    /**
     * @param string $extnId Extension identifier
     * @param string $extnValue Encoded extension value
     * @param bool|null $critical The extension is critical
     * @param DecodedExtension|null $decoded Decoded extension value
     */
    public function __construct(
        public string $extnId,
        public string $extnValue,
        public ?bool $critical = null,
        public ?DecodedExtension $decoded = null,
    ) {
    }
}
