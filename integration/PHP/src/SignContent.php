<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Content of signed data */
final class SignContent
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'type' => 'string?',
        'bytes' => 'bytes?',
    ];

    /**
     * @param string|null $type Content type (OID)
     * @param string|null $bytes Content
     */
    public function __construct(
        public ?string $type = null,
        public ?string $bytes = null,
    ) {
    }
}
