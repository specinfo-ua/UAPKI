<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Decrypted data */
final class DecryptedContent
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'size' => 'int?',
        'type' => 'string',
    ];

    /**
     * @param string $type Data type identifier
     * @param string|null $bytes The data, if they are decrypted and not written to the output
     * @param int|null $size How many octets are written to the output
     */
    public function __construct(
        public string $type,
        public ?string $bytes = null,
        public ?int $size = null,
    ) {
    }
}
