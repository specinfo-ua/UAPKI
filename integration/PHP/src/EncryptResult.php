<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Encrypted data */
final class EncryptResult
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'size' => 'int?',
    ];

    /**
     * @param string|null $bytes The encrypted data (CMS EnvelopedData), if they are not written to the output
     * @param int|null $size How many octets are written to the output
     */
    public function __construct(
        public ?string $bytes = null,
        public ?int $size = null,
    ) {
    }
}
