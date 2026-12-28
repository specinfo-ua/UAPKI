<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Signed content */
final class ContentInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'type' => 'string',
        'bytes' => 'bytes?',
    ];

    /**
     * @param string $type Content type (OID)
     * @param string|null $bytes Content; absent if the signature has none or it is not asked for
     */
    public function __construct(
        public string $type,
        public ?string $bytes = null,
    ) {
    }
}
