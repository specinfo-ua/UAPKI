<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of adding a CRL */
final class AddedCrl
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlId' => 'string',
        'isUnique' => 'bool',
    ];

    /**
     * @param string $crlId CRL identifier
     * @param bool $isUnique The CRL was not in the cache
     */
    public function __construct(
        public string $crlId,
        public bool $isUnique,
    ) {
    }
}
