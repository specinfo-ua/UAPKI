<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** CRL cache */
final class CrlCacheParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'path' => 'string?',
        'useDeltaCrl' => 'bool?',
    ];

    /**
     * @param string|null $path Directory of the cache; without it the cache is only in memory
     * @param bool|null $useDeltaCrl Use delta CRLs; true by default
     */
    public function __construct(
        public ?string $path = null,
        public ?bool $useDeltaCrl = null,
    ) {
    }
}
