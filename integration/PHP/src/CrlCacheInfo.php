<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** State of the CRL cache */
final class CrlCacheInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'countCrls' => 'int',
        'useDeltaCrl' => 'bool',
    ];

    /**
     * @param int $countCrls Number of CRLs in the CRL cache
     * @param bool $useDeltaCrl Delta CRL is used
     */
    public function __construct(
        public int $countCrls,
        public bool $useDeltaCrl,
    ) {
    }
}
