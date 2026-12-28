<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A part of the list of the CRLs of the cache */
final class CrlsList
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlIds' => 'string[]',
        'crlInfos' => 'CrlInfo[]?',
        'count' => 'int',
        'offset' => 'int',
        'pageSize' => 'int',
    ];

    /**
     * @param list<string> $crlIds CRL identifiers
     * @param int $count How many CRLs the cache has
     * @param int $offset Index of the first CRL
     * @param int $pageSize Maximum number of CRLs
     * @param list<CrlInfo>|null $crlInfos Information about the CRLs, if it is asked for
     */
    public function __construct(
        public array $crlIds,
        public int $count,
        public int $offset,
        public int $pageSize,
        public ?array $crlInfos = null,
    ) {
    }
}
