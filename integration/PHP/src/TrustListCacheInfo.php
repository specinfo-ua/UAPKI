<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** State of the trusted lists */
final class TrustListCacheInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'countLists' => 'int?',
        'countRefusedLists' => 'int?',
        'countListsNextUpdatePassed' => 'int?',
        'updates' => 'TrustListUpdateInfo[]?',
    ];

    /**
     * @param int|null $countLists Number of trusted lists applied from the directory; absent without the directory
     * @param int|null $countRefusedLists Number of trusted lists of the directory that are not accepted; absent
     *     without the directory
     * @param int|null $countListsNextUpdatePassed The accepted lists whose next update time is passed; absent without
     *     the directory
     * @param list<TrustListUpdateInfo>|null $updates The addresses of the trusted lists (trustListCache.trustListUrls)
     *     and the last request to each of them; absent without the addresses
     */
    public function __construct(
        public ?int $countLists = null,
        public ?int $countRefusedLists = null,
        public ?int $countListsNextUpdatePassed = null,
        public ?array $updates = null,
    ) {
    }
}
