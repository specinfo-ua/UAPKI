<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Options of the augmentation */
final class AugmentOptions
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'revocationFreshness' => 'int?',
        'onlyCrl' => 'bool?',
        'checkCriticalExtensions' => 'bool?',
        'caRemovesExpiredCerts' => 'bool?',
    ];

    /**
     * @param int|null $revocationFreshness Freshness of the revocation data, seconds, 0-86400; by default the data of
     *     the caches is used as it is
     * @param bool|null $onlyCrl Use only CRLs
     * @param bool|null $checkCriticalExtensions As in VERIFY
     * @param bool|null $caRemovesExpiredCerts As in VERIFY
     */
    public function __construct(
        public ?int $revocationFreshness = null,
        public ?bool $onlyCrl = null,
        public ?bool $checkCriticalExtensions = null,
        public ?bool $caRemovesExpiredCerts = null,
    ) {
    }
}
