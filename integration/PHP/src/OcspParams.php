<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** OCSP parameters */
final class OcspParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'nonceLen' => 'int?',
        'cacheTime' => 'int?',
        'maxFreshness' => 'int?',
        'responderCrlEmbedMaxSize' => 'int?',
    ];

    /**
     * @param int|null $nonceLen Length of the nonce: 0 (no nonce) or 8..64
     * @param int|null $cacheTime Seconds a response without nextUpdate is taken from the cache (default 1800)
     * @param int|null $maxFreshness Maximum freshness (seconds) of a response without nextUpdate for VERIFY (default
     *     7200)
     * @param int|null $responderCrlEmbedMaxSize The largest CRL (bytes) of an OCSP responder embedded into
     *     CAdES-B-LT/B-LTA (default 10240)
     */
    public function __construct(
        public ?int $nonceLen = null,
        public ?int $cacheTime = null,
        public ?int $maxFreshness = null,
        public ?int $responderCrlEmbedMaxSize = null,
    ) {
    }
}
