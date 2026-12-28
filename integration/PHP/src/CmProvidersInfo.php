<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Storage providers of the initialization */
final class CmProvidersInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'requested' => 'int',
        'loaded' => 'int',
        'failed' => 'FailedCmProvider[]',
    ];

    /**
     * @param int $requested How many providers INIT asks for
     * @param int $loaded Number of successfully loaded providers
     * @param list<FailedCmProvider> $failed Providers that are not loaded: it is not an error of INIT
     */
    public function __construct(
        public int $requested,
        public int $loaded,
        public array $failed,
    ) {
    }
}
