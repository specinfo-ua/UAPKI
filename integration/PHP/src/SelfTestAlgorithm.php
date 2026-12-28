<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** State of the self-test of an algorithm */
final class SelfTestAlgorithm
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'name' => 'string',
        'state' => 'string',
    ];

    /**
     * @param string $name Name of the algorithm
     * @param string $state "PASSED", "FAILED" or "NOT_RUN"
     */
    public function __construct(
        public string $name,
        public string $state,
    ) {
    }
}
