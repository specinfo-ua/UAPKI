<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** State of the self-tests */
final class SelfTestResult
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'algorithms' => 'SelfTestAlgorithm[]',
        'passed' => 'bool',
    ];

    /**
     * @param list<SelfTestAlgorithm> $algorithms Self-tests
     * @param bool $passed The self-tests of all the algorithms are run and passed
     */
    public function __construct(
        public array $algorithms,
        public bool $passed,
    ) {
    }
}
