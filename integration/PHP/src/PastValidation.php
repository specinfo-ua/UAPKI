<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Past validation (ETSI EN 319 102-1, 5.6) */
final class PastValidation
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signature' => 'PastValidationItem',
        'timeStamps' => 'PastValidationItem[]?',
    ];

    /**
     * @param PastValidationItem $signature The signature
     * @param list<PastValidationItem>|null $timeStamps Time-stamps
     */
    public function __construct(
        public PastValidationItem $signature,
        public ?array $timeStamps = null,
    ) {
    }
}
