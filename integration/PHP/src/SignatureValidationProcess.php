<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The validation process */
final class SignatureValidationProcess
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signatureValidationProcessId' => 'string',
    ];

    /** @param string $signatureValidationProcessId "Basic", "LTVM" or "LTA" (ETSI EN 319 102-1, 5.3, 5.5, 5.6) */
    public function __construct(
        public string $signatureValidationProcessId,
    ) {
    }
}
