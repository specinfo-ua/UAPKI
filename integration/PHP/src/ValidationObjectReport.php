<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Report on a validation object */
final class ValidationObjectReport
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signatureValidationStatus' => 'ValidationStatus?',
    ];

    /** @param ValidationStatus|null $signatureValidationStatus Indication for the object */
    public function __construct(
        public ?ValidationStatus $signatureValidationStatus = null,
    ) {
    }
}
