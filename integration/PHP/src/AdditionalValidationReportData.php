<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Additional data of the report */
final class AdditionalValidationReportData
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'reportData' => 'TypedData[]?',
    ];

    /** @param list<TypedData>|null $reportData The values */
    public function __construct(
        public ?array $reportData = null,
    ) {
    }
}
