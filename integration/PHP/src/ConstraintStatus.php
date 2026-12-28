<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Whether a constraint is applied */
final class ConstraintStatus
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'status' => 'string',
    ];

    /** @param string $status "applied" or "disabled" */
    public function __construct(
        public string $status,
    ) {
    }
}
