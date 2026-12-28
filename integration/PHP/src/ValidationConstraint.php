<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A constraint of the policy and the result of its check */
final class ValidationConstraint
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'validationConstraintIdentifier' => 'string',
        'validationConstraintParameter' => 'TypedData?',
        'constraintStatus' => 'ConstraintStatus?',
        'level' => 'string?',
        'validationStatus' => 'ValidationStatus?',
    ];

    /**
     * @param string $validationConstraintIdentifier Identifier of the constraint (see the table below)
     * @param TypedData|null $validationConstraintParameter The value the policy gives to the constraint: "type"
     *     ("value"), "value" (String)
     * @param ConstraintStatus|null $constraintStatus The "status" field: "applied" or "disabled" (not applied)
     * @param string|null $level "fail" - the result defines the status of the signature; "warning" - the result is a
     *     remark
     * @param ValidationStatus|null $validationStatus The result of the constraint
     */
    public function __construct(
        public string $validationConstraintIdentifier,
        public ?TypedData $validationConstraintParameter = null,
        public ?ConstraintStatus $constraintStatus = null,
        public ?string $level = null,
        public ?ValidationStatus $validationStatus = null,
    ) {
    }
}
