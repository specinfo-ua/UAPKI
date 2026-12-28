<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The policy and its constraints */
final class ValidationConstraintsEvaluationReport
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signatureValidationPolicy' => 'SignatureValidationPolicy?',
        'validationConstraints' => 'ValidationConstraint[]?',
    ];

    /**
     * @param SignatureValidationPolicy|null $signatureValidationPolicy The validation policy: "policyName" (String) -
     *     "UkraineDefault", "EtsiStrict" or "custom"; "basedOn" (String) - for "custom"
     * @param list<ValidationConstraint>|null $validationConstraints The result of every constraint
     */
    public function __construct(
        public ?SignatureValidationPolicy $signatureValidationPolicy = null,
        public ?array $validationConstraints = null,
    ) {
    }
}
