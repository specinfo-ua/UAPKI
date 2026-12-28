<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The policy the signature is validated by */
final class SignatureValidationPolicy
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'policyName' => 'string',
        'basedOn' => 'string?',
    ];

    /**
     * @param string $policyName Name of the policy
     * @param string|null $basedOn The policy of the library it is based on
     */
    public function __construct(
        public string $policyName,
        public ?string $basedOn = null,
    ) {
    }
}
