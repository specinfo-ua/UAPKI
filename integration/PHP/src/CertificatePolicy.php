<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate policy */
final class CertificatePolicy
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'policyIdentifier' => 'string',
        'policyQualifiers' => 'PolicyQualifier[]?',
    ];

    /**
     * @param string $policyIdentifier Identifier of the policy (OID)
     * @param list<PolicyQualifier>|null $policyQualifiers Qualifiers of the policy
     */
    public function __construct(
        public string $policyIdentifier,
        public ?array $policyQualifiers = null,
    ) {
    }
}
