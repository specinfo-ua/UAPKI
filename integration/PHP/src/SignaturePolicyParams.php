<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Signature policy */
final class SignaturePolicyParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'sigPolicyId' => 'string',
        'digestAlgo' => 'HashAlgo?',
        'digestValue' => 'bytes?',
    ];

    /**
     * @param string $sigPolicyId Identifier of the policy (OID)
     * @param HashAlgo|string|null $digestAlgo XAdES: hash algorithm of the policy document
     * @param string|null $digestValue XAdES: hash of the policy document
     */
    public function __construct(
        public string $sigPolicyId,
        public HashAlgo|string|null $digestAlgo = null,
        public ?string $digestValue = null,
    ) {
    }
}
