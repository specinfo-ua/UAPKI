<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Signature policy */
final class SignaturePolicy
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'sigPolicyId' => 'string',
    ];

    /** @param string $sigPolicyId Signature policy identifier */
    public function __construct(
        public string $sigPolicyId,
    ) {
    }
}
