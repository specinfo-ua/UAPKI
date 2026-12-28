<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A qualifier of a certificate policy */
final class PolicyQualifier
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'policyQualifierId' => 'string',
        'qualifier' => 'bytes?',
        'cps' => 'string?',
    ];

    /**
     * @param string $policyQualifierId Identifier of the qualifier (OID)
     * @param string|null $qualifier The value (DER)
     * @param string|null $cps The address of the certification practice statement
     */
    public function __construct(
        public string $policyQualifierId,
        public ?string $qualifier = null,
        public ?string $cps = null,
    ) {
    }
}
