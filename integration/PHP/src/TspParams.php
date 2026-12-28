<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** TSP parameters */
final class TspParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'url' => 'string[]?',
        'certReq' => 'bool?',
        'forced' => 'bool?',
        'nonceLen' => 'int?',
        'policyId' => 'string?',
    ];

    /**
     * @param list<string>|null $url Addresses of the time-stamping services
     * @param bool|null $certReq Ask for the certificate of the service in the time-stamp; false by default
     * @param bool|null $forced Use these addresses, not the address from the certificate of the signer
     * @param int|null $nonceLen Length of the nonce: 0 (no nonce) or 4..32
     * @param string|null $policyId Policy of the time-stamping service (OID)
     */
    public function __construct(
        public ?array $url = null,
        public ?bool $certReq = null,
        public ?bool $forced = null,
        public ?int $nonceLen = null,
        public ?string $policyId = null,
    ) {
    }
}
