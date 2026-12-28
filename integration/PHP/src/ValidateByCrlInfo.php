<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Revocation status by CRL */
final class ValidateByCrlInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'status' => 'CertStatus',
        'revocationReason' => 'string?',
        'revocationTime' => 'time?',
        'full' => 'CrlShortInfo',
        'delta' => 'CrlShortInfo?',
    ];

    /**
     * @param CertStatus|string $status Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"
     * @param CrlShortInfo $full Information about the full CRL
     * @param string|null $revocationReason Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED",
     *     "KEY_COMPROMISE", "CA_COMPROMISE", "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION",
     *     "CERTIFICATE_HOLD", "REMOVE_FROM_CRL", "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
     * @param \DateTimeImmutable|null $revocationTime Revocation time
     * @param CrlShortInfo|null $delta Information about the delta CRL
     */
    public function __construct(
        public CertStatus|string $status,
        public CrlShortInfo $full,
        public ?string $revocationReason = null,
        public ?\DateTimeImmutable $revocationTime = null,
        public ?CrlShortInfo $delta = null,
    ) {
    }
}
