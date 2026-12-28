<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Revocation of a certificate */
final class RevocationStatusInformation
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'validationObjectId' => 'string',
        'revocationTime' => 'time',
        'revocationReason' => 'string?',
    ];

    /**
     * @param string $validationObjectId The revoked certificate
     * @param \DateTimeImmutable $revocationTime Revocation time
     * @param string|null $revocationReason Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED",
     *     "KEY_COMPROMISE", "CA_COMPROMISE", "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION",
     *     "CERTIFICATE_HOLD", "REMOVE_FROM_CRL", "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
     */
    public function __construct(
        public string $validationObjectId,
        public \DateTimeImmutable $revocationTime,
        public ?string $revocationReason = null,
    ) {
    }
}
