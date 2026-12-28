<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate of a CRL */
final class RevokedCertInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'userCertificate' => 'hex',
        'revocationDate' => 'time',
        'crlReason' => 'string?',
        'invalidityDate' => 'time?',
    ];

    /**
     * @param string $userCertificate Serial number of the revoked certificate
     * @param \DateTimeImmutable $revocationDate Revocation time
     * @param string|null $crlReason Revocation reason Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE",
     *     "CA_COMPROMISE", "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD",
     *     "REMOVE_FROM_CRL", "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
     * @param \DateTimeImmutable|null $invalidityDate Invalidity time
     */
    public function __construct(
        public string $userCertificate,
        public \DateTimeImmutable $revocationDate,
        public ?string $crlReason = null,
        public ?\DateTimeImmutable $invalidityDate = null,
    ) {
    }
}
