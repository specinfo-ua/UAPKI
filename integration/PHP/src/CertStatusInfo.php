<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What the library knows about the revocation status of a certificate */
final class CertStatusInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'status' => 'CertStatus',
        'validTime' => 'time',
    ];

    /**
     * @param CertStatus|string $status "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
     * @param \DateTimeImmutable $validTime Time at which the status is valid
     */
    public function __construct(
        public CertStatus|string $status,
        public \DateTimeImmutable $validTime,
    ) {
    }
}
