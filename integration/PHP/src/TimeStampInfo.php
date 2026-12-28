<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A time-stamp */
final class TimeStampInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'genTime' => 'time',
        'policyId' => 'string',
        'hashAlgo' => 'HashAlgo',
        'hashedMessage' => 'bytes',
        'statusDigest' => 'VerifyStatus',
        'statusSignature' => 'VerifyStatus',
        'statusCertificate' => 'VerifyStatus?',
        'signerCertId' => 'string',
    ];

    /**
     * @param \DateTimeImmutable $genTime Timestamp value
     * @param string $policyId TSP policy identifier
     * @param HashAlgo|string $hashAlgo Hash algorithm identifier
     * @param string $hashedMessage Hash from the time-stamp
     * @param VerifyStatus|string $statusDigest Timestamp value status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE",
     *     "FAILED", "INVALID", "VALID"
     * @param VerifyStatus|string $statusSignature Timestamp signature verification status: "UNDEFINED", "NOT PRESENT",
     *     "INDETERMINATE", "FAILED", "INVALID", "VALID"
     * @param string $signerCertId Identifier of the timestamp signer's certificate
     * @param VerifyStatus|string|null $statusCertificate Status of the TSA certificate at the time of the time-stamp:
     *     "VALID" - the time-stamp is used, "INVALID", "INDETERMINATE" - it is not used. Absent for the validation
     *     type STRUCT and for a time-stamp that is not valid itself
     */
    public function __construct(
        public \DateTimeImmutable $genTime,
        public string $policyId,
        public HashAlgo|string $hashAlgo,
        public string $hashedMessage,
        public VerifyStatus|string $statusDigest,
        public VerifyStatus|string $statusSignature,
        public string $signerCertId,
        public VerifyStatus|string|null $statusCertificate = null,
    ) {
    }
}
