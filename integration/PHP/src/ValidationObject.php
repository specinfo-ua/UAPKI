<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An object used in the validation: a certificate or a time-stamp (with the report of its own validation) */
final class ValidationObject
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string',
        'objectType' => 'string',
        'CN' => 'string?',
        'validity' => 'Validity?',
        'selfSigned' => 'bool?',
        'trusted' => 'bool?',
        'issuerCertId' => 'string?',
        'revocationNotChecked' => 'string?',
        'timeStampType' => 'string?',
        'timeStampQualification' => 'string?',
        'poeProvisioning' => 'ProofOfExistence?',
        'validationReport' => 'ValidationObjectReport?',
        'genTime' => 'time?',
        'policyId' => 'string?',
        'hashAlgo' => 'HashAlgo?',
        'hashedMessage' => 'bytes?',
        'statusDigest' => 'VerifyStatus?',
        'statusSignature' => 'VerifyStatus?',
        'statusCertificate' => 'VerifyStatus?',
        'signerCertId' => 'string?',
    ];

    /**
     * @param string $id Identifier of the object in the report: for a certificate - its identifier in the cache
     *     (Base64), for a time-stamp - "TS-&lt;signer index&gt;-&lt;type&gt;[-&lt;number&gt;]"
     * @param string $objectType "certificate" or "timestamp"
     * @param string|null $CN Name of the certificate owner (commonName)
     * @param Validity|null $validity Certificate validity period
     * @param bool|null $selfSigned The certificate is self-signed
     * @param bool|null $trusted The certificate is trusted
     * @param string|null $issuerCertId Identifier of the issuer certificate
     * @param string|null $revocationNotChecked Why the status of the signer of revocation data was not looked for:
     *     "ocspNoCheck", "noRevocationAvailable" or "trustedList"; null - it was
     * @param string|null $timeStampType "CONTENT", "SIGNATURE", "ARCHIVE" or "ARCHIVE-V2"
     * @param string|null $timeStampQualification For a time-stamp whose service a trusted list names by the
     *     certificate of the service or of a CA of its chain: "QTSA" or "TSA"
     * @param ProofOfExistence|null $poeProvisioning For a time-stamp: "poeTime" (Time) - the time of the time-stamp
     * @param ValidationObjectReport|null $validationReport A time-stamp: its indication
     * @param \DateTimeImmutable|null $genTime Timestamp value
     * @param string|null $policyId TSP policy identifier
     * @param HashAlgo|string|null $hashAlgo Hash algorithm identifier
     * @param string|null $hashedMessage The hash of the data that is time-stamped
     * @param VerifyStatus|string|null $statusDigest Timestamp value status: "UNDEFINED", "NOT PRESENT",
     *     "INDETERMINATE", "FAILED", "INVALID", "VALID"
     * @param VerifyStatus|string|null $statusSignature Timestamp signature verification status: "UNDEFINED", "NOT
     *     PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
     * @param VerifyStatus|string|null $statusCertificate Status of the TSA certificate at the time of the time-stamp:
     *     "VALID" - the time-stamp is used, "INVALID", "INDETERMINATE" - it is not used. Absent for the validation
     *     type STRUCT and for a time-stamp that is not valid itself
     * @param string|null $signerCertId Identifier of the timestamp signer's certificate
     */
    public function __construct(
        public string $id,
        public string $objectType,
        public ?string $CN = null,
        public ?Validity $validity = null,
        public ?bool $selfSigned = null,
        public ?bool $trusted = null,
        public ?string $issuerCertId = null,
        public ?string $revocationNotChecked = null,
        public ?string $timeStampType = null,
        public ?string $timeStampQualification = null,
        public ?ProofOfExistence $poeProvisioning = null,
        public ?ValidationObjectReport $validationReport = null,
        public ?\DateTimeImmutable $genTime = null,
        public ?string $policyId = null,
        public HashAlgo|string|null $hashAlgo = null,
        public ?string $hashedMessage = null,
        public VerifyStatus|string|null $statusDigest = null,
        public VerifyStatus|string|null $statusSignature = null,
        public VerifyStatus|string|null $statusCertificate = null,
        public ?string $signerCertId = null,
    ) {
    }
}
