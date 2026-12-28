<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of the validation of a certificate */
final class CertValidation
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'validateTime' => 'time',
        'subjectCertId' => 'string',
        'validity' => 'Validity',
        'expired' => 'bool',
        'selfSigned' => 'bool',
        'trusted' => 'bool',
        'statusSignature' => 'VerifyStatus',
        'issuerCertId' => 'string?',
        'validateByCRL' => 'ValidateByCrlInfo?',
        'validateByOCSP' => 'ValidateByOcspInfo?',
    ];

    /**
     * @param \DateTimeImmutable $validateTime Validation check time value
     * @param string $subjectCertId User certificate identifier
     * @param Validity $validity User certificate validity period
     * @param bool $expired The certificate has expired
     * @param bool $selfSigned The certificate is self-signed
     * @param bool $trusted The certificate is trusted
     * @param VerifyStatus|string $statusSignature Status of the certificate's electronic signature: "VALID",
     *     "INVALID", "FAILED"
     * @param string|null $issuerCertId Issuer certificate identifier
     * @param ValidateByCrlInfo|null $validateByCRL Result of checking the user certificate using CRL
     * @param ValidateByOcspInfo|null $validateByOCSP Result of checking the user certificate using OCSP
     */
    public function __construct(
        public \DateTimeImmutable $validateTime,
        public string $subjectCertId,
        public Validity $validity,
        public bool $expired,
        public bool $selfSigned,
        public bool $trusted,
        public VerifyStatus|string $statusSignature,
        public ?string $issuerCertId = null,
        public ?ValidateByCrlInfo $validateByCRL = null,
        public ?ValidateByOcspInfo $validateByOCSP = null,
    ) {
    }
}
