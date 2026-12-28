<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The CRL that tells the status of a certificate of the chain */
final class ChainCrlInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlId' => 'string',
        'CN' => 'string',
        'issuerCertId' => 'string?',
        'statusSignature' => 'VerifyStatus',
        'status' => 'CertStatus',
        'revocationReason' => 'string?',
        'thisUpdate' => 'time',
        'nextUpdate' => 'time',
        'revocationTime' => 'time?',
        'crlNumber' => 'hex?',
        'deltaCrlIndicator' => 'hex?',
    ];

    /**
     * @param string $crlId CRL identifier in the CRL cache
     * @param string $CN The name of the issuer of the CRL
     * @param VerifyStatus|string $statusSignature CRL electronic signature status: "UNDEFINED", "INDETERMINATE",
     *     "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE", "VALID"
     * @param CertStatus|string $status "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
     * @param \DateTimeImmutable $thisUpdate Creation time of the current CRL
     * @param \DateTimeImmutable $nextUpdate Creation time of the next CRL
     * @param string|null $issuerCertId Identifier of the issuer certificate
     * @param string|null $revocationReason Revocation reason. The following values are possible: "UNSPECIFIED",
     *     "KEY_COMPROMISE", "CA_COMPROMISE", "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION",
     *     "CERTIFICATE_HOLD", "REMOVE_FROM_CRL", "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
     * @param \DateTimeImmutable|null $revocationTime Revocation time
     * @param string|null $crlNumber Sequence number of the CRL issue
     * @param string|null $deltaCrlIndicator Number of the full CRL issue
     */
    public function __construct(
        public string $crlId,
        public string $CN,
        public VerifyStatus|string $statusSignature,
        public CertStatus|string $status,
        public \DateTimeImmutable $thisUpdate,
        public \DateTimeImmutable $nextUpdate,
        public ?string $issuerCertId = null,
        public ?string $revocationReason = null,
        public ?\DateTimeImmutable $revocationTime = null,
        public ?string $crlNumber = null,
        public ?string $deltaCrlIndicator = null,
    ) {
    }
}
