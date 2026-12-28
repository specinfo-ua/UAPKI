<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The OCSP response that tells the status of a certificate of the chain */
final class ChainOcspInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'source' => 'string',
        'responseStatus' => 'string',
        'statusSignature' => 'VerifyStatus',
        'signerCertId' => 'string?',
        'responderByTrustList' => 'bool',
        'responderNotAuthorized' => 'bool',
        'status' => 'CertStatus',
        'revocationReason' => 'string?',
        'producedAt' => 'time',
        'thisUpdate' => 'time',
        'nextUpdate' => 'time?',
        'revocationTime' => 'time?',
    ];

    /**
     * @param string $source Where the response is from: "SIGNATURE", "CACHE"
     * @param string $responseStatus OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST",
     *     "INTERNAL_ERROR", "TRY_LATER", "SIG_REQUIRED", "UNAUTHORIZED"
     * @param VerifyStatus|string $statusSignature OCSP response electronic signature status: "UNDEFINED", "NOT
     *     PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
     * @param bool $responderByTrustList The responder is recognized by a trusted list, not by the key of the CA
     * @param bool $responderNotAuthorized The responder is not authorized for the CA of the certificate
     * @param CertStatus|string $status "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
     * @param \DateTimeImmutable $producedAt OCSP response creation time
     * @param \DateTimeImmutable $thisUpdate Creation time of the current OCSP record
     * @param string|null $signerCertId The certificate that signs the response
     * @param string|null $revocationReason Revocation reason. The following values are possible: "UNSPECIFIED",
     *     "KEY_COMPROMISE", "CA_COMPROMISE", "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION",
     *     "CERTIFICATE_HOLD", "REMOVE_FROM_CRL", "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
     * @param \DateTimeImmutable|null $nextUpdate Creation time of the next OCSP record
     * @param \DateTimeImmutable|null $revocationTime Revocation time
     */
    public function __construct(
        public string $source,
        public string $responseStatus,
        public VerifyStatus|string $statusSignature,
        public bool $responderByTrustList,
        public bool $responderNotAuthorized,
        public CertStatus|string $status,
        public \DateTimeImmutable $producedAt,
        public \DateTimeImmutable $thisUpdate,
        public ?string $signerCertId = null,
        public ?string $revocationReason = null,
        public ?\DateTimeImmutable $nextUpdate = null,
        public ?\DateTimeImmutable $revocationTime = null,
    ) {
    }
}
