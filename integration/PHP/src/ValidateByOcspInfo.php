<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The answer of an OCSP responder about a certificate */
final class ValidateByOcspInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'requestBytes' => 'bytes?',
        'bytes' => 'bytes?',
        'ocspNoCheck' => 'bool',
        'revocationNotChecked' => 'string?',
        'status' => 'CertStatus?',
        'revocationReason' => 'string?',
        'revocationTime' => 'time?',
        'responseStatus' => 'string?',
        'responderId' => 'hex|string{}?',
        'statusSignature' => 'VerifyStatus?',
        'producedAt' => 'time?',
        'thisUpdate' => 'time?',
        'nextUpdate' => 'time?',
        'certIds' => 'string[]?',
        'certId' => 'string?',
        'signedBySubject' => 'bool?',
        'certificates' => 'bytes[]?',
        'responderAuthorization' => 'string?',
        'responderByTrustList' => 'bool?',
        'nonceMatches' => 'bool?',
    ];

    /**
     * @param bool $ocspNoCheck The certificate is of an OCSP responder with the extension ocsp-no-check: its status is
     *     not asked for
     * @param string|null $requestBytes OCSP request (CERT_STATUS_BY_OCSP only)
     * @param string|null $bytes OCSP response (CERT_STATUS_BY_OCSP only)
     * @param string|null $revocationNotChecked Why the status is not asked for: "ocspNoCheck" or
     *     "noRevocationAvailable"; absent if it is asked for
     * @param CertStatus|string|null $status Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"
     * @param string|null $revocationReason Revocation reason
     * @param \DateTimeImmutable|null $revocationTime Revocation time
     * @param string|null $responseStatus OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST",
     *     "INTERNAL_ERROR", "TRY_LATER", "SIG_REQUIRED", "UNAUTHORIZED"
     * @param string|array<string, string>|null $responderId Responder: the SHA-1 hash of its key or its name
     * @param VerifyStatus|string|null $statusSignature Status of the OCSP response's electronic signature: "VALID",
     *     "INVALID", "FAILED"; "INDETERMINATE" - not verified: the certificate of the responder is not found
     * @param \DateTimeImmutable|null $producedAt OCSP response creation time
     * @param \DateTimeImmutable|null $thisUpdate Creation time of the current OCSP record
     * @param \DateTimeImmutable|null $nextUpdate Creation time of the next OCSP record
     * @param list<string>|null $certIds Certificates of the response
     * @param string|null $certId Certificate the response is signed with
     * @param bool|null $signedBySubject The certificate tells its status itself: the response is signed with its key
     *     (CERT_STATUS_BY_OCSP only)
     * @param list<string>|null $certificates Certificates of the response (CERT_STATUS_BY_OCSP only)
     * @param string|null $responderAuthorization The right of the responder to answer for the issuer (RFC 6960,
     *     4.2.2.2): "AUTHORIZED", "NOT_AUTHORIZED"; "NOT_CHECKED" - the issuer or the certificate of the responder is
     *     not known (CERT_STATUS_BY_OCSP only)
     * @param bool|null $responderByTrustList The right of the responder is given by a trusted list
     *     (CERT_STATUS_BY_OCSP only)
     * @param bool|null $nonceMatches The nonce of the response is the one of the request; absent - the request has no
     *     nonce (CERT_STATUS_BY_OCSP only)
     */
    public function __construct(
        public bool $ocspNoCheck,
        public ?string $requestBytes = null,
        public ?string $bytes = null,
        public ?string $revocationNotChecked = null,
        public CertStatus|string|null $status = null,
        public ?string $revocationReason = null,
        public ?\DateTimeImmutable $revocationTime = null,
        public ?string $responseStatus = null,
        public string|array|null $responderId = null,
        public VerifyStatus|string|null $statusSignature = null,
        public ?\DateTimeImmutable $producedAt = null,
        public ?\DateTimeImmutable $thisUpdate = null,
        public ?\DateTimeImmutable $nextUpdate = null,
        public ?array $certIds = null,
        public ?string $certId = null,
        public ?bool $signedBySubject = null,
        public ?array $certificates = null,
        public ?string $responderAuthorization = null,
        public ?bool $responderByTrustList = null,
        public ?bool $nonceMatches = null,
    ) {
    }
}
