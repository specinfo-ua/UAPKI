<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/**
 * Result of the validation. STRUCT, CHAIN and FULL: signatureInfos; FULL-ETSI: signatureValidationReports and
 * signatureValidationObjects; a RAW signature: statusSignature
 */
final class ValidationResult
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'content' => 'ContentInfo?',
        'certIds' => 'string[]?',
        'signatureInfos' => 'SignatureData[]?',
        'signatureValidationReports' => 'SignatureValidationReport[]?',
        'signatureValidationObjects' => 'ValidationObject[]?',
        'statusSignature' => 'VerifyStatus?',
    ];

    /**
     * @param ContentInfo|null $content Signed content, if it is in the signature
     * @param list<string>|null $certIds Identifiers of certificates present in the signed data
     * @param list<SignatureData>|null $signatureInfos Information for each signature
     * @param list<SignatureValidationReport>|null $signatureValidationReports FULL-ETSI: a report on each signature
     * @param list<ValidationObject>|null $signatureValidationObjects FULL-ETSI: certificates, revocation data and
     *     time-stamps the reports refer to
     * @param VerifyStatus|string|null $statusSignature A RAW signature: its status
     */
    public function __construct(
        public ?ContentInfo $content = null,
        public ?array $certIds = null,
        public ?array $signatureInfos = null,
        public ?array $signatureValidationReports = null,
        public ?array $signatureValidationObjects = null,
        public VerifyStatus|string|null $statusSignature = null,
    ) {
    }
}
