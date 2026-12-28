<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/**
 * The result of AUGMENT_CMS and AUGMENT_XADES: the augmented signature (null if not augmented) and the result of the
 * validation of the augmented signatures (for the formats B-LT and B-LTA)
 */
final class AugmentResult
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'signatureInfos' => 'SignatureData[]?',
        'signatureTimeStamp' => 'time?',
        'archiveTimeStamp' => 'time?',
        'warnings' => 'string[]?',
        'errorCode' => 'int?',
    ];

    /**
     * @param string|null $bytes The augmented signature
     * @param list<SignatureData>|null $signatureInfos Validation of the augmented signatures
     * @param \DateTimeImmutable|null $signatureTimeStamp Signature timestamp value
     * @param \DateTimeImmutable|null $archiveTimeStamp Archive timestamp value
     * @param list<string>|null $warnings Remarks, e.g. the CRL of an OCSP responder not embedded (size limit)
     * @param int|null $errorCode 0, or the error when the signature is not augmented and signatureInfos tell why
     */
    public function __construct(
        public ?string $bytes = null,
        public ?array $signatureInfos = null,
        public ?\DateTimeImmutable $signatureTimeStamp = null,
        public ?\DateTimeImmutable $archiveTimeStamp = null,
        public ?array $warnings = null,
        public ?int $errorCode = null,
    ) {
    }
}
