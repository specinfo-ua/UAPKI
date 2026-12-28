<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A signature */
final class SignedDocument
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string?',
        'bytes' => 'bytes',
        'contentType' => 'string?',
        'messageDigest' => 'bytes?',
        'warnings' => 'string[]?',
        'signingTime' => 'time?',
        'contentTimeStamp' => 'time?',
        'signatureTimeStamp' => 'time?',
        'archiveTimeStamp' => 'time?',
        'signatureId' => 'string?',
    ];

    /**
     * @param string $bytes Signature data
     * @param string|null $id SIGN: the identifier of the data in the request
     * @param string|null $contentType Content type identifier
     * @param string|null $messageDigest Message digest value
     * @param list<string>|null $warnings Remarks, e.g. the CRL of an OCSP responder not embedded (size limit)
     * @param \DateTimeImmutable|null $signingTime Host time (untrusted)
     * @param \DateTimeImmutable|null $contentTimeStamp Content timestamp value
     * @param \DateTimeImmutable|null $signatureTimeStamp Signature timestamp value
     * @param \DateTimeImmutable|null $archiveTimeStamp Archive timestamp value
     * @param string|null $signatureId XAdES: value of the attribute Id of the signature
     */
    public function __construct(
        public string $bytes,
        public ?string $id = null,
        public ?string $contentType = null,
        public ?string $messageDigest = null,
        public ?array $warnings = null,
        public ?\DateTimeImmutable $signingTime = null,
        public ?\DateTimeImmutable $contentTimeStamp = null,
        public ?\DateTimeImmutable $signatureTimeStamp = null,
        public ?\DateTimeImmutable $archiveTimeStamp = null,
        public ?string $signatureId = null,
    ) {
    }
}
