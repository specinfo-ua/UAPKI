<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What a key signs */
final class TwoPassTbs
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes',
        'digestBytes' => 'bytes?',
        'contentType' => 'string?',
        'signingTime' => 'time?',
    ];

    /**
     * @param string $bytes Data to be signed: signed attributes or CertificationRequestInfo
     * @param string|null $digestBytes Their hash
     * @param string|null $contentType CMS: content type (OID)
     * @param \DateTimeImmutable|null $signingTime CMS: signing time
     */
    public function __construct(
        public string $bytes,
        public ?string $digestBytes = null,
        public ?string $contentType = null,
        public ?\DateTimeImmutable $signingTime = null,
    ) {
    }
}
