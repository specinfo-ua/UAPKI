<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What a key signs in XAdES */
final class XadesTbs
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes',
        'signatureId' => 'string',
        'signedInfo' => 'bytes',
        'digestBytes' => 'bytes',
        'digestAlgo' => 'HashAlgo',
        'signingTime' => 'time',
        'contentTimeStamp' => 'time?',
    ];

    /**
     * @param string $bytes The document with the signature that has no value yet
     * @param string $signatureId Value of the attribute Id of the signature
     * @param string $signedInfo Data to be signed: canonical ds:SignedInfo
     * @param string $digestBytes Their hash
     * @param HashAlgo|string $digestAlgo Algorithm of this hash
     * @param \DateTimeImmutable $signingTime Signing time
     * @param \DateTimeImmutable|null $contentTimeStamp Content time-stamp
     */
    public function __construct(
        public string $bytes,
        public string $signatureId,
        public string $signedInfo,
        public string $digestBytes,
        public HashAlgo|string $digestAlgo,
        public \DateTimeImmutable $signingTime,
        public ?\DateTimeImmutable $contentTimeStamp = null,
    ) {
    }
}
