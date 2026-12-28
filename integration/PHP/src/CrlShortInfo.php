<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A CRL used for the status of a certificate */
final class CrlShortInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'url' => 'string?',
        'crlId' => 'string',
        'statusSignature' => 'VerifyStatus',
    ];

    /**
     * @param string $crlId CRL identifier in the CRL cache
     * @param VerifyStatus|string $statusSignature Status of the CRL's electronic signature: "VALID", "INVALID",
     *     "FAILED"
     * @param string|null $url CRL storage URL
     */
    public function __construct(
        public string $crlId,
        public VerifyStatus|string $statusSignature,
        public ?string $url = null,
    ) {
    }
}
