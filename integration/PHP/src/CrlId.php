<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A reference to a CRL */
final class CrlId
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlHash' => 'HashInfo?',
        'crlIdentifier' => 'CrlIdentifier?',
    ];

    /**
     * @param HashInfo|null $crlHash Information about the CRL hash
     * @param CrlIdentifier|null $crlIdentifier CRL identifier
     */
    public function __construct(
        public ?HashInfo $crlHash = null,
        public ?CrlIdentifier $crlIdentifier = null,
    ) {
    }
}
