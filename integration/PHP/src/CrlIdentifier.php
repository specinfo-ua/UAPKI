<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Identifier of a CRL */
final class CrlIdentifier
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlIssuer' => 'string{}?',
        'crlIssuedTime' => 'time',
        'crlNumber' => 'hex?',
    ];

    /**
     * @param \DateTimeImmutable $crlIssuedTime CRL issue time
     * @param array<string, string>|null $crlIssuer Issuer of the CRL
     * @param string|null $crlNumber CRL number
     */
    public function __construct(
        public \DateTimeImmutable $crlIssuedTime,
        public ?array $crlIssuer = null,
        public ?string $crlNumber = null,
    ) {
    }
}
