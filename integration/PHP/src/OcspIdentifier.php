<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Identifier of an OCSP response */
final class OcspIdentifier
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'responderId' => 'hex|string{}',
        'producedAt' => 'time',
    ];

    /**
     * @param string|array<string, string> $responderId Responder: the SHA-1 hash of its key or its name
     * @param \DateTimeImmutable $producedAt OCSP response creation time
     */
    public function __construct(
        public string|array $responderId,
        public \DateTimeImmutable $producedAt,
    ) {
    }
}
