<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Validity period of a certificate */
final class Validity
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'notBefore' => 'time',
        'notAfter' => 'time',
    ];

    /**
     * @param \DateTimeImmutable $notBefore Date from which the certificate becomes valid
     * @param \DateTimeImmutable $notAfter Date from which the certificate ceases to be valid
     */
    public function __construct(
        public \DateTimeImmutable $notBefore,
        public \DateTimeImmutable $notAfter,
    ) {
    }
}
