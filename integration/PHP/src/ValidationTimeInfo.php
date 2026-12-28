<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Validation time and best signature time */
final class ValidationTimeInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'validationTime' => 'time',
        'bestSignatureTime' => 'ProofOfExistence?',
    ];

    /**
     * @param \DateTimeImmutable $validationTime The validation time
     * @param ProofOfExistence|null $bestSignatureTime Best signature time
     */
    public function __construct(
        public \DateTimeImmutable $validationTime,
        public ?ProofOfExistence $bestSignatureTime = null,
    ) {
    }
}
