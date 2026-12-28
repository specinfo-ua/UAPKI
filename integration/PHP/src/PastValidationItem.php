<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The past validation of a signature or a time-stamp (ETSI EN 319 102-1, 5.6.2.4) */
final class PastValidationItem
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string?',
        'status' => 'string',
        'reason' => 'string?',
        'controlTimeReason' => 'string?',
        'controlTime' => 'time?',
        'poe' => 'ProofOfExistence?',
    ];

    /**
     * @param string $status "PASSED" or "NO_POE"
     * @param string|null $id Identifier of the time-stamp; absent for the signature
     * @param string|null $reason Why it did not pass
     * @param string|null $controlTimeReason Why the control time is not the current time
     * @param \DateTimeImmutable|null $controlTime Control time
     * @param ProofOfExistence|null $poe Proof of existence of the object
     */
    public function __construct(
        public string $status,
        public ?string $id = null,
        public ?string $reason = null,
        public ?string $controlTimeReason = null,
        public ?\DateTimeImmutable $controlTime = null,
        public ?ProofOfExistence $poe = null,
    ) {
    }
}
