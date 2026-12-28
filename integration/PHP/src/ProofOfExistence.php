<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A proof of existence */
final class ProofOfExistence
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'poeTime' => 'time',
        'typeOfProof' => 'string?',
        'poeObject' => 'string?',
    ];

    /**
     * @param \DateTimeImmutable $poeTime The object existed at this time
     * @param string|null $typeOfProof How it is proven (URI of ETSI TS 119 102-2)
     * @param string|null $poeObject The identifier of the time-stamp that proves the time
     */
    public function __construct(
        public \DateTimeImmutable $poeTime,
        public ?string $typeOfProof = null,
        public ?string $poeObject = null,
    ) {
    }
}
