<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A cryptographic constraint */
final class CryptoAlgorithm
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'algorithm' => 'string',
        'keySizeBelow' => 'int?',
        'reliableUntil' => 'string',
    ];

    /**
     * @param string $algorithm Name of a hash or key algorithm, e.g. "SHA1", "RSA"
     * @param string $reliableUntil Date YYYY-MM-DD; an empty string - no limit
     * @param int|null $keySizeBelow The constraint is for shorter keys (bits); absent for a key algorithm - for all
     *     its keys
     */
    public function __construct(
        public string $algorithm,
        public string $reliableUntil,
        public ?int $keySizeBelow = null,
    ) {
    }
}
