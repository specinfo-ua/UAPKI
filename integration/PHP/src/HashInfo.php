<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A hash value with its algorithm */
final class HashInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'hashAlgo' => 'HashAlgo?',
        'hashAlgoParams' => 'bytes?',
        'hashValue' => 'bytes?',
    ];

    /**
     * @param HashAlgo|string|null $hashAlgo Hash algorithm identifier
     * @param string|null $hashAlgoParams Parameters of the hash algorithm (DER)
     * @param string|null $hashValue Hash value
     */
    public function __construct(
        public HashAlgo|string|null $hashAlgo = null,
        public ?string $hashAlgoParams = null,
        public ?string $hashValue = null,
    ) {
    }
}
