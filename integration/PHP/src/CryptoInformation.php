<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A cryptographic algorithm that is not reliable any more (ETSI TS 119 102-2, 4.3.12.7) */
final class CryptoInformation
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'validationObjectId' => 'string?',
        'algorithm' => 'string',
        'keySize' => 'int?',
        'secureAlgorithm' => 'bool',
        'notAfter' => 'time',
    ];

    /**
     * @param string $algorithm URI of the algorithm (ETSI TS 119 312)
     * @param bool $secureAlgorithm The algorithm is reliable: false
     * @param \DateTimeImmutable $notAfter The algorithm was considered reliable up to this time
     * @param string|null $validationObjectId The certificate the algorithm is of; absent - the signature itself
     * @param int|null $keySize Size of the key, bits
     */
    public function __construct(
        public string $algorithm,
        public bool $secureAlgorithm,
        public \DateTimeImmutable $notAfter,
        public ?string $validationObjectId = null,
        public ?int $keySize = null,
    ) {
    }
}
