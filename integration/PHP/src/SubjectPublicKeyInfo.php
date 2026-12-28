<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Public key */
final class SubjectPublicKeyInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes',
        'algorithm' => 'string',
        'parameters' => 'bytes?',
        'publicKey' => 'bytes',
    ];

    /**
     * @param string $bytes DER-encoded subjectPublicKeyInfo field
     * @param string $algorithm Public key algorithm identifier
     * @param string $publicKey Public key value
     * @param string|null $parameters Public key algorithm parameters
     */
    public function __construct(
        public string $bytes,
        public string $algorithm,
        public string $publicKey,
        public ?string $parameters = null,
    ) {
    }
}
