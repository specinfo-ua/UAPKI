<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Public key: bytes or algorithm, parameters and publicKey */
final class CsrPublicKey
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'algorithm' => 'string?',
        'parameters' => 'bytes?',
        'publicKey' => 'bytes?',
    ];

    /**
     * @param string|null $bytes SubjectPublicKeyInfo (DER)
     * @param string|null $algorithm Algorithm (OID)
     * @param string|null $parameters Parameters (DER)
     * @param string|null $publicKey The key
     */
    public function __construct(
        public ?string $bytes = null,
        public ?string $algorithm = null,
        public ?string $parameters = null,
        public ?string $publicKey = null,
    ) {
    }
}
