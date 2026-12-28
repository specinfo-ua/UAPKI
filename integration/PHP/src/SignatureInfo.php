<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A signature with its algorithm */
final class SignatureInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'algorithm' => 'string',
        'parameters' => 'bytes?',
        'signature' => 'bytes',
    ];

    /**
     * @param string $algorithm Signature algorithm identifier
     * @param string $signature Signature value
     * @param string|null $parameters Signature algorithm parameters
     */
    public function __construct(
        public string $algorithm,
        public string $signature,
        public ?string $parameters = null,
    ) {
    }
}
