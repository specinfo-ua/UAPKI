<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A RAW signature */
final class RawSignParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signatureFormat' => 'SignatureFormat?',
        'signAlgo' => 'SignAlgo',
        'digestAlgo' => 'HashAlgo?',
    ];

    /**
     * @param SignAlgo|string $signAlgo Signature algorithm
     * @param SignatureFormat|string|null $signatureFormat RAW
     * @param HashAlgo|string|null $digestAlgo RSASSA-PSS: hash algorithm
     */
    public function __construct(
        public SignAlgo|string $signAlgo,
        public SignatureFormat|string|null $signatureFormat = null,
        public HashAlgo|string|null $digestAlgo = null,
    ) {
    }
}
