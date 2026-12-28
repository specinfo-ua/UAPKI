<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of hashing */
final class DigestInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'hashAlgo' => 'HashAlgo',
        'signAlgo' => 'SignAlgo?',
        'bytes' => 'bytes',
        'messageRepresentative' => 'bool',
    ];

    /**
     * @param HashAlgo|string $hashAlgo Hashing algorithm that was used
     * @param string $bytes The hash or the message representative
     * @param bool $messageRepresentative bytes is the message representative, not a hash
     * @param SignAlgo|string|null $signAlgo Signature algorithm from the request, if it signs a message representative
     */
    public function __construct(
        public HashAlgo|string $hashAlgo,
        public string $bytes,
        public bool $messageRepresentative,
        public SignAlgo|string|null $signAlgo = null,
    ) {
    }
}
