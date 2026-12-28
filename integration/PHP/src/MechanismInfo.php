<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A mechanism of a storage: the key algorithm with its parameters and signature algorithms */
final class MechanismInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'KeyAlgo',
        'name' => 'string',
        'keyParam' => 'KeyParameter[]?',
        'signAlgo' => 'SignAlgo[]?',
        'keyAlgo' => 'KeyAlgo[]?',
        'dhKdf' => 'string[]?',
    ];

    /**
     * @param KeyAlgo|string $id The key algorithm or, in a key wrap mechanism, the wrap algorithm (OID)
     * @param string $name Name of the mechanism
     * @param list<KeyParameter|string>|null $keyParam The curves or the lengths of RSA keys
     * @param list<SignAlgo|string>|null $signAlgo Signature algorithms of such a key
     * @param list<KeyAlgo|string>|null $keyAlgo A key wrap mechanism: the algorithms of the keys it is used with
     * @param list<string>|null $dhKdf A key wrap mechanism: the key derivation functions it is used with (OID)
     */
    public function __construct(
        public KeyAlgo|string $id,
        public string $name,
        public ?array $keyParam = null,
        public ?array $signAlgo = null,
        public ?array $keyAlgo = null,
        public ?array $dhKdf = null,
    ) {
    }
}
