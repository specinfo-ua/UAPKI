<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A key of a storage */
final class Key
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string',
        'keyId2' => 'hex?',
        'mechanismId' => 'KeyAlgo',
        'parameterId' => 'KeyParameter',
        'label' => 'string?',
        'application' => 'string?',
        'certId' => 'string?',
        'presence' => 'KeyPresence?',
        'pivSlot' => 'string?',
        'signAlgo' => 'SignAlgo[]?',
        'publicKey' => 'bytes?',
        'certificate' => 'bytes?',
    ];

    /**
     * @param string $id Key identifier
     * @param KeyAlgo|string $mechanismId Key algorithm (OID)
     * @param KeyParameter|string $parameterId Curve (OID) or length of an RSA key in bits
     * @param string|null $keyId2 Key identifier keyId2 (based on Kupyna-256)
     * @param string|null $label Text label of the key
     * @param string|null $application Text label of the application
     * @param string|null $certId Certificate identifier in the certificate cache
     * @param KeyPresence|string|null $presence The confirmation the key needs before each operation: "BUTTON" - the
     *     button of the storage has to be held; "BUTTON_EACH" - a new press of the button for every operation;
     *     "CONFIRM" - a confirmation is needed, the storage does not tell how
     * @param string|null $pivSlot The PIV slot the key is in: "9A", "9C", "9D" or "9E"
     * @param list<SignAlgo|string>|null $signAlgo The algorithms the key signs with (OID)
     * @param string|null $publicKey Public key; only when it is asked for
     * @param string|null $certificate Certificate of the key, if it is in the cache (SELECT_KEY)
     */
    public function __construct(
        public string $id,
        public KeyAlgo|string $mechanismId,
        public KeyParameter|string $parameterId,
        public ?string $keyId2 = null,
        public ?string $label = null,
        public ?string $application = null,
        public ?string $certId = null,
        public KeyPresence|string|null $presence = null,
        public ?string $pivSlot = null,
        public ?array $signAlgo = null,
        public ?string $publicKey = null,
        public ?string $certificate = null,
    ) {
    }
}
