<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A PKCS #11 library */
final class Pkcs11Module
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'name' => 'string',
        'ekuDevice' => 'bool?',
        'pka' => 'bool?',
    ];

    /**
     * @param string $name File name of the library or the full path
     * @param bool|null $ekuDevice Certificate requests have the key purpose of a key in a device
     * @param bool|null $pka Certificate requests have the attestation of the key
     */
    public function __construct(
        public string $name,
        public ?bool $ekuDevice = null,
        public ?bool $pka = null,
    ) {
    }
}
