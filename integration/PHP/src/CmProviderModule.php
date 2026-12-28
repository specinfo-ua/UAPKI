<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A PKCS #11 module of the provider PKCS11 */
final class CmProviderModule
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'name' => 'string',
        'loaded' => 'bool',
        'description' => 'string?',
        'manufacturer' => 'string?',
        'libVersion' => 'string?',
        'cryptokiVersion' => 'string?',
    ];

    /**
     * @param string $name Name of the module from the configuration
     * @param bool $loaded The module is loaded
     * @param string|null $description Short description of the provider
     * @param string|null $manufacturer Name of the provider manufacturer
     * @param string|null $libVersion Provider library version in the major.minor.build format
     * @param string|null $cryptokiVersion Version of PKCS #11 of the module
     */
    public function __construct(
        public string $name,
        public bool $loaded,
        public ?string $description = null,
        public ?string $manufacturer = null,
        public ?string $libVersion = null,
        public ?string $cryptokiVersion = null,
    ) {
    }
}
