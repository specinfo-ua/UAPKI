<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A storage provider */
final class CmProvider
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'id' => 'string',
        'apiVersion' => 'string',
        'libVersion' => 'string',
        'description' => 'string',
        'manufacturer' => 'string',
        'supportListStorages' => 'bool',
        'flags' => 'int?',
        'modules' => 'CmProviderModule[]?',
    ];

    /**
     * @param string $id Provider identifier. A unique value, for example: "PKCS12", "TOKEN"
     * @param string $apiVersion Provider API version in the major.minor.build format
     * @param string $libVersion Provider library version in the major.minor.build format
     * @param string $description Short description of the provider
     * @param string $manufacturer Name of the provider manufacturer
     * @param bool $supportListStorages Support of the "STORAGES" method
     * @param int|null $flags Provider capability flags
     * @param list<CmProviderModule>|null $modules The libraries the provider works through
     */
    public function __construct(
        public string $id,
        public string $apiVersion,
        public string $libVersion,
        public string $description,
        public string $manufacturer,
        public bool $supportListStorages,
        public ?int $flags = null,
        public ?array $modules = null,
    ) {
    }
}
