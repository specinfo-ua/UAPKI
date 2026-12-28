<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Version of the library */
final class VersionInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'name' => 'string',
        'version' => 'string',
        'uapkicVersion' => 'string',
        'uapkifVersion' => 'string',
    ];

    /**
     * @param string $name Library name
     * @param string $version Library version number
     * @param string $uapkicVersion The version of the cryptographic part of the library
     * @param string $uapkifVersion Version number of the uapkif part
     */
    public function __construct(
        public string $name,
        public string $version,
        public string $uapkicVersion,
        public string $uapkifVersion,
    ) {
    }
}
