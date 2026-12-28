<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A storage provider */
final class CmProviderParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'lib' => 'string',
        'config' => 'CmProviderConfig?',
    ];

    /**
     * @param string $lib "cm-pkcs12" (files) or "cm-pkcs11" (devices), both built in, or the name of a library of a
     *     provider
     * @param CmProviderConfig|null $config Parameters of the provider
     */
    public function __construct(
        public string $lib,
        public ?CmProviderConfig $config = null,
    ) {
    }
}
