<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Parameters of a storage provider */
final class CmProviderConfig
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'createPfx' => 'PfxParams?',
        'modules' => 'Pkcs11Module[]?',
        'subjectKeyId' => 'bool?',
    ];

    /**
     * @param PfxParams|null $createPfx PKCS12: how new files are encrypted
     * @param list<Pkcs11Module>|null $modules PKCS11: the libraries
     * @param bool|null $subjectKeyId PKCS11: add the extension subjectKeyIdentifier to the certificate requests of a
     *     token
     */
    public function __construct(
        public ?PfxParams $createPfx = null,
        public ?array $modules = null,
        public ?bool $subjectKeyId = null,
    ) {
    }
}
