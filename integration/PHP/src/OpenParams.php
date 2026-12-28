<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Additional parameters of a storage */
final class OpenParams
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'createPfx' => 'PfxParams?',
        'bytes' => 'bytes?',
        'deviceType' => 'string?',
    ];

    /**
     * @param PfxParams|null $createPfx PKCS12, mode CREATE: how the file is encrypted
     * @param string|null $bytes PKCS12: content of the file for the storage "file://memory" (mode RO)
     * @param string|null $deviceType Type of the device; depends on the provider
     */
    public function __construct(
        public ?PfxParams $createPfx = null,
        public ?string $bytes = null,
        public ?string $deviceType = null,
    ) {
    }
}
