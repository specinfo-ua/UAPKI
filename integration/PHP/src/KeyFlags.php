<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Purpose of a key */
final class KeyFlags
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'keyAgreement' => 'bool?',
    ];

    /** @param bool|null $keyAgreement The key is for key agreement and decryption; false by default */
    public function __construct(
        public ?bool $keyAgreement = null,
    ) {
    }
}
