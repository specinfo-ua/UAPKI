<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The signed document */
final class SignersDocument
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'digestAlgAndValue' => 'DigestAlgAndValue?',
    ];

    /** @param DigestAlgAndValue|null $digestAlgAndValue Hash of the signed attributes */
    public function __construct(
        public ?DigestAlgAndValue $digestAlgAndValue = null,
    ) {
    }
}
