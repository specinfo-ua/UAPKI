<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An element of GeneralNames: one of the fields */
final class GeneralNames
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'dns' => 'string?',
        'email' => 'string?',
        'uri' => 'string?',
        'otherName' => 'OtherName?',
        'bytes' => 'bytes?',
    ];

    /**
     * @param string|null $dns dNSName
     * @param string|null $email rfc822Name
     * @param string|null $uri uniformResourceIdentifier
     * @param OtherName|null $otherName otherName
     * @param string|null $bytes A name of another kind (DER)
     */
    public function __construct(
        public ?string $dns = null,
        public ?string $email = null,
        public ?string $uri = null,
        public ?OtherName $otherName = null,
        public ?string $bytes = null,
    ) {
    }
}
