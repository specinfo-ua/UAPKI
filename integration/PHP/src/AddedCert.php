<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Result of adding one certificate */
final class AddedCert
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'errorCode' => 'int',
        'certId' => 'string?',
        'isUnique' => 'bool',
    ];

    /**
     * @param int $errorCode 0 - added; otherwise the certificate is not added and there is no certId
     * @param bool $isUnique The certificate was not there before
     * @param string|null $certId Identifier in the certificate cache
     */
    public function __construct(
        public int $errorCode,
        public bool $isUnique,
        public ?string $certId = null,
    ) {
    }
}
