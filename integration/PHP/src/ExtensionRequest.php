<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Extensions requested for a certificate */
final class ExtensionRequest
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'extendedKeyUsage' => 'string[]?',
        'subjectKeyIdentifier' => 'hex?',
        'pkaBytes' => 'bytes?',
        'extensions' => 'Extension[]?',
    ];

    /**
     * @param list<string>|null $extendedKeyUsage Key purposes (OID)
     * @param string|null $subjectKeyIdentifier Key identifier
     * @param string|null $pkaBytes The attestation of the key (DER)
     * @param list<Extension>|null $extensions Extensions
     */
    public function __construct(
        public ?array $extendedKeyUsage = null,
        public ?string $subjectKeyIdentifier = null,
        public ?string $pkaBytes = null,
        public ?array $extensions = null,
    ) {
    }
}
