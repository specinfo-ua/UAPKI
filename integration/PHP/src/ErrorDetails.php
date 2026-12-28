<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** What the library tells of an error besides its code */
final class ErrorDetails
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'expectedCerts' => 'ExpectedCertInfo[]?',
        'expectedCrls' => 'ExpectedCrlInfo[]?',
        'detail' => 'string?',
        'xmlError' => 'string?',
        'xmlErrorOffset' => 'int?',
    ];

    /**
     * @param list<ExpectedCertInfo>|null $expectedCerts The certificates that are missing
     * @param list<ExpectedCrlInfo>|null $expectedCrls The CRLs that are missing
     * @param string|null $detail ADD_TRUST_LIST: why the list is not accepted
     * @param string|null $xmlError ADD_TRUST_LIST: the error of parsing the XML
     * @param int|null $xmlErrorOffset ADD_TRUST_LIST: at what octet it is found
     */
    public function __construct(
        public ?array $expectedCerts = null,
        public ?array $expectedCrls = null,
        public ?string $detail = null,
        public ?string $xmlError = null,
        public ?int $xmlErrorOffset = null,
    ) {
    }
}
