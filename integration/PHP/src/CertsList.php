<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A part of the list of the certificates */
final class CertsList
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'certIds' => 'string[]',
        'certInfos' => 'CertificateShortInfo[]?',
        'count' => 'int',
        'offset' => 'int',
        'pageSize' => 'int',
    ];

    /**
     * @param list<string> $certIds Certificate identifiers
     * @param int $count How many certificates match the request
     * @param int $offset Index of the first certificate
     * @param int $pageSize Maximum number of certificates
     * @param list<CertificateShortInfo>|null $certInfos Information about the certificates, if it is asked for
     */
    public function __construct(
        public array $certIds,
        public int $count,
        public int $offset,
        public int $pageSize,
        public ?array $certInfos = null,
    ) {
    }
}
