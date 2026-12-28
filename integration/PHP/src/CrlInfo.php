<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate revocation list */
final class CrlInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'crlId' => 'string?',
        'issuer' => 'string{}',
        'thisUpdate' => 'time',
        'nextUpdate' => 'time',
        'countRevokedCerts' => 'int',
        'authorityKeyId' => 'hex',
        'crlNumber' => 'hex?',
        'deltaCrlIndicator' => 'hex?',
        'revokedCerts' => 'RevokedCertInfo[]?',
        'distributionPoints' => 'string[]?',
        'freshestCRL' => 'string[]?',
    ];

    /**
     * @param array<string, string> $issuer Issuer description
     * @param \DateTimeImmutable $thisUpdate Creation time of the current CRL
     * @param \DateTimeImmutable $nextUpdate Creation time of the next CRL
     * @param int $countRevokedCerts Number of revoked certificates
     * @param string $authorityKeyId CA key identifier
     * @param string|null $crlId CRL identifier, if it is asked by it or is in the cache
     * @param string|null $crlNumber CRL issue sequence number
     * @param string|null $deltaCrlIndicator Number of the full CRL issue
     * @param list<RevokedCertInfo>|null $revokedCerts Revoked certificates
     * @param list<string>|null $distributionPoints The addresses of the full CRL
     * @param list<string>|null $freshestCRL Delta CRL storage URLs
     */
    public function __construct(
        public array $issuer,
        public \DateTimeImmutable $thisUpdate,
        public \DateTimeImmutable $nextUpdate,
        public int $countRevokedCerts,
        public string $authorityKeyId,
        public ?string $crlId = null,
        public ?string $crlNumber = null,
        public ?string $deltaCrlIndicator = null,
        public ?array $revokedCerts = null,
        public ?array $distributionPoints = null,
        public ?array $freshestCRL = null,
    ) {
    }
}
