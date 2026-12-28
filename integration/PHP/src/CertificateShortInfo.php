<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate of the cache or of a storage, in short */
final class CertificateShortInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'certId' => 'string',
        'serialNumber' => 'hex',
        'issuer' => 'string{}',
        'subject' => 'string{}',
        'validity' => 'Validity',
        'subjectKeyIdentifier' => 'hex',
        'authorityKeyIdentifier' => 'hex',
        'keyUsage' => 'KeyUsage',
        'extendedKeyUsage' => 'string[]',
        'isCa' => 'bool?',
        'isTsp' => 'bool?',
        'isOcsp' => 'bool?',
        'isCmp' => 'bool?',
        'extKeyUsage' => 'string[]?',
        'statusByCRL' => 'CertStatusInfo?',
        'statusByOCSP' => 'CertStatusInfo?',
        'keyAlgo' => 'KeyAlgo',
    ];

    /**
     * @param string $certId Certificate identifier
     * @param string $serialNumber Unique certificate number in the CA
     * @param array<string, string> $issuer Description of the certificate issuer
     * @param array<string, string> $subject Description of the certificate owner
     * @param Validity $validity Certificate validity period
     * @param string $subjectKeyIdentifier Key identifier of the certificate owner
     * @param string $authorityKeyIdentifier Key identifier of the certificate issuer
     * @param KeyUsage $keyUsage Key usage
     * @param list<string> $extendedKeyUsage Extended key usage identifiers
     * @param KeyAlgo|string $keyAlgo Key algorithm identifier
     * @param bool|null $isCa A certificate of a CA
     * @param bool|null $isTsp A certificate of a TSP-service
     * @param bool|null $isOcsp A certificate of an OCSP-service
     * @param bool|null $isCmp A certificate of a CMP-service
     * @param list<string>|null $extKeyUsage The same as extendedKeyUsage: the old name
     * @param CertStatusInfo|null $statusByCRL Known certificate status by CRL
     * @param CertStatusInfo|null $statusByOCSP Known certificate status by OCSP
     */
    public function __construct(
        public string $certId,
        public string $serialNumber,
        public array $issuer,
        public array $subject,
        public Validity $validity,
        public string $subjectKeyIdentifier,
        public string $authorityKeyIdentifier,
        public KeyUsage $keyUsage,
        public array $extendedKeyUsage,
        public KeyAlgo|string $keyAlgo,
        public ?bool $isCa = null,
        public ?bool $isTsp = null,
        public ?bool $isOcsp = null,
        public ?bool $isCmp = null,
        public ?array $extKeyUsage = null,
        public ?CertStatusInfo $statusByCRL = null,
        public ?CertStatusInfo $statusByOCSP = null,
    ) {
    }
}
