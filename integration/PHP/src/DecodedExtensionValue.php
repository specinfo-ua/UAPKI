<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Decoded value of an extension: the fields of the extension */
final class DecodedExtensionValue
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'digitalSignature' => 'bool?',
        'contentCommitment' => 'bool?',
        'keyEncipherment' => 'bool?',
        'dataEncipherment' => 'bool?',
        'keyAgreement' => 'bool?',
        'keyCertSign' => 'bool?',
        'crlSign' => 'bool?',
        'encipherOnly' => 'bool?',
        'decipherOnly' => 'bool?',
        'keyIdentifier' => 'hex?',
        'authorityCertSerialNumber' => 'hex?',
        'cA' => 'bool?',
        'pathLenConstraint' => 'int?',
        'keyPurposeId' => 'string[]?',
        'qcStatements' => 'QcStatements[]?',
        'generalNames' => 'GeneralNames[]?',
        'certificatePolicies' => 'CertificatePolicy[]?',
        'distributionPoints' => 'string[]?',
        'accessDescriptions' => 'CaInfoAccessDescriptor[]?',
        'attributes' => 'Attribute[]?',
        'DRFO' => 'string?',
        'EDRPOU' => 'string?',
        'EDDR' => 'string?',
    ];

    /**
     * @param bool|null $digitalSignature keyUsage: the bit digitalSignature
     * @param bool|null $contentCommitment keyUsage: the bit nonRepudiation (contentCommitment)
     * @param bool|null $keyEncipherment keyUsage: the bit keyEncipherment
     * @param bool|null $dataEncipherment keyUsage: the bit dataEncipherment
     * @param bool|null $keyAgreement keyUsage: the bit keyAgreement
     * @param bool|null $keyCertSign keyUsage: the bit keyCertSign
     * @param bool|null $crlSign keyUsage: the bit cRLSign
     * @param bool|null $encipherOnly keyUsage: the bit encipherOnly
     * @param bool|null $decipherOnly keyUsage: the bit decipherOnly
     * @param string|null $keyIdentifier Key identifier (subjectKeyIdentifier, authorityKeyIdentifier)
     * @param string|null $authorityCertSerialNumber Serial number of the certificate of the issuer
     *     (authorityKeyIdentifier)
     * @param bool|null $cA A CA certificate (basicConstraints)
     * @param int|null $pathLenConstraint Longest chain below the CA (basicConstraints)
     * @param list<string>|null $keyPurposeId Key purposes, OIDs (extendedKeyUsage)
     * @param list<QcStatements>|null $qcStatements Statements of a qualified certificate
     * @param list<GeneralNames>|null $generalNames Alternative names (subjectAltName, issuerAltName)
     * @param list<CertificatePolicy>|null $certificatePolicies Certificate policies
     * @param list<string>|null $distributionPoints Addresses of CRLs (cRLDistributionPoints, freshestCRL)
     * @param list<CaInfoAccessDescriptor>|null $accessDescriptions Addresses of services (authorityInfoAccess,
     *     subjectInfoAccess)
     * @param list<Attribute>|null $attributes Attributes (subjectDirectoryAttributes)
     * @param string|null $DRFO Taxpayer number of the person (subjectDirectoryAttributes)
     * @param string|null $EDRPOU Code of the organization (subjectDirectoryAttributes)
     * @param string|null $EDDR Number in the demographic register (subjectDirectoryAttributes)
     */
    public function __construct(
        public ?bool $digitalSignature = null,
        public ?bool $contentCommitment = null,
        public ?bool $keyEncipherment = null,
        public ?bool $dataEncipherment = null,
        public ?bool $keyAgreement = null,
        public ?bool $keyCertSign = null,
        public ?bool $crlSign = null,
        public ?bool $encipherOnly = null,
        public ?bool $decipherOnly = null,
        public ?string $keyIdentifier = null,
        public ?string $authorityCertSerialNumber = null,
        public ?bool $cA = null,
        public ?int $pathLenConstraint = null,
        public ?array $keyPurposeId = null,
        public ?array $qcStatements = null,
        public ?array $generalNames = null,
        public ?array $certificatePolicies = null,
        public ?array $distributionPoints = null,
        public ?array $accessDescriptions = null,
        public ?array $attributes = null,
        public ?string $DRFO = null,
        public ?string $EDRPOU = null,
        public ?string $EDDR = null,
    ) {
    }
}
