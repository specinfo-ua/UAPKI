<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate with its decoded fields */
final class Certificate
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'bytes' => 'bytes?',
        'version' => 'int',
        'serialNumber' => 'hex',
        'issuer' => 'string{}',
        'validity' => 'Validity',
        'subject' => 'string{}',
        'subjectPublicKeyInfo' => 'SubjectPublicKeyInfo',
        'signatureInfo' => 'SignatureInfo',
        'selfSigned' => 'bool',
        'trusted' => 'bool',
        'trustListSigner' => 'bool',
        'trustServices' => 'TrustService[]?',
        'isCa' => 'bool',
        'isTsp' => 'bool',
        'isOcsp' => 'bool',
        'isCmp' => 'bool',
        'extensions' => 'Extension[]',
    ];

    /**
     * @param int $version Certificate version
     * @param string $serialNumber Unique number of the certificate in the CA
     * @param array<string, string> $issuer Description of the certificate issuer
     * @param Validity $validity Certificate validity period
     * @param array<string, string> $subject Description of the certificate subject
     * @param SubjectPublicKeyInfo $subjectPublicKeyInfo Public key of the certificate subject
     * @param SignatureInfo $signatureInfo Electronic signature of the certificate
     * @param bool $selfSigned The certificate is self-signed
     * @param bool $trusted Trusted: given at initialization or a certificate of a provided service of a trusted list
     * @param bool $trustListSigner The certificate verifies the signature of trusted lists (INIT,
     *     trustListCache.trustListSignerCerts)
     * @param bool $isCa A certificate of a CA
     * @param bool $isTsp A certificate of a TSP-service
     * @param bool $isOcsp A certificate of an OCSP-service
     * @param bool $isCmp A certificate of a CMP-service
     * @param list<Extension> $extensions Extensions
     * @param string|null $bytes The certificate (DER)
     * @param list<TrustService>|null $trustServices The services of trusted lists this certificate is the certificate
     *     of
     */
    public function __construct(
        public int $version,
        public string $serialNumber,
        public array $issuer,
        public Validity $validity,
        public array $subject,
        public SubjectPublicKeyInfo $subjectPublicKeyInfo,
        public SignatureInfo $signatureInfo,
        public bool $selfSigned,
        public bool $trusted,
        public bool $trustListSigner,
        public bool $isCa,
        public bool $isTsp,
        public bool $isOcsp,
        public bool $isCmp,
        public array $extensions,
        public ?string $bytes = null,
        public ?array $trustServices = null,
    ) {
    }
}
