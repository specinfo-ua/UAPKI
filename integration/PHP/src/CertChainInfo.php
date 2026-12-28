<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A certificate of the chain and the result of its validation */
final class CertChainInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'subjectCertId' => 'string',
        'CN' => 'string',
        'entity' => 'string',
        'source' => 'string',
        'validity' => 'Validity',
        'expired' => 'bool',
        'selfSigned' => 'bool',
        'trusted' => 'bool',
        'issuerCertId' => 'string',
        'statusSignature' => 'VerifyStatus',
        'statusValidation' => 'string',
        'validateByCRL' => 'ChainCrlInfo?',
        'validateByOCSP' => 'ChainOcspInfo?',
    ];

    /**
     * @param string $subjectCertId Certificate identifier
     * @param string $CN Name of the certificate owner (commonName)
     * @param string $entity Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT"
     * @param string $source Source: "UNDEFINED", "SIGNATURE", "STORE"
     * @param Validity $validity Certificate validity period
     * @param bool $expired The certificate has expired
     * @param bool $selfSigned The certificate is self-signed
     * @param bool $trusted The certificate is trusted
     * @param string $issuerCertId Identifier of the issuer certificate
     * @param VerifyStatus|string $statusSignature Certificate electronic signature status: "UNDEFINED",
     *     "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE", "VALID"
     * @param string $statusValidation Certificate validation status: "UNDEFINED", "NONE", "VALID", "INVALID",
     *     "EXPIRED"
     * @param ChainCrlInfo|null $validateByCRL Status by CRL, if it was used
     * @param ChainOcspInfo|null $validateByOCSP Status by OCSP, if it was used
     */
    public function __construct(
        public string $subjectCertId,
        public string $CN,
        public string $entity,
        public string $source,
        public Validity $validity,
        public bool $expired,
        public bool $selfSigned,
        public bool $trusted,
        public string $issuerCertId,
        public VerifyStatus|string $statusSignature,
        public string $statusValidation,
        public ?ChainCrlInfo $validateByCRL = null,
        public ?ChainOcspInfo $validateByOCSP = null,
    ) {
    }
}
