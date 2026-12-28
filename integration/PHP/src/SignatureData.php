<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A signature and the result of its validation */
final class SignatureData
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signerCertId' => 'string',
        'signatureFormat' => 'SignatureFormat',
        'status' => 'SignatureStatus',
        'validSignatures' => 'bool',
        'validDigests' => 'bool',
        'bestSignatureTime' => 'time',
        'signAlgo' => 'SignAlgo',
        'digestAlgo' => 'HashAlgo',
        'statusSignature' => 'VerifyStatus',
        'statusMessageDigest' => 'VerifyStatus',
        'signingTime' => 'time?',
        'signaturePolicy' => 'SignaturePolicy?',
        'statusEssCert' => 'VerifyStatus',
        'contentTS' => 'TimeStampInfo?',
        'contentTimeStamps' => 'TimeStampInfo[]?',
        'signatureTS' => 'TimeStampInfo?',
        'signatureTimeStamps' => 'TimeStampInfo[]?',
        'archiveTS' => 'TimeStampInfo?',
        'archiveTimeStamps' => 'TimeStampInfo[]?',
        'statusCertificateRefs' => 'VerifyStatus?',
        'certificateRefs' => 'CertRefInfo[]?',
        'certValues' => 'string[]?',
        'revocationRefs' => 'RevocationRefInfo[]?',
        'signedAttributes' => 'AttributeInfo[]?',
        'unsignedAttributes' => 'AttributeInfo[]?',
        'references' => 'XadesReference[]?',
        'certificateChain' => 'CertChainInfo[]?',
        'expectedCerts' => 'ExpectedCertInfo[]?',
        'expectedCrls' => 'ExpectedCrlInfo[]?',
        'warnings' => 'string[]?',
        'reportError' => 'string?',
    ];

    /**
     * @param string $signerCertId Identifier of the signer's certificate
     * @param SignatureFormat|string $signatureFormat Signature format
     * @param SignatureStatus|string $status Signed data status: "UNDEFINED", "INDETERMINATE", "TOTAL-FAILED",
     *     "TOTAL-VALID"
     * @param bool $validSignatures All cryptographic signatures related to the signature format structure are valid
     * @param bool $validDigests All hashes related to the signature format structure are valid
     * @param \DateTimeImmutable $bestSignatureTime Best signature time
     * @param SignAlgo|string $signAlgo Signature algorithm identifier
     * @param HashAlgo|string $digestAlgo Data hash algorithm identifier
     * @param VerifyStatus|string $statusSignature Electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED",
     *     "INVALID", "VALID WITHOUT KEYUSAGE", "VALID"
     * @param VerifyStatus|string $statusMessageDigest Data digest status: "UNDEFINED", "INDETERMINATE", "FAILED",
     *     "INVALID", "VALID"
     * @param VerifyStatus|string $statusEssCert Status of the signer certificate identification (optional):
     *     "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
     * @param \DateTimeImmutable|null $signingTime Local signing time
     * @param SignaturePolicy|null $signaturePolicy Signature policy
     * @param TimeStampInfo|null $contentTS Content timestamp (of several valid ones - the latest)
     * @param list<TimeStampInfo>|null $contentTimeStamps All the content time-stamps, if there is more than one
     * @param TimeStampInfo|null $signatureTS Signature timestamp (of several valid ones - the earliest)
     * @param list<TimeStampInfo>|null $signatureTimeStamps All the signature time-stamps, if there is more than one
     * @param TimeStampInfo|null $archiveTS Archive timestamp (the first)
     * @param list<TimeStampInfo>|null $archiveTimeStamps All the archive time-stamps, if there is more than one;
     *     archiveTS is the first
     * @param VerifyStatus|string|null $statusCertificateRefs Status of the references to all certificates in the
     *     certificateRefs attribute (present in the signature formats "CAdES-C", "CAdES-XL" and "CAdES-A"):
     *     "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
     * @param list<CertRefInfo>|null $certificateRefs References to all certificates in the certificateRefs attribute
     * @param list<string>|null $certValues Identifiers of certificates present in the certValues attribute (present in
     *     the signature formats "CAdES-XL" and "CAdES-A")
     * @param list<RevocationRefInfo>|null $revocationRefs References to all revocation elements in the revocationRefs
     *     attribute (present in the signature formats "CAdES-C", "CAdES-XL" and "CAdES-A")
     * @param list<AttributeInfo>|null $signedAttributes Attributes stored in the signedAttributes field
     * @param list<AttributeInfo>|null $unsignedAttributes Attributes stored in the unsignedAttributes field
     * @param list<XadesReference>|null $references XAdES: what is signed
     * @param list<CertChainInfo>|null $certificateChain Certificate chain validation results
     * @param list<ExpectedCertInfo>|null $expectedCerts Information about a certificate required for signature
     *     validation
     * @param list<ExpectedCrlInfo>|null $expectedCrls Information about a CRL file required for signature validation
     * @param list<string>|null $warnings Warnings about the verification result
     * @param string|null $reportError The report on this signature is not complete: the error
     */
    public function __construct(
        public string $signerCertId,
        public SignatureFormat|string $signatureFormat,
        public SignatureStatus|string $status,
        public bool $validSignatures,
        public bool $validDigests,
        public \DateTimeImmutable $bestSignatureTime,
        public SignAlgo|string $signAlgo,
        public HashAlgo|string $digestAlgo,
        public VerifyStatus|string $statusSignature,
        public VerifyStatus|string $statusMessageDigest,
        public VerifyStatus|string $statusEssCert,
        public ?\DateTimeImmutable $signingTime = null,
        public ?SignaturePolicy $signaturePolicy = null,
        public ?TimeStampInfo $contentTS = null,
        public ?array $contentTimeStamps = null,
        public ?TimeStampInfo $signatureTS = null,
        public ?array $signatureTimeStamps = null,
        public ?TimeStampInfo $archiveTS = null,
        public ?array $archiveTimeStamps = null,
        public VerifyStatus|string|null $statusCertificateRefs = null,
        public ?array $certificateRefs = null,
        public ?array $certValues = null,
        public ?array $revocationRefs = null,
        public ?array $signedAttributes = null,
        public ?array $unsignedAttributes = null,
        public ?array $references = null,
        public ?array $certificateChain = null,
        public ?array $expectedCerts = null,
        public ?array $expectedCrls = null,
        public ?array $warnings = null,
        public ?string $reportError = null,
    ) {
    }
}
