<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Report on one signature (ETSI TS 119 102-2) */
final class SignatureValidationReport
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signerInfoIndex' => 'int',
        'reportError' => 'string?',
        'signatureIdentifier' => 'SignatureIdentifier?',
        'signatureValidationStatus' => 'ValidationStatus',
        'signatureValidationProcess' => 'SignatureValidationProcess?',
        'validationTimeInfo' => 'ValidationTimeInfo?',
        'pastValidation' => 'PastValidation?',
        'signersDocument' => 'SignersDocument?',
        'signerInformation' => 'SignerInformation?',
        'signatureQuality' => 'SignatureQuality?',
        'validationConstraintsEvaluationReport' => 'ValidationConstraintsEvaluationReport?',
        'signatureFormat' => 'SignatureFormat',
        'signAlgo' => 'SignAlgo',
        'signingTime' => 'time?',
        'timeStamps' => 'string[]?',
        'certificates' => 'CertChainInfo[]?',
        'expectedCerts' => 'ExpectedCertInfo[]?',
        'expectedCrls' => 'ExpectedCrlInfo[]?',
        'references' => 'XadesReference[]?',
        'warnings' => 'string[]?',
        'signedAttributes' => 'AttributeInfo[]?',
        'unsignedAttributes' => 'AttributeInfo[]?',
    ];

    /**
     * @param int $signerInfoIndex Index of the signer (the first one is 0)
     * @param ValidationStatus $signatureValidationStatus Indication for the signature
     * @param SignatureFormat|string $signatureFormat Signature format
     * @param SignAlgo|string $signAlgo Signature algorithm identifier
     * @param string|null $reportError The report on this signature is not complete: the error
     * @param SignatureIdentifier|null $signatureIdentifier Identification of the signature
     * @param SignatureValidationProcess|null $signatureValidationProcess Validation process
     * @param ValidationTimeInfo|null $validationTimeInfo The validation time and the best signature time
     * @param PastValidation|null $pastValidation Past validation, if it was needed
     * @param SignersDocument|null $signersDocument Hash of the signed document
     * @param SignerInformation|null $signerInformation The signer
     * @param SignatureQuality|null $signatureQuality Quality of the signature
     * @param ValidationConstraintsEvaluationReport|null $validationConstraintsEvaluationReport The validation policy
     *     and the result of every constraint
     * @param \DateTimeImmutable|null $signingTime Local signing time
     * @param list<string>|null $timeStamps Time-stamps of the signature: identifiers in signatureValidationObjects
     * @param list<CertChainInfo>|null $certificates The certificates used, with the data on their status
     * @param list<ExpectedCertInfo>|null $expectedCerts The certificates missing for the validation
     * @param list<ExpectedCrlInfo>|null $expectedCrls The CRLs missing for the validation
     * @param list<XadesReference>|null $references XAdES: what is signed
     * @param list<string>|null $warnings Warnings about the verification result, the same as of the other validation
     *     types
     * @param list<AttributeInfo>|null $signedAttributes Signed attributes
     * @param list<AttributeInfo>|null $unsignedAttributes Unsigned attributes
     */
    public function __construct(
        public int $signerInfoIndex,
        public ValidationStatus $signatureValidationStatus,
        public SignatureFormat|string $signatureFormat,
        public SignAlgo|string $signAlgo,
        public ?string $reportError = null,
        public ?SignatureIdentifier $signatureIdentifier = null,
        public ?SignatureValidationProcess $signatureValidationProcess = null,
        public ?ValidationTimeInfo $validationTimeInfo = null,
        public ?PastValidation $pastValidation = null,
        public ?SignersDocument $signersDocument = null,
        public ?SignerInformation $signerInformation = null,
        public ?SignatureQuality $signatureQuality = null,
        public ?ValidationConstraintsEvaluationReport $validationConstraintsEvaluationReport = null,
        public ?\DateTimeImmutable $signingTime = null,
        public ?array $timeStamps = null,
        public ?array $certificates = null,
        public ?array $expectedCerts = null,
        public ?array $expectedCrls = null,
        public ?array $references = null,
        public ?array $warnings = null,
        public ?array $signedAttributes = null,
        public ?array $unsignedAttributes = null,
    ) {
    }
}
