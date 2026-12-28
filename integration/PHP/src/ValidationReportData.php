<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Either the certificate chain (TrustAnchor, CertificateChain) or the data of one reason of the status */
final class ValidationReportData
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'trustAnchor' => 'string?',
        'certificateChain' => 'CertificateChainRefs?',
        'relatedValidationObject' => 'string?',
        'revocationStatusInformation' => 'RevocationStatusInformation?',
        'cryptoInformation' => 'CryptoInformation?',
        'additionalValidationReportData' => 'AdditionalValidationReportData?',
    ];

    /**
     * @param string|null $trustAnchor Identifier of the trusted root certificate
     * @param CertificateChainRefs|null $certificateChain Chain of the signing certificate
     * @param string|null $relatedValidationObject Identifier of the certificate the reason is about
     * @param RevocationStatusInformation|null $revocationStatusInformation The revocation that is the reason
     * @param CryptoInformation|null $cryptoInformation The algorithm that is the reason
     * @param AdditionalValidationReportData|null $additionalValidationReportData Other values: "mainIndication",
     *     "subIndication", "info"
     */
    public function __construct(
        public ?string $trustAnchor = null,
        public ?CertificateChainRefs $certificateChain = null,
        public ?string $relatedValidationObject = null,
        public ?RevocationStatusInformation $revocationStatusInformation = null,
        public ?CryptoInformation $cryptoInformation = null,
        public ?AdditionalValidationReportData $additionalValidationReportData = null,
    ) {
    }
}
