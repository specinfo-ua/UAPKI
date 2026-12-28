<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Validation policy of FULL-ETSI: a policy of the library with changes */
final class ValidationPolicy
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'basedOn' => 'ValidationPolicyName?',
        'revocationFreshness' => 'int?',
        'tsaExtendedKeyUsage' => 'string?',
        'tsaTrust' => 'string?',
        'pastValidation' => 'string?',
        'certificatePathModel' => 'string?',
        'timeStampDelay' => 'int?',
        'cryptographicConstraints' => 'string?',
        'cryptographicAlgorithms' => 'CryptoAlgorithm[]?',
        'signerKeyUsage' => 'string?',
        'caRemovesExpiredCerts' => 'bool?',
        'checkCriticalExtensions' => 'bool?',
    ];

    /**
     * @param ValidationPolicyName|string|null $basedOn "UkraineDefault" (default) or "EtsiStrict"
     * @param int|null $revocationFreshness Freshness of the data on the status of a certificate, seconds, 0-86400
     * @param string|null $tsaExtendedKeyUsage "allowAdditional" or "strict": key purposes of a time-stamping
     *     certificate besides id-kp-timeStamping
     * @param string|null $tsaTrust "timeStampTime" (RFC 3161, section 4) or "proofOfExistence" (ETSI EN 319 102-1):
     *     the time a TSA must be trusted at
     * @param string|null $pastValidation "bestSignatureTime" or "proofOfExistence": the past validation of ETSI EN 319
     *     102-1, 5.6
     * @param string|null $certificatePathModel "shell" or "chain": the model of the certification path in the past
     *     validation
     * @param int|null $timeStampDelay Time-stamp delay, minutes: the claimed signing time plus the delay must be after
     *     the time of the signature time-stamp; 0 - not specified
     * @param string|null $cryptographicConstraints "off", "warning" or "fail": the constraints on cryptographic
     *     algorithms
     * @param list<CryptoAlgorithm>|null $cryptographicAlgorithms Changes to the constraints of the library
     * @param string|null $signerKeyUsage "digitalSignatureOrNonRepudiation" or "nonRepudiation"
     * @param bool|null $caRemovesExpiredCerts The CAs remove the expired certificates from the revocation data
     * @param bool|null $checkCriticalExtensions A certificate with an unknown critical extension is unusable; false -
     *     a remark
     */
    public function __construct(
        public ValidationPolicyName|string|null $basedOn = null,
        public ?int $revocationFreshness = null,
        public ?string $tsaExtendedKeyUsage = null,
        public ?string $tsaTrust = null,
        public ?string $pastValidation = null,
        public ?string $certificatePathModel = null,
        public ?int $timeStampDelay = null,
        public ?string $cryptographicConstraints = null,
        public ?array $cryptographicAlgorithms = null,
        public ?string $signerKeyUsage = null,
        public ?bool $caRemovesExpiredCerts = null,
        public ?bool $checkCriticalExtensions = null,
    ) {
    }
}
