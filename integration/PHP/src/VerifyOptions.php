<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** Options of the validation */
final class VerifyOptions
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'validationType' => 'ValidationType?',
        'validationPolicy' => 'ValidationPolicy?',
        'verifySignerInfoIndex' => 'int?',
        'proofOfExistenceTime' => 'time?',
        'onlyCrl' => 'bool?',
        'checkCriticalExtensions' => 'bool?',
        'caRemovesExpiredCerts' => 'bool?',
    ];

    /**
     * @param ValidationType|string|null $validationType STRUCT by default
     * @param ValidationPolicy|null $validationPolicy FULL-ETSI: the policy
     * @param int|null $verifySignerInfoIndex Validate only the signature with this index; all by default
     * @param \DateTimeImmutable|null $proofOfExistenceTime FULL-ETSI: the application attests that the signature with
     *     all its objects existed at this time
     * @param bool|null $onlyCrl Use only CRLs
     * @param bool|null $checkCriticalExtensions A certificate with an unknown critical extension is unusable; false by
     *     default
     * @param bool|null $caRemovesExpiredCerts The CAs remove expired certificates from the revocation data; false by
     *     default
     */
    public function __construct(
        public ValidationType|string|null $validationType = null,
        public ?ValidationPolicy $validationPolicy = null,
        public ?int $verifySignerInfoIndex = null,
        public ?\DateTimeImmutable $proofOfExistenceTime = null,
        public ?bool $onlyCrl = null,
        public ?bool $checkCriticalExtensions = null,
        public ?bool $caRemovesExpiredCerts = null,
    ) {
    }
}
