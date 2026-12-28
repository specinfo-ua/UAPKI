<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/**
 * The quality of a signature that passed, by a trusted list; without a list (Basis "certificate") the statements of
 * the signing certificate are not confirmed
 */
final class SignatureQuality
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'signatureQualityInformation' => 'string[]?',
        'basis' => 'string?',
        'confirmedByTrustedList' => 'bool?',
        'notConfirmedReason' => 'string?',
        'notConfirmedTime' => 'time?',
        'warnings' => 'string[]?',
        'trustService' => 'TrustService?',
        'qualifiers' => 'string[]?',
        'qcStatements' => 'string[]?',
    ];

    /**
     * @param list<string>|null $signatureQualityInformation "QESig", "AdESig-QC", "AdESig-QC-old", "AdESig" or the
     *     same with "Seal"
     * @param string|null $basis "trustedList" or "certificate"
     * @param bool|null $confirmedByTrustedList For the basis "trustedList": the list confirms what the certificate
     *     states
     * @param string|null $notConfirmedReason Why the list does not confirm it: "NO_QUALIFIED_SERVICE",
     *     "SERVICE_WITHDRAWN", "LIST_OF_ANOTHER_COUNTRY", "ANOTHER_PROVIDER", "SEVERAL_PROVIDERS",
     *     "LEGISLATION_OF_ANOTHER_COUNTRY", "SERVICE_NOT_UNDERSTOOD", "CERTIFICATE_NOT_QUALIFIED",
     *     "QUALIFICATION_NOT_DETERMINED"
     * @param \DateTimeImmutable|null $notConfirmedTime The time the reason is about: the best signature time or the
     *     time the certificate was issued at
     * @param list<string>|null $warnings Remarks on the trusted lists of the CAs of the chain:
     *     "LIST_NEXT_UPDATE_PASSED", "LIST_VERSION_NOT_KNOWN"
     * @param TrustService|null $trustService The service of the trusted list (listId, type, tspName, serviceName)
     * @param list<string>|null $qualifiers What the trusted list says about this certificate (ETSI TS 119 612,
     *     5.5.9.2.3): "NotQualified", "QCWithQSCD", "QCNoQSCD"...
     * @param list<string>|null $qcStatements Identifiers of the statements of the qcStatements extension of the
     *     signing certificate
     */
    public function __construct(
        public ?array $signatureQualityInformation = null,
        public ?string $basis = null,
        public ?bool $confirmedByTrustedList = null,
        public ?string $notConfirmedReason = null,
        public ?\DateTimeImmutable $notConfirmedTime = null,
        public ?array $warnings = null,
        public ?TrustService $trustService = null,
        public ?array $qualifiers = null,
        public ?array $qcStatements = null,
    ) {
    }
}
