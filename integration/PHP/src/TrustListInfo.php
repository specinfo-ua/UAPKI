<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The result of ADD_TRUST_LIST */
final class TrustListInfo
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'listId' => 'string',
        'type' => 'string?',
        'territory' => 'string?',
        'schemeName' => 'string?',
        'schemeOperatorName' => 'string?',
        'sequenceNumber' => 'int',
        'listIssueDateTime' => 'time?',
        'nextUpdate' => 'time?',
        'signerCertId' => 'string?',
        'countProviders' => 'int',
        'countServices' => 'int',
        'countCerts' => 'int',
        'countAddedCerts' => 'int',
        'countTrustedCerts' => 'int',
        'countSkippedCerts' => 'int',
        'stored' => 'bool',
        'warnings' => 'string[]?',
    ];

    /**
     * @param string $listId Identifier of the trusted list: its first distribution point (DistributionPoints), or the
     *     territory and the type of the list if there is none
     * @param int $sequenceNumber Sequence number of the trusted list (TSLSequenceNumber)
     * @param int $countProviders Number of trust service providers
     * @param int $countServices Number of services
     * @param int $countCerts Number of certificates of the services
     * @param int $countAddedCerts Number of certificates that were not in the certificate cache
     * @param int $countTrustedCerts Number of certificates of the trusted list that are trusted at this time
     * @param int $countSkippedCerts Number of certificates the library did not parse (for example, x.509 version 1);
     *     their services are not taken into account
     * @param bool $stored The list is saved in the directory of trusted lists
     * @param string|null $type Type of the trusted list: the last part of the TSLType identifier
     * @param string|null $territory Scheme territory (SchemeTerritory)
     * @param string|null $schemeName The name of the scheme: in English if the list has it, else the first one
     * @param string|null $schemeOperatorName Name of the scheme operator
     * @param \DateTimeImmutable|null $listIssueDateTime Issue time of the trusted list (UTC)
     * @param \DateTimeImmutable|null $nextUpdate Time of the next update (UTC)
     * @param string|null $signerCertId Identifier of the certificate the trusted list is signed with
     * @param list<string>|null $warnings Remarks on the certificate that signs the list (ETSI TS 119 612, 5.7.1) and
     *     on the list itself
     */
    public function __construct(
        public string $listId,
        public int $sequenceNumber,
        public int $countProviders,
        public int $countServices,
        public int $countCerts,
        public int $countAddedCerts,
        public int $countTrustedCerts,
        public int $countSkippedCerts,
        public bool $stored,
        public ?string $type = null,
        public ?string $territory = null,
        public ?string $schemeName = null,
        public ?string $schemeOperatorName = null,
        public ?\DateTimeImmutable $listIssueDateTime = null,
        public ?\DateTimeImmutable $nextUpdate = null,
        public ?string $signerCertId = null,
        public ?array $warnings = null,
    ) {
    }
}
