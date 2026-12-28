<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** An accepted trusted list (LIST_TRUST_LISTS) */
final class AcceptedTrustList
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
        'nextUpdatePassed' => 'bool',
        'signerCertId' => 'string?',
        'countCerts' => 'int',
        'countTrustedCerts' => 'int',
        'stored' => 'bool',
    ];

    /**
     * @param string $listId Identifier of the list
     * @param int $sequenceNumber Sequence number of the list
     * @param bool $nextUpdatePassed The next update time of the list is passed: the list is to be obtained again
     * @param int $countCerts Number of the certificates of the services of the list
     * @param int $countTrustedCerts Number of the certificates trusted by the list when it was accepted
     * @param bool $stored The list is kept in the directory of trusted lists
     * @param string|null $type Type of the list
     * @param string|null $territory Scheme territory
     * @param string|null $schemeName The name of the scheme: in English if the list has it, else the first one
     * @param string|null $schemeOperatorName Name of the scheme operator
     * @param \DateTimeImmutable|null $listIssueDateTime Issue time of the list
     * @param \DateTimeImmutable|null $nextUpdate Next update time
     * @param string|null $signerCertId Identifier of the certificate that signs the list
     */
    public function __construct(
        public string $listId,
        public int $sequenceNumber,
        public bool $nextUpdatePassed,
        public int $countCerts,
        public int $countTrustedCerts,
        public bool $stored,
        public ?string $type = null,
        public ?string $territory = null,
        public ?string $schemeName = null,
        public ?string $schemeOperatorName = null,
        public ?\DateTimeImmutable $listIssueDateTime = null,
        public ?\DateTimeImmutable $nextUpdate = null,
        public ?string $signerCertId = null,
    ) {
    }
}
