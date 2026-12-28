<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** A service of a trusted list a certificate is the certificate of */
final class TrustService
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'listId' => 'string',
        'type' => 'string',
        'tspName' => 'string?',
        'tspId' => 'string?',
        'serviceName' => 'string?',
        'forESignatures' => 'bool',
        'forESeals' => 'bool',
        'statuses' => 'TrustServiceStatus[]?',
    ];

    /**
     * @param string $listId Identifier of the trusted list
     * @param string $type The part of the type identifier after "/Svctype/": "CA/QC", "TSA/QTST", "Certstatus/OCSP/QC"
     * @param bool $forESignatures The service is for electronic signatures
     * @param bool $forESeals The service is for electronic seals
     * @param string|null $tspName Name of the trust service provider
     * @param string|null $tspId The registration identifier of the provider from TSPTradeName (ETSI TS 119 612,
     *     5.4.2): "NTRUA-36865753"
     * @param string|null $serviceName Name of the service
     * @param list<TrustServiceStatus>|null $statuses The first is the current status, then the previous ones
     */
    public function __construct(
        public string $listId,
        public string $type,
        public bool $forESignatures,
        public bool $forESeals,
        public ?string $tspName = null,
        public ?string $tspId = null,
        public ?string $serviceName = null,
        public ?array $statuses = null,
    ) {
    }
}
