<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The result of INIT: the parameters the library works with */
final class InitResponse
{
    /** @internal The types of the fields in JSON */
    public const array FIELDS = [
        'countCmProviders' => 'int?',
        'cmProviders' => 'CmProvidersInfo?',
        'certCache' => 'CertCacheInfo',
        'crlCache' => 'CrlCacheInfo',
        'trustListCache' => 'TrustListCacheInfo?',
        'ocsp' => 'OcspParams?',
        'tsp' => 'TspParams?',
        'proxy' => 'ProxyParams?',
        'offline' => 'bool',
        'validationByCrl' => 'bool',
        'timeStampOrderTolerance' => 'int',
        'trustListOcspResponders' => 'bool',
        'validationPolicy' => 'string',
    ];

    /**
     * @param CertCacheInfo $certCache Information about the certificate cache state
     * @param CrlCacheInfo $crlCache Information about the CRL cache state
     * @param bool $offline The network is not used
     * @param bool $validationByCrl VERIFY and AUGMENT_CMS use CRLs only
     * @param int $timeStampOrderTolerance The accuracy (seconds) of a time-stamp token without the accuracy field
     * @param bool $trustListOcspResponders An OCSP responder of a trusted list is accepted for the CA
     * @param string $validationPolicy FULL-ETSI: the name of the policy of the validations that do not set one;
     *     "custom" - given by values
     * @param int|null $countCmProviders Number of loaded storage providers
     * @param CmProvidersInfo|null $cmProviders Storage providers; absent for the shared memory
     * @param TrustListCacheInfo|null $trustListCache Trusted lists; present with their directory or their addresses
     * @param OcspParams|null $ocsp OCSP parameters
     * @param TspParams|null $tsp TSP parameters
     * @param ProxyParams|null $proxy Proxy server
     */
    public function __construct(
        public CertCacheInfo $certCache,
        public CrlCacheInfo $crlCache,
        public bool $offline,
        public bool $validationByCrl,
        public int $timeStampOrderTolerance,
        public bool $trustListOcspResponders,
        public string $validationPolicy,
        public ?int $countCmProviders = null,
        public ?CmProvidersInfo $cmProviders = null,
        public ?TrustListCacheInfo $trustListCache = null,
        public ?OcspParams $ocsp = null,
        public ?TspParams $tsp = null,
        public ?ProxyParams $proxy = null,
    ) {
    }
}
