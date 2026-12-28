<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** The methods that also work on the shared memory of sessions */
abstract class MemoryMethods
{
    /**
     * @param array<string, array{mixed, string}> $parameters The values and their types
     */
    abstract protected function call(string $method, array $parameters, ?string $result = null): mixed;

    /**
     * Version of the library (VERSION)
     *
     * @throws UapkiException
     */
    public function version(): VersionInfo
    {
        return $this->call('VERSION', [], 'VersionInfo');
    }

    /**
     * Self-tests of the cryptographic algorithms (SELF_TEST)
     *
     * @param bool|null $run false - only return the state; true by default
     * @throws UapkiException
     */
    public function selfTest(?bool $run = null): SelfTestResult
    {
        return $this->call('SELF_TEST', ['run' => [$run, 'bool?']], 'SelfTestResult');
    }

    /**
     * Initializes the library: caches, services and storage providers. Without parameters - a cache in memory and no
     * storage providers (INIT)
     *
     * @param string|null $configFile File with all the other parameters
     * @param CmProvidersParams|null $cmProviders Storage providers
     * @param CertCacheParams|null $certCache Certificate cache
     * @param CrlCacheParams|null $crlCache CRL cache
     * @param TrustListCacheParams|null $trustListCache Trusted lists
     * @param OcspParams|null $ocsp OCSP parameters
     * @param TspParams|null $tsp TSP parameters
     * @param ProxyParams|null $proxy Proxy server
     * @param bool|null $offline Do not use the network; false by default
     * @param bool|null $validationByCrl VERIFY and AUGMENT_CMS use CRLs only; false by default
     * @param bool|null $skipSelfTest Do not run the self-tests: an algorithm is tested before its first use; false by
     *     default
     * @param int|null $timeStampOrderTolerance Accuracy (seconds) of a time-stamp that does not give it; 0 by default
     * @param bool|null $trustListOcspResponders Accept an OCSP responder that a trusted list has for the CA
     * @param ValidationPolicy|null $validationPolicy FULL-ETSI: the policy of the validations that do not set one
     * @throws UapkiException
     */
    public function init(
        ?string $configFile = null,
        ?CmProvidersParams $cmProviders = null,
        ?CertCacheParams $certCache = null,
        ?CrlCacheParams $crlCache = null,
        ?TrustListCacheParams $trustListCache = null,
        ?OcspParams $ocsp = null,
        ?TspParams $tsp = null,
        ?ProxyParams $proxy = null,
        ?bool $offline = null,
        ?bool $validationByCrl = null,
        ?bool $skipSelfTest = null,
        ?int $timeStampOrderTolerance = null,
        ?bool $trustListOcspResponders = null,
        ?ValidationPolicy $validationPolicy = null,
    ): InitResponse {
        return $this->call('INIT', [
            'configFile' => [$configFile, 'string?'],
            'cmProviders' => [$cmProviders, 'CmProvidersParams?'],
            'certCache' => [$certCache, 'CertCacheParams?'],
            'crlCache' => [$crlCache, 'CrlCacheParams?'],
            'trustListCache' => [$trustListCache, 'TrustListCacheParams?'],
            'ocsp' => [$ocsp, 'OcspParams?'],
            'tsp' => [$tsp, 'TspParams?'],
            'proxy' => [$proxy, 'ProxyParams?'],
            'offline' => [$offline, 'bool?'],
            'validationByCrl' => [$validationByCrl, 'bool?'],
            'skipSelfTest' => [$skipSelfTest, 'bool?'],
            'timeStampOrderTolerance' => [$timeStampOrderTolerance, 'int?'],
            'trustListOcspResponders' => [$trustListOcspResponders, 'bool?'],
            'validationPolicy' => [$validationPolicy, 'ValidationPolicy?'],
        ], 'InitResponse');
    }

    /**
     * Frees everything INIT has made (DEINIT)
     *
     * @throws UapkiException
     */
    public function deinit(): void
    {
        $this->call('DEINIT', []);
    }

    /**
     * Adds certificates to the cache or to the storage (ADD_CERT)
     *
     * @param list<string>|null $certificates Certificates
     * @param string|null $bundle A bundle of certificates (CMS)
     * @param bool|null $permanent Write to the directory of the cache; false by default
     * @param bool|null $storage Add to the opened storage; false by default
     * @return list<AddedCert>
     * @throws UapkiException
     */
    public function addCert(
        ?array $certificates = null,
        ?string $bundle = null,
        ?bool $permanent = null,
        ?bool $storage = null,
    ): array {
        return $this->call('ADD_CERT', [
            'certificates' => [$certificates, 'bytes[]?'],
            'bundle' => [$bundle, 'bytes?'],
            'permanent' => [$permanent, 'bool?'],
            'storage' => [$storage, 'bool?'],
        ], 'added: AddedCert[]');
    }

    /**
     * Finds the certificates of a key on the CMP servers of CAs and adds them to the cache. All the servers are asked
     * at once; if none of them answers, the error is CONNECTION_ERROR (SEARCH_CERTS)
     *
     * @param list<string> $urls Addresses of the CMP servers
     * @param list<string> $keyIds Identifiers of one key, from 1 to 4 (id and keyId2 of a key)
     * @param bool|null $permanent Write to the directory of the cache; false by default
     * @throws UapkiException
     */
    public function searchCerts(array $urls, array $keyIds, ?bool $permanent = null): SearchCertsResult
    {
        return $this->call('SEARCH_CERTS', [
            'urls' => [$urls, 'string[]'],
            'keyIds' => [$keyIds, 'hex[]'],
            'permanent' => [$permanent, 'bool?'],
        ], 'SearchCertsResult');
    }

    /**
     * Decodes a certificate (CERT_INFO)
     *
     * @param string|null $bytes Certificate
     * @param string|null $certId Certificate in the cache
     * @throws UapkiException
     */
    public function certInfo(?string $bytes = null, ?string $certId = null): Certificate
    {
        return $this->call('CERT_INFO', ['bytes' => [$bytes, 'bytes?'], 'certId' => [$certId, 'string?']], 'Certificate');
    }

    /**
     * Certificate from the cache (GET_CERT)
     *
     * @param string $certId Certificate in the cache
     * @throws UapkiException
     */
    public function getCert(string $certId): string
    {
        return $this->call('GET_CERT', ['certId' => [$certId, 'string']], 'bytes: bytes');
    }

    /**
     * Certificates of the cache or of the storage (LIST_CERTS)
     *
     * @param bool|null $showCertInfos Return information about each certificate; false by default
     * @param bool|null $storage Certificates of the opened storage; false by default
     * @param list<string>|null $subjectKeyIdentifiers Only certificates of these keys
     * @param string|null $publicKeyBytes Only certificates of this public key
     * @param int|null $offset Index of the first certificate; 0 by default
     * @param int|null $pageSize Greatest number of certificates; all by default
     * @throws UapkiException
     */
    public function listCerts(
        ?bool $showCertInfos = null,
        ?bool $storage = null,
        ?array $subjectKeyIdentifiers = null,
        ?string $publicKeyBytes = null,
        ?int $offset = null,
        ?int $pageSize = null,
    ): CertsList {
        return $this->call('LIST_CERTS', [
            'showCertInfos' => [$showCertInfos, 'bool?'],
            'storage' => [$storage, 'bool?'],
            'subjectKeyIdentifiers' => [$subjectKeyIdentifiers, 'hex[]?'],
            'publicKeyBytes' => [$publicKeyBytes, 'bytes?'],
            'offset' => [$offset, 'int?'],
            'pageSize' => [$pageSize, 'int?'],
        ], 'CertsList');
    }

    /**
     * Removes a certificate. Without bytes and certId - all the temporary certificates (REMOVE_CERT)
     *
     * @param string|null $bytes Certificate
     * @param string|null $certId Certificate in the cache
     * @param bool|null $permanent Also from the directory of the cache; false by default
     * @param bool|null $storage From the opened storage; false by default
     * @throws UapkiException
     */
    public function removeCert(
        ?string $bytes = null,
        ?string $certId = null,
        ?bool $permanent = null,
        ?bool $storage = null,
    ): void {
        $this->call('REMOVE_CERT', [
            'bytes' => [$bytes, 'bytes?'],
            'certId' => [$certId, 'string?'],
            'permanent' => [$permanent, 'bool?'],
            'storage' => [$storage, 'bool?'],
        ]);
    }

    /**
     * Accepts a trusted list (ETSI TS 119 612) (ADD_TRUST_LIST)
     *
     * @param string|null $bytes The list
     * @param string|null $text The list as text
     * @throws UapkiException
     */
    public function addTrustList(?string $bytes = null, ?string $text = null): TrustListInfo
    {
        return $this->call('ADD_TRUST_LIST', ['bytes' => [$bytes, 'bytes?'], 'text' => [$text, 'string?']], 'TrustListInfo');
    }

    /**
     * Accepted trusted lists (LIST_TRUST_LISTS)
     *
     * @return list<AcceptedTrustList>
     * @throws UapkiException
     */
    public function listTrustLists(): array
    {
        return $this->call('LIST_TRUST_LISTS', [], 'trustLists: AcceptedTrustList[]');
    }

    /**
     * The addresses of the trusted lists (INIT, trustListCache.trustListUrls) and the last request to each of them
     * (LIST_TRUST_LISTS)
     *
     * @return list<TrustListUpdateInfo>
     * @throws UapkiException
     */
    public function listTrustListUpdates(): array
    {
        return $this->call('LIST_TRUST_LISTS/updates', [], 'updates: TrustListUpdateInfo[]');
    }

    /**
     * Removes an accepted trusted list: its certificates are not trusted by it any more, its file is deleted
     * (REMOVE_TRUST_LIST)
     *
     * @param string $listId Identifier of the list (listId of LIST_TRUST_LISTS)
     * @throws UapkiException
     */
    public function removeTrustList(string $listId): void
    {
        $this->call('REMOVE_TRUST_LIST', ['listId' => [$listId, 'string']]);
    }

    /**
     * Adds a CRL to the cache (ADD_CRL)
     *
     * @param string $bytes CRL
     * @param bool|null $permanent Write to the directory of the cache; false by default
     * @throws UapkiException
     */
    public function addCrl(string $bytes, ?bool $permanent = null): AddedCrl
    {
        return $this->call('ADD_CRL', ['bytes' => [$bytes, 'bytes'], 'permanent' => [$permanent, 'bool?']], 'AddedCrl');
    }

    /**
     * Decodes a CRL (CRL_INFO)
     *
     * @param string|null $bytes CRL
     * @param string|null $crlId CRL in the cache
     * @param bool|null $showRevokedCerts Return the revoked certificates; true by default
     * @throws UapkiException
     */
    public function crlInfo(?string $bytes = null, ?string $crlId = null, ?bool $showRevokedCerts = null): CrlInfo
    {
        return $this->call('CRL_INFO', [
            'bytes' => [$bytes, 'bytes?'],
            'crlId' => [$crlId, 'string?'],
            'showRevokedCerts' => [$showRevokedCerts, 'bool?'],
        ], 'CrlInfo');
    }

    /**
     * CRLs of the cache (LIST_CRLS)
     *
     * @param bool|null $showCrlInfos Return information about each CRL; false by default
     * @param int|null $offset Index of the first CRL; 0 by default
     * @param int|null $pageSize Greatest number of CRLs; all by default
     * @throws UapkiException
     */
    public function listCrls(?bool $showCrlInfos = null, ?int $offset = null, ?int $pageSize = null): CrlsList
    {
        return $this->call('LIST_CRLS', [
            'showCrlInfos' => [$showCrlInfos, 'bool?'],
            'offset' => [$offset, 'int?'],
            'pageSize' => [$pageSize, 'int?'],
        ], 'CrlsList');
    }

    /**
     * Removes a CRL. Without crlId - all the temporary CRLs (REMOVE_CRL)
     *
     * @param string|null $crlId CRL in the cache
     * @param bool|null $permanent Also from the directory of the cache; false by default
     * @throws UapkiException
     */
    public function removeCrl(?string $crlId = null, ?bool $permanent = null): void
    {
        $this->call('REMOVE_CRL', ['crlId' => [$crlId, 'string?'], 'permanent' => [$permanent, 'bool?']]);
    }
}
