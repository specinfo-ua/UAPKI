<?php

declare(strict_types=1);

use Uapki\{Algorithms, Asn1Data, Asn1Item, AttributeInfo, AugmentOptions, CertCacheParams, CertificateDetails, CertStatus, CertValidationType};
use Uapki\{CipherAlgo, CmProviderParams, CmProvidersParams, Codec, ContentToEncrypt, CrlCacheParams, CryptoAlgorithm, CsrPublicKey, DataOutput};
use Uapki\{DataToSign, DecryptOptions, EncryptRecipient, GlobalContext, HashAlgo, InitResponse, KeyAlgo, KeyParameter, MemoryMethods, ModifyCmsAdd};
use Uapki\{ModifyCmsOptions, PublicKeyDetails, RawSignParams, Session, SharedMemory, SignAlgo, SignatureFormat, SignatureInfo, SignatureStatus};
use Uapki\{SignedData, SignerPublicKey, SignOptions, SignParams, StorageMode, TrustListCacheParams, TspParams, UapkiException, ValidationPolicy};
use Uapki\{ValidationType, VerifyOptions, VerifyStatus, XadesData, XadesPackaging};

final class UapkiTest
{
    private const string PASSWORD = 'testpassword';
    private const string TEXT = 'The quick brown fox jumps over the lazy dog';
    private const string ATTRIBUTE = "\x04\x01\x05";

    private readonly string $data;
    private readonly string $pki;
    private readonly string $work;
    /** @var array<string, array<string, string>> */
    private readonly array $certs;
    private readonly VerifyOptions $struct;
    private readonly SignOptions $unchecked;

    public function __construct()
    {
        Codec::$strict = true;
        $this->data = getenv('UAPKI_TEST_DATA') ?: throw new RuntimeException('UAPKI_TEST_DATA is not set: the directory library/test/data');
        $this->pki = $this->data . '/pki';
        $this->certs = array_column(json_decode($this->read('index.json'), true)['certificates'], null, 'name');
        $this->work = sys_get_temp_dir() . '/uapki-' . bin2hex(random_bytes(8));
        mkdir($this->work);
        $this->struct = new VerifyOptions(validationType: ValidationType::STRUCT);
        $this->unchecked = new SignOptions(ignoreCertStatus: true);
    }

    public function cleanUp(): void
    {
        $files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($this->work, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($files as $file) {
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->work);
    }

    private static function equal(mixed $expected, mixed $actual): void
    {
        if ($expected != $actual || gettype($expected) !== gettype($actual)) {
            throw new RuntimeException('expected ' . var_export($expected, true) . "\n      got " . var_export($actual, true));
        }
    }

    private static function true(bool $value): void
    {
        self::equal(true, $value);
    }

    private static function fails(int $code, string $name, callable $call): UapkiException
    {
        try {
            $call();
        } catch (UapkiException $error) {
            self::equal([$code, $name, sprintf('%s (0x%04X)', $name, $code)], [$error->errorCode, $error->errorName, $error->getMessage()]);
            return $error;
        }
        throw new RuntimeException("$name is expected");
    }

    private function read(string $file): string
    {
        return file_get_contents($this->pki . '/' . $file);
    }

    private function cert(string $name): string
    {
        return $this->read($this->certs[$name]['cert']);
    }

    /** The caches rename files, so every session gets its own copy */
    private function copy(string $folder): string
    {
        $target = $this->work . '/' . $folder . bin2hex(random_bytes(4)) . '/';
        mkdir($target);
        foreach (glob("$this->pki/$folder/*") as $file) {
            copy($file, $target . basename($file));
        }
        return $target;
    }

    private function init(MemoryMethods $target, array $trusted = [], bool $caches = true, bool $crls = true, bool $providers = true, mixed ...$options): InitResponse
    {
        return $target->init(...$options + [
            'cmProviders' => $providers ? new CmProvidersParams(allowedProviders: [new CmProviderParams(lib: 'cm-pkcs12')]) : null,
            'certCache' => new CertCacheParams(path: $caches ? $this->copy('certs') : '', trustedCerts: array_map($this->cert(...), $trusted)),
            'crlCache' => new CrlCacheParams(path: $caches && $crls ? $this->copy('crls') : ''),
            'offline' => true,
        ]);
    }

    private function session(mixed ...$options): Session
    {
        $session = new Session();
        $this->init($session, ...$options);
        return $session;
    }

    private function open(Session $session, string $name): void
    {
        $session->openStorage('PKCS12', $this->pki . '/' . $this->certs[$name]['key'], password: self::PASSWORD, mode: StorageMode::RO);
        $session->selectKey(id: $this->certs[$name]['keyId']);
    }

    private function sign(Session $session, SignAlgo $algo, ?SignOptions $options = null): string
    {
        $params = new SignParams(SignatureFormat::CADES_BES, signAlgo: $algo, detachedData: false, includeCert: true, includeTime: true);
        return $session->sign($params, [new DataToSign(bytes: self::TEXT)], $options)->signatures[0]->bytes;
    }

    private function raw(Session $session, SignAlgo $algo, string $data, ?bool $isDigest = null): string
    {
        return $session->sign(new SignParams(SignatureFormat::RAW, signAlgo: $algo), [new DataToSign(bytes: $data, isDigest: $isDigest)])->signatures[0]->bytes;
    }

    private function info(Session $session, SignedData $signed): object
    {
        return $session->verify($signed, options: $this->struct)->signatureInfos[0];
    }

    public function testGlobal(): void
    {
        $library = new GlobalContext();
        $answer = $this->init($library);
        self::equal([1, true, 'UkraineDefault'], [$answer->countCmProviders, $answer->offline, $answer->validationPolicy]);
        self::equal(['PKCS12'], array_column($library->listProviders(), 'id'));
        $library->deinit();
        $urls = ['http://127.0.0.1/tsp', 'http://127.0.0.2/tsp'];
        self::equal($urls, $library->init(offline: true, tsp: new TspParams(url: $urls))->tsp->url);
        $library->deinit();
        self::fails(0x1009, 'NOT_INITIALIZED', $library->listCerts(...));
    }

    public function testSessionsAreSeparate(): void
    {
        [$first, $second] = [$this->session(), $this->session()];
        $this->open($first, 'dstu4145-m257');
        self::equal(SignatureStatus::TOTAL_VALID, $this->info($second, new SignedData(bytes: $this->sign($first, SignAlgo::DSTU4145_GOST34311)))->status);
        self::fails(0x1019, 'STORAGE_NOT_OPEN', $second->listKeys(...));
    }

    public function testSharedMemory(): void
    {
        $memory = new SharedMemory();
        $this->init($memory, providers: false);
        $count = $memory->listCerts()->count;
        $session = new Session($memory);
        $session->init(offline: true);
        unset($memory); // the session keeps it
        self::true($count > 0);
        self::equal($count, $session->listCerts()->count);
    }

    public function testRequestAsItIs(): void
    {
        $answer = $this->session()->process(['method' => 'NO_SUCH_METHOD']);
        self::equal([0x1004, 'INVALID_METHOD'], [$answer['errorCode'], $answer['error']]);
    }

    public function testStatusOfTheCertificate(): void
    {
        $session = $this->session(trusted: ['root']);
        $full = new VerifyOptions(validationType: ValidationType::FULL);
        foreach ([
            'dstu4145-m257' => null, 'dstu4145-m257-revoked' => 'CERT_STATUS_REVOKED', 'ecdsa-p256' => null, 'ecdsa-p256-revoked' => 'CERT_STATUS_REVOKED',
            'rsa-2048' => null, 'rsa-2048-revoked' => 'CERT_STATUS_REVOKED', 'full' => null, 'on-hold' => 'CERT_STATUS_REVOKED',
            'issuer-revoked' => 'CERT_STATUS_REVOKED', 'expired' => 'CERT_VALIDITY_NOT_AFTER_ERROR', 'not-yet-valid' => 'CERT_VALIDITY_NOT_BEFORE_ERROR',
            'no-crl' => 'CRL_NOT_FOUND',
        ] as $name => $expected) {
            $this->open($session, $name);
            $algo = ['rsa' => SignAlgo::RSA_PKCS1_SHA256, 'dst' => SignAlgo::DSTU4145_KUPYNA256, 'ful' => SignAlgo::DSTU4145_KUPYNA256][substr($name, 0, 3)] ?? SignAlgo::ECDSA_SHA256;
            $error = null;
            try {
                $signed = $this->sign($session, $algo);
                self::equal(SignatureStatus::TOTAL_VALID, $session->verify(new SignedData(bytes: $signed), options: $full)->signatureInfos[0]->status);
            } catch (UapkiException $e) {
                $error = $e->errorName;
            }
            self::equal([$name, $expected], [$name, $error]);
            $session->closeStorage();
        }
        foreach (json_decode($this->read('signatures/index.json'), true) as $sample) {
            $signed = new SignedData(bytes: $this->read($sample['file']), content: isset($sample['content']) ? $this->read($sample['content']) : null);
            self::equal([$sample['file'], SignatureStatus::from($sample['status'])], [$sample['file'], $session->verify($signed, options: $full)->signatureInfos[0]->status]);
        }
    }

    private function etsi(Session $session, SignedData $signed, ?ValidationPolicy $policy = null): object
    {
        $result = $session->verify($signed, options: new VerifyOptions(validationType: ValidationType::FULL_ETSI, validationPolicy: $policy));
        self::equal(1, count($result->signatureValidationReports));
        return (object) [
            'report' => $result->signatureValidationReports[0], 'objects' => array_column($result->signatureValidationObjects, null, 'id'),
            'main' => $result->signatureValidationReports[0]->signatureValidationStatus->mainIndication,
            'sub' => $result->signatureValidationReports[0]->signatureValidationStatus->subIndications ?? [],
        ];
    }

    public function testFullEtsi(): void
    {
        [$attached, $detached] = [$this->read('signatures/dstu4145-m257-cades-b-lta.p7s'), $this->read('signatures/dstu4145-m257-cades-bes-detached.p7s')];
        $session = $this->session();
        $found = $this->etsi($session, new SignedData(bytes: $attached));
        self::equal(['INDETERMINATE', true], [$found->main, in_array('NO_CERTIFICATE_CHAIN_FOUND', $found->sub, true)]);
        self::equal('UkraineDefault', $found->report->validationConstraintsEvaluationReport->signatureValidationPolicy->policyName);
        self::equal(null, $found->report->signatureQuality);
        self::equal('timestamp', $found->objects[$found->report->timeStamps[0]]->objectType);
        self::equal('certificate', $found->objects[$found->report->signerInformation->signerCertificate]->objectType);

        $found = $this->etsi($session, new SignedData(bytes: $detached, content: $detached));
        self::equal(['TOTAL-FAILED', 'HASH_FAILURE'], [$found->main, $found->sub[0]]);
        self::true(!in_array('HASH_FAILURE', $this->etsi($session, new SignedData(bytes: $detached, file: $this->pki . '/signatures/content.txt'))->sub, true));
        self::true(in_array('SIGNED_DATA_NOT_FOUND', $this->etsi($session, new SignedData(bytes: $detached))->sub, true));
        self::fails(0x1005, 'INVALID_PARAMETER', fn () => $this->etsi($session, new SignedData(bytes: $attached), new ValidationPolicy(tsaExtendedKeyUsage: 'other')));

        $trusting = $this->session(trusted: ['root']);
        self::equal('TOTAL-PASSED', $this->etsi($trusting, new SignedData(bytes: $attached))->main);
        $found = $this->etsi($trusting, new SignedData(bytes: $this->read('signatures/signed-after-revocation-cades-t.p7s')));
        self::true($found->main !== 'TOTAL-PASSED' && preg_grep('/^REVOKED/', $found->sub) !== []);
    }

    public function testValidationPolicy(): void
    {
        $signed = new SignedData(bytes: $this->read('signatures/dstu4145-m257-cades-b-lta.p7s'));
        $used = function (Session $session, ?ValidationPolicy $policy = null) use ($signed): array {
            $found = $this->etsi($session, $signed, $policy)->report->validationConstraintsEvaluationReport->signatureValidationPolicy;
            return [$found->policyName, $found->basedOn];
        };
        $strict = new ValidationPolicy(basedOn: 'EtsiStrict');
        $session = $this->session();
        self::equal(['EtsiStrict', null], $used($session, $strict));
        self::equal(['custom', 'EtsiStrict'], $used($session, new ValidationPolicy(basedOn: 'EtsiStrict', revocationFreshness: 3600)));
        $old = array_map(static fn (string $name) => new CryptoAlgorithm(algorithm: $name, reliableUntil: '2000-01-01'), ['GOST34311', 'DSTU7564-256', 'SHA256']);
        $status = $this->etsi($session, $signed, new ValidationPolicy(basedOn: 'EtsiStrict', cryptographicAlgorithms: $old))->report->signatureValidationStatus;
        $found = array_filter(array_column($status->associatedValidationReportData, 'cryptoInformation'));
        self::true($found !== []);
        foreach ($found as $item) {
            self::equal([false, '2000'], [$item->secureAlgorithm, $item->notAfter->format('Y')]);
        }
        $session = $this->session(validationPolicy: $strict);
        self::equal(['EtsiStrict', null], $used($session));
        self::equal(['UkraineDefault', null], $used($session, new ValidationPolicy(basedOn: 'UkraineDefault')));
    }

    public function testLongTermSignature(): void
    {
        $signed = new SignedData(bytes: $this->read('signatures/dstu4145-m257-cades-b-lta.p7s'));
        $info = $this->session()->verify($signed, options: new VerifyOptions(validationType: ValidationType::CHAIN))->signatureInfos[0];
        self::true($info->archiveTS !== null && $info->signatureTS !== null && $info->certificateChain !== []);
        // It is not valid without a trusted root: the reason is in the report, not in an exception
        $result = $this->session()->augmentCms($signed, SignatureFormat::CADES_B_LTA);
        self::equal([null, 0x1017, SignatureStatus::INDETERMINATE], [$result->bytes, $result->errorCode, $result->signatureInfos[0]->status]);
    }

    public function testTrustLists(): void
    {
        $text = $this->read('trust-lists/trust-list.xml');
        $cache = new TrustListCacheParams(path: $this->work . '/', trustListSignerCerts: [$this->cert('trust-list-signer')]);
        $session = new Session();
        $session->init(offline: true, trustListCache: $cache);
        $ca = fn () => $session->certInfo(bytes: $this->cert('ca-dstu'));
        self::equal(false, $ca()->trusted);
        $info = $session->addTrustList(bytes: $text);
        self::equal([2, 4, 4, true, 'UA', null], [$info->sequenceNumber, $info->countServices, $info->countTrustedCerts, $info->stored, $info->territory, $info->warnings]);
        $service = $ca()->trustServices[0];
        self::equal([true, true, 'National-CA/QC', 'granted'], [$ca()->trusted, $service->forESignatures, $service->type, $service->statuses[0]->status]);
        $signer = $session->certInfo(bytes: $this->cert('trust-list-signer'));
        self::equal([true, false], [$signer->trustListSigner, $signer->trusted]);
        self::equal(2, $session->addTrustList(text: $text)->sequenceNumber);
        self::equal([$info->listId], array_column($session->listTrustLists(), 'listId'));
        self::fails(0x107B, 'TRUST_LIST_OBSOLETE', fn () => $session->addTrustList(bytes: $this->read('trust-lists/trust-list-old.xml')));
        self::fails(0x1079, 'TRUST_LIST_VERIFY_FAILED', fn () => $session->addTrustList(text: str_replace('/Svcstatus/granted', '/Svcstatus/grantee', $text)));
        self::equal(3, $session->addTrustList(bytes: $this->read('trust-lists/trust-list-withdrawn.xml'))->countTrustedCerts);
        self::equal(false, $ca()->trusted);

        $session = new Session();
        $stored = $session->init(offline: true, trustListCache: $cache)->trustListCache;
        self::equal([1, 0], [$stored->countLists, $stored->countRefusedLists]);
        $session->removeTrustList($info->listId);
        self::equal([[], []], [$session->listTrustLists(), glob($this->work . '/*.xml')]);
        self::fails(0x107D, 'TRUST_LIST_NOT_FOUND', fn () => $session->removeTrustList($info->listId));
    }

    public function testTrustListAddresses(): void
    {
        $urls = ['http://127.0.0.1:1/trust-list.xml', 'https://127.0.0.1:1/other.xml'];
        $session = new Session();
        $cache = new TrustListCacheParams(trustListSignerCerts: [$this->cert('trust-list-signer')], trustListUrls: $urls);
        $answer = $session->init(offline: true, trustListCache: $cache)->trustListCache;
        // Offline no address is asked
        foreach ([$answer->updates, $session->listTrustListUpdates()] as $updates) {
            self::equal($urls, array_column($updates, 'url'));
            self::true($updates[0]->checkTime === null && $updates[0]->state === null && $updates[0]->errorCode === null && $updates[0]->listId === null);
        }
        self::true($answer->countLists === null && $session->listTrustLists() === []);

        $session = new Session();
        self::fails(0x1005, 'INVALID_PARAMETER', fn () => $session->init(offline: true, trustListCache: new TrustListCacheParams(trustListUrls: $urls)));
        self::true($session->init(offline: true)->trustListCache === null && $session->listTrustListUpdates() === []);
    }

    public function testSign(): void
    {
        $session = $this->session();
        $this->open($session, 'dstu4145-m257');
        $signed = new AttributeInfo(type: '1.2.3.5', bytes: self::ATTRIBUTE);
        $unsigned = new AttributeInfo(type: '1.2.3.6', bytes: self::ATTRIBUTE);
        $result = $session->sign(
            new SignParams(SignatureFormat::CADES_BES, signAlgo: SignAlgo::DSTU4145_KUPYNA256, detachedData: false, includeCert: true, includeTime: true),
            [new DataToSign(bytes: self::TEXT, type: '1.2.3.4', signedAttributes: [$signed], unsignedAttributes: [$unsigned]), new DataToSign(id: 'second', bytes: '')],
            $this->unchecked,
        );
        $first = $result->signatures[0];
        self::equal([HashAlgo::KUPYNA256, $this->certs['dstu4145-m257']['certId'], 2, 'second'], [$result->digestAlgo, $result->signerCertId, count($result->signatures), $result->signatures[1]->id]);
        self::equal(['1.2.3.4', $session->digest(hashAlgo: HashAlgo::KUPYNA256, bytes: self::TEXT)->bytes], [$first->contentType, $first->messageDigest]);
        self::true(abs(time() - $first->signingTime->getTimestamp()) < 300);

        $checked = $session->verify(new SignedData(bytes: $first->bytes), options: $this->struct);
        $info = $checked->signatureInfos[0];
        self::equal(['1.2.3.4', self::TEXT, SignatureStatus::TOTAL_VALID], [$checked->content->type, $checked->content->bytes, $info->status]);
        self::true(in_array($signed, $info->signedAttributes) && in_array($unsigned, $info->unsignedAttributes));
        self::equal(null, $session->verify(new SignedData(bytes: $first->bytes), options: $this->struct, returnContent: false)->content->bytes);
        self::fails(0x1018, 'OFFLINE_MODE', fn () => $session->sign(new SignParams(SignatureFormat::CADES_T, signAlgo: SignAlgo::DSTU4145_KUPYNA256), [new DataToSign(bytes: self::TEXT)], $this->unchecked));
    }

    public function testRaw(): void
    {
        $session = $this->session();
        foreach (['dstu4145-m257' => SignAlgo::DSTU4145_KUPYNA256, 'ecdsa-p256' => SignAlgo::ECDSA_SHA256, 'rsa-2048' => SignAlgo::RSA_PSS, 'ed25519' => SignAlgo::ED25519, 'ml-dsa-44' => SignAlgo::ML_DSA_44] as $name => $algo) {
            $this->open($session, $name);
            $raw = $this->raw($session, $algo, self::TEXT);
            foreach ([self::TEXT => VerifyStatus::VALID, self::TEXT . '.' => VerifyStatus::INVALID] as $data => $status) {
                $result = $session->verify(new SignedData(bytes: $raw, content: $data), signParams: new RawSignParams(signAlgo: $algo), signerPubkey: new SignerPublicKey(certId: $this->certs[$name]['certId']));
                self::equal([$name, $status], [$name, $result->statusSignature]);
            }
            $session->closeStorage();
        }
    }

    public function testDetachedByHashAndMemory(): void
    {
        $session = $this->session();
        $this->open($session, 'dstu4145-m257');
        $digest = static fn (HashAlgo $algo): string => $session->digest(hashAlgo: $algo, bytes: self::TEXT)->bytes;
        $size = strlen(self::TEXT);
        $memory = FFI::cdef()->new("char[$size]");
        FFI::memcpy($memory, self::TEXT, $size);
        $address = FFI::addr($memory[0]);
        $params = new SignParams(SignatureFormat::CADES_BES, signAlgo: SignAlgo::DSTU4145_KUPYNA256, includeCert: true);
        $signatures = $session->sign($params, [new DataToSign(bytes: $digest(HashAlgo::KUPYNA256), isDigest: true), new DataToSign(ptr: $address, size: $size)], $this->unchecked)->signatures;
        [$byHash, $inMemory] = array_column($signatures, 'bytes');
        foreach ([
            [new SignedData(bytes: $byHash, content: $digest(HashAlgo::KUPYNA256), isDigest: true), VerifyStatus::VALID],
            [new SignedData(bytes: $byHash, content: self::TEXT), VerifyStatus::VALID],
            [new SignedData(bytes: $inMemory, ptr: $address, size: $size), VerifyStatus::VALID],
            [new SignedData(bytes: $byHash, content: $digest(HashAlgo::SHA256), isDigest: true, digestAlgo: HashAlgo::SHA256), VerifyStatus::INDETERMINATE],
        ] as [$signed, $status]) {
            self::equal($status, $this->info($session, $signed)->statusMessageDigest);
        }
        $changed = $session->modifyCms($byHash, add: new ModifyCmsAdd(content: self::TEXT), options: new ModifyCmsOptions(returnContent: true, returnCerts: true));
        self::equal([1, [$this->cert('dstu4145-m257')]], [count($changed->signatureInfos), $changed->certificates]);
        self::equal(self::TEXT, $session->verify(new SignedData(bytes: $changed->bytes), options: $this->struct)->content->bytes);
        self::fails(0x1018, 'OFFLINE_MODE', fn () => $session->augmentCms(new SignedData(bytes: $byHash, content: self::TEXT), SignatureFormat::CADES_T, options: new AugmentOptions()));
    }

    public function testCmsTwoPass(): void
    {
        $session = $this->session();
        $this->open($session, 'dstu4145-m257');
        [$certId, $time, $algo] = [$this->certs['dstu4145-m257']['certId'], new DateTimeImmutable('2023-06-01T13:20:30+03:00'), SignAlgo::DSTU4145_KUPYNA256];
        $step1 = $session->buildCmsStep1(
            $session->digest(hashAlgo: HashAlgo::KUPYNA256, bytes: self::TEXT)->bytes, digestAlgo: HashAlgo::KUPYNA256, signingTime: $time, certId: $certId, includeSigningCert: true,
        );
        $signed = $session->buildCmsStep2(
            $step1->bytes, SignatureFormat::CADES_BES, $algo, $this->raw($session, $algo, $step1->digestBytes, true), HashAlgo::KUPYNA256,
            certId: $certId, contentBytes: self::TEXT, includeCert: true, options: $this->unchecked,
        );
        $info = $this->info($session, new SignedData(bytes: $signed->bytes));
        self::equal(['1.2.840.113549.1.7.1', $time, $time, SignatureStatus::TOTAL_VALID], [$step1->contentType, $step1->signingTime, $info->signingTime, $info->status]);
    }

    public function testRevocationFreshness(): void
    {
        $session = $this->session();
        $this->open($session, 'dstu4145-m257');
        [$certId, $algo] = [$this->certs['dstu4145-m257']['certId'], SignAlgo::DSTU4145_KUPYNA256];
        $step1 = $session->buildCmsStep1(
            $session->digest(hashAlgo: HashAlgo::KUPYNA256, bytes: self::TEXT)->bytes, digestAlgo: HashAlgo::KUPYNA256, certId: $certId, includeSigningCert: true,
        );
        $value = $this->raw($session, $algo, $step1->digestBytes, true);
        $sign = fn (?SignOptions $options): string => $this->sign($session, $algo, $options);
        $step2 = fn (?SignOptions $options): string => $session->buildCmsStep2(
            $step1->bytes, SignatureFormat::CADES_BES, $algo, $value, HashAlgo::KUPYNA256, certId: $certId, options: $options,
        )->bytes;
        foreach ([$sign, $step2] as $signed) {
            self::true($signed(null) !== '');
            self::fails(0x1005, 'INVALID_PARAMETER', fn () => $signed(new SignOptions(revocationFreshness: 86401)));
            self::fails(0x1005, 'INVALID_PARAMETER', fn () => $signed(new SignOptions(ignoreCertStatus: true, revocationFreshness: 0)));
        }
    }

    public function testRevocationFreshnessOfXadesInTwoPasses(): void
    {
        $session = $this->session();
        $this->open($session, 'dstu4145-m257');
        [$algo, $files] = [SignAlgo::DSTU4145_GOST34311, [new XadesData(bytes: '<doc/>', uri: 'document.xml')]];
        $step1 = $session->buildXadesStep1($this->certs['dstu4145-m257']['certId'], $algo, packaging: XadesPackaging::DETACHED, references: $files);
        $value = $this->raw($session, $algo, $step1->digestBytes, true);
        $step2 = fn (?SignOptions $options): string => $session->buildXadesStep2($step1->bytes, $step1->signatureId, $value, references: $files, options: $options)->bytes;
        self::true($step2(null) !== '');
        self::fails(0x1005, 'INVALID_PARAMETER', fn () => $step2(new SignOptions(revocationFreshness: 86401)));
        self::fails(0x1005, 'INVALID_PARAMETER', fn () => $step2(new SignOptions(ignoreCertStatus: true, revocationFreshness: 0)));
    }

    public function testXades(): void
    {
        $session = $this->session();
        $this->open($session, 'dstu4145-m257');
        [$xml, $algo] = ['<doc><b>текст</b></doc>', SignAlgo::DSTU4145_GOST34311];
        $check = fn (string $document, ?array $references = null): object => $this->info($session, new SignedData(bytes: $document, references: $references));
        $signed = $session->sign(new SignParams(SignatureFormat::XADES_B_B, signAlgo: $algo), [new DataToSign(bytes: $xml)], $this->unchecked)->signatures[0]->bytes;
        $info = $check($signed);
        self::equal([SignatureStatus::TOTAL_VALID, SignatureFormat::XADES_B_B, 1, 'DOCUMENT', VerifyStatus::VALID], [$info->status, $info->signatureFormat, count($info->references), $info->references[0]->scope, $info->references[0]->status]);
        self::equal(SignatureStatus::TOTAL_FAILED, $check(str_replace('текст', 'тексТ', $signed))->status);

        file_put_contents($this->work . '/document.txt', self::TEXT);
        $files = [new XadesData(file: $this->work . '/document.txt', uri: 'document.txt', mimeType: 'text/plain'), new XadesData(bytes: $xml, uri: 'document.xml')];
        $step1 = $session->buildXadesStep1($this->certs['dstu4145-m257']['certId'], $algo, packaging: XadesPackaging::DETACHED, references: $files);
        self::equal($step1->digestBytes, $session->digest(hashAlgo: HashAlgo::GOST34311, bytes: $step1->signedInfo)->bytes);
        $signed = $session->buildXadesStep2($step1->bytes, $step1->signatureId, $this->raw($session, $algo, $step1->digestBytes, true), references: $files, options: $this->unchecked)->bytes;
        $info = $check($signed, $files);
        self::equal(SignatureStatus::TOTAL_VALID, $info->status);
        self::equal([['EXTERNAL', 'document.txt', 'text/plain'], ['EXTERNAL', 'document.xml', 'application/octet-stream']], array_map(static fn ($r) => [$r->scope, $r->uri, $r->mimeType], $info->references));
        self::equal([VerifyStatus::VALID, VerifyStatus::INVALID], array_column($check($signed, [$files[0], new XadesData(bytes: self::TEXT, uri: 'document.xml')])->references, 'status'));
        $digest = $session->digest(hashAlgo: HashAlgo::GOST34311, bytes: self::TEXT)->bytes;
        foreach ([[HashAlgo::GOST34311, VerifyStatus::VALID], [HashAlgo::SHA256, VerifyStatus::INDETERMINATE]] as [$hashAlgo, $status]) {
            $byHash = new XadesData(bytes: $digest, uri: 'document.txt', isDigest: true, digestAlgo: $hashAlgo);
            self::equal([$status, VerifyStatus::VALID], array_column($check($signed, [$byHash, $files[1]])->references, 'status'));
        }
        $report = $this->etsi($session, new SignedData(bytes: $signed, references: [...$files, new XadesData(bytes: self::TEXT, uri: 'other.txt')]))->report;
        self::equal([VerifyStatus::VALID, VerifyStatus::VALID], array_column($report->references, 'status'));
        self::true(in_array('THE GIVEN DATA ARE NOT NAMED BY A SIGNATURE AND ARE NOT USED', $report->warnings, true));
        self::fails(0x1018, 'OFFLINE_MODE', fn () => $session->augmentXades(new SignedData(bytes: $signed, references: $files), SignatureFormat::XADES_B_T));
    }

    public function testEncryption(): void
    {
        $session = $this->session();
        $names = ['dstu4145-encryption', 'dstu8961-1', 'ecdh-p256', 'x25519', 'rsa-2048-encryption', 'ml-kem-768'];
        $recipients = array_map(fn (string $name) => new EncryptRecipient(certId: $this->certs[$name]['certId']), $names);
        $encrypted = $session->encrypt(new ContentToEncrypt(bytes: self::TEXT), $recipients)->bytes;
        foreach ($names as $name) {
            $this->open($session, $name);
            self::equal(self::TEXT, $session->decrypt(bytes: $encrypted)->content->bytes);
            $session->closeStorage();
        }

        [$source, $box, $opened] = [$this->data . '/test-fox.txt', $this->work . '/fox.p7e', $this->work . '/fox.txt'];
        $result = $session->encrypt(
            new ContentToEncrypt(file: $source, type: '1.2.3.4', encryptionAlgo: CipherAlgo::DSTU7624_CFB), [$recipients[0]],
            unprotectedAttrs: [new AttributeInfo(type: '1.2.3.6', bytes: self::ATTRIBUTE)], output: new DataOutput(file: $box),
        );
        self::equal([null, filesize($box)], [$result->bytes, $result->size]);
        $this->open($session, $names[0]);
        $found = $session->decrypt(file: $box, output: new DataOutput(file: $opened), options: new DecryptOptions(returnEncryptedContent: true, returnEncryptionKey: true));
        self::equal(file_get_contents($source), file_get_contents($opened));
        self::equal(['1.2.3.4', null, 32, 1], [$found->content->type, $found->content->bytes, strlen($found->encryptedContent->dataEncryptionKey), count($found->recipientKeys)]);
        self::equal(null, $session->decrypt(file: $box, options: new DecryptOptions(noDecrypt: true))->content->bytes);
    }

    public function testKeyAlgorithms(): void
    {
        $session = $this->session();
        $open = fn (string $password, StorageMode $mode) => $session->openStorage('PKCS12', $this->work . '/new.p12', password: $password, mode: $mode);
        $open(self::PASSWORD, StorageMode::CREATE);
        $items = [
            [KeyAlgo::DSTU4145, KeyParameter::M257_PB, SignAlgo::DSTU4145_KUPYNA256], [KeyAlgo::ECDSA, KeyParameter::P384, SignAlgo::ECDSA_SHA3_384],
            [KeyAlgo::RSA, KeyParameter::RSA_2048, SignAlgo::RSA_PKCS1_SHA512_256], [KeyAlgo::SM2, KeyParameter::SM2, SignAlgo::SM2_SM3],
            [KeyAlgo::ED25519, null, SignAlgo::ED25519], [KeyAlgo::ED448, null, SignAlgo::ED448], [KeyAlgo::DSTU9212_256_128, null, SignAlgo::DSTU9212_256_128],
            [KeyAlgo::X25519, null, null], [KeyAlgo::ML_KEM_768, null, null], [KeyAlgo::DSTU8961_256_128, null, null],
        ];
        foreach ($items as [$algo, $parameter, $signAlgo]) {
            $label = 'Ключ ' . Algorithms::displayName($algo);
            $id = $session->createKey($algo, parameterId: $parameter, label: $label);
            $key = array_column($session->listKeys(), null, 'id')[$id];
            self::equal([$algo, $parameter, $label], [Algorithms::keyAlgo($key->mechanismId, $key->parameterId), $key->parameterId ?: null, $key->label]);
            self::equal(in_array($algo, [KeyAlgo::ML_KEM_768, KeyAlgo::DSTU8961_256_128], true), Algorithms::isKem($algo));
            if ($signAlgo !== null) {
                $request = $session->verifyCsr($session->getCsr(signAlgo: $signAlgo));
                self::equal([VerifyStatus::VALID, $signAlgo], [$request->statusSignature, Algorithms::signAlgo($request->signatureInfo->algorithm)]);
                $details = PublicKeyDetails::of($request->subjectPublicKeyInfo);
                self::equal([$algo, $parameter], [$details->algo, $details->parameter]);
            }
        }
        $session->changePassword('newpassword');
        $session->closeStorage();
        self::fails(0x040B, 'INVALID_MAC', fn () => $open(self::PASSWORD, StorageMode::RO));
        $open('newpassword', StorageMode::RW);
        self::equal(count($items), count($session->listKeys()));

        $id = $session->createKey(KeyAlgo::ECDSA, parameterId: KeyParameter::P256);
        [$plain, $encrypted] = [$session->exportKey(), $session->exportKey(password: 'keypassword', cipher: CipherAlgo::AES256_CBC, iterations: 2000)];
        self::equal([null, CipherAlgo::AES256_CBC, 2000], [$plain->cipher, $encrypted->cipher, $encrypted->iterations]);
        foreach ([[$plain->bytes, null], [$encrypted->bytes, 'keypassword']] as [$bytes, $password]) {
            $session->deleteKey($id);
            self::equal($id, $session->importKey($bytes, password: $password, label: 'again'));
        }
        $session->keyState();
    }

    public function testCsrTwoPass(): void
    {
        $session = $this->session();
        $this->open($session, 'dstu4145-m257');
        $key = $session->certInfo(bytes: $this->cert('dstu4145-m257'))->subjectPublicKeyInfo;
        $step1 = $session->buildCsrStep1(new CsrPublicKey(algorithm: $key->algorithm, parameters: $key->parameters, publicKey: $key->publicKey), digestAlgo: HashAlgo::KUPYNA256);
        $request = $session->buildCsrStep2($step1->bytes, SignAlgo::DSTU4145_KUPYNA256, $this->raw($session, SignAlgo::DSTU4145_KUPYNA256, $step1->digestBytes, true));
        self::equal(VerifyStatus::VALID, $session->verifyCsr($request)->statusSignature);
    }

    public function testCertificatesAndCrls(): void
    {
        $session = $this->session(crls: false);
        $part = $session->listCerts(showCertInfos: true, offset: 1, pageSize: 2);
        self::equal([1, 2, 2, count($session->listCerts()->certIds)], [$part->offset, $part->pageSize, count($part->certInfos), $part->count]);
        [$name, $id, $ca, $crl] = ['dstu4145-m257', $this->certs['dstu4145-m257']['certId'], $this->cert('ca-dstu'), $this->read('crls/ca-dstu.crl')];
        $added = $session->addCert(bundle: $session->generateCertBundle(certificates: [$ca, $this->cert($name)], crls: [$crl]));
        self::equal([2, 0, false], [count($added), $added[0]->errorCode, $added[0]->isUnique]);
        $session->removeCert(certId: $id);
        self::fails(0x1041, 'CERT_NOT_FOUND', fn () => $session->getCert($id));
        $added = $session->addCert(certificates: [$this->cert($name), "\x30\x00"]);
        self::equal([true, $id, true], [$added[0]->isUnique, $added[0]->certId, $added[1]->errorCode !== 0]);
        self::equal($this->cert($name), $session->getCert($id));
        self::equal(VerifyStatus::VALID, $session->verifyCert(certId: $id)->statusSignature);

        $byCrl = static fn (string $id) => $session->verifyCert(certId: $id, validationType: CertValidationType::CRL);
        self::true(self::fails(0x1053, 'CRL_NOT_FOUND', static fn () => $byCrl($id))->details->expectedCrls !== []);
        $crlId = $session->addCrl($crl)->crlId;
        self::equal([$crlId], $session->listCrls()->crlIds);
        self::equal($session->crlInfo(bytes: $crl)->crlNumber, $session->crlInfo(crlId: $crlId, showRevokedCerts: false)->crlNumber);
        $session->addCrl($this->read('crls/root.crl'));
        self::equal(CertStatus::GOOD, $byCrl($id)->validateByCRL->status);
        $revoked = $byCrl($this->certs["$name-revoked"]['certId'])->validateByCRL;
        self::equal([CertStatus::REVOKED, '2026', true], [$revoked->status, $revoked->revocationTime->format('Y'), $revoked->revocationReason !== null]);
        $session->removeCrl(crlId: $crlId);
        self::equal(1, $session->listCrls()->count);

        $info = $session->certInfo(certId: $id);
        $ocsp = $session->certStatusByOcsp($info->serialNumber, issuerCertId: $this->certs['ca-dstu']['certId'], nonceLen: 16);
        self::equal([true, null], [$ocsp->requestBytes !== null, $ocsp->bytes]);

        $details = CertificateDetails::of($info);
        self::equal([KeyAlgo::DSTU4145, KeyParameter::M257_PB, true, $this->certs[$name]['keyId'], true], [$details->key->algo, $details->key->parameter, $details->signatureAlgo instanceof SignAlgo, $details->subjectKeyIdentifier, $details->keyUsage->digitalSignature]);
        $rsa = CertificateDetails::of($session->certInfo(certId: $this->certs['rsa-2048']['certId']))->key;
        self::equal([KeyAlgo::RSA, KeyParameter::RSA_2048, 2048], [$rsa->algo, $rsa->parameter, $rsa->bits]);
    }

    public function testSearchCerts(): void
    {
        $session = $this->session(caches: false, offline: false);
        file_put_contents($this->work . '/bundle.p7b', $session->generateCertBundle(certificates: [$this->cert('rsa-2048')]));
        [$port, $deadPort] = array_map(static function (): int {
            $socket = stream_socket_server('tcp://127.0.0.1:0');
            return (int) substr(strrchr(stream_socket_get_name($socket, false), ':'), 1);
        }, [1, 2]);
        $log = ['file', $this->work . '/server.log', 'w'];
        $server = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", __DIR__ . '/cmp-server.php'], [1 => $log, 2 => $log], $pipes, null, ['CMP_BUNDLE' => $this->work . '/bundle.p7b'] + getenv());
        try {
            while (!str_contains(file_get_contents($this->work . '/server.log'), 'started')) {
                usleep(50000);
            }
            [$other, $found, $dead, $keyIds] = ["http://127.0.0.1:$port/other", "http://127.0.0.1:$port/found", "http://127.0.0.1:$deadPort/", [$this->certs['rsa-2048']['keyId']]];
            $result = $session->searchCerts([$other, $dead, $found], $keyIds);
            self::equal([$found, null, 1, $this->certs['rsa-2048']['certId'], true], [$result->url, $result->notAnswered, count($result->added), $result->added[0]->certId, $result->added[0]->isUnique]);
            $result = $session->searchCerts([$other, $dead], $keyIds);
            self::equal([[], null, [$dead]], [$result->added, $result->url, $result->notAnswered]);
            self::fails(0x1002, 'CONNECTION_ERROR', fn () => $session->searchCerts([$dead], $keyIds));
        } finally {
            proc_terminate($server);
            proc_close($server);
        }
    }

    public function testLibrary(): void
    {
        $session = $this->session();
        $version = $session->version();
        self::true(!in_array('', [$version->name, $version->version, $version->uapkicVersion, $version->uapkifVersion], true));
        $result = $session->selfTest();
        self::true($result->passed && count($result->algorithms) > 10);
        self::equal(count($result->algorithms), count($session->selfTest(run: false)->algorithms));
        self::equal(32, strlen($session->randomBytes(32)));
        $fox = $this->data . '/test-fox.txt';
        self::equal(hash_file('sha256', $fox, true), $session->digest(hashAlgo: HashAlgo::SHA256, file: $fox)->bytes);
        $found = $session->digest(signAlgo: SignAlgo::ECDSA_SHA256, bytes: self::TEXT);
        self::equal([HashAlgo::SHA256, hash('sha256', self::TEXT, true), false], [$found->hashAlgo, $found->bytes, $found->messageRepresentative]);
    }

    public function testAsn1(): void
    {
        $session = $this->session();
        $items = [
            new Asn1Item(tag: 'BOOLEAN', value: true), new Asn1Item(tag: 'INTEGER', integer: 5), new Asn1Item(tag: 'OCTET_STRING', value: base64_encode(self::TEXT)),
            new Asn1Item(tag: 'NULL'), new Asn1Item(tag: 'OID', value: '1.2.840.113549.1.7.1'), new Asn1Item(tag: 'UTF8_STRING', value: 'Її "тест"'),
            new Asn1Item(tag: 'UTC_TIME', value: '2026-12-29 10:20:30'),
        ];
        $encoded = $session->asn1Encode($items);
        self::equal("\x02\x01\x05", $encoded[1]->bytes);
        $decoded = $session->asn1Decode(array_map(static fn ($item) => new Asn1Data(bytes: $item->bytes), $encoded));
        [$items[1]->value, $items[6]->integer] = ['BQ==', 1798539630000]; // these are given both ways
        $values = static fn (object $item): array => [$item->tag, $item->value, $item->integer];
        self::equal(array_map($values, $items), array_map($values, $decoded));
        self::equal(true, $session->asn1Decode([new Asn1Data(bytes: "\x02\x05\x01")])[0]->error);
    }

    public function testNames(): void
    {
        self::equal(['ДСТУ 4145', 'DSTU 4145', '1.2.3'], [Algorithms::displayName(KeyAlgo::DSTU4145), Algorithms::displayName(KeyAlgo::DSTU4145, 'en'), Algorithms::displayName('1.2.3')]);
        self::equal([true, true, false], array_map(Algorithms::signsMessage(...), [SignAlgo::ED25519, SignAlgo::ML_DSA_44, SignAlgo::ECDSA_SHA256]));
    }

    public function testWrongType(): void
    {
        try {
            $this->session()->sign(new SignParams(SignatureFormat::RAW), [new SignedData(bytes: self::TEXT)]);
        } catch (TypeError) {
            return;
        }
        throw new RuntimeException('TypeError is expected');
    }
}
