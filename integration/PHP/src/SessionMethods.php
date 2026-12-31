<?php

// Generated from integration/api/uapki-api.json by generate.py: do not edit

declare(strict_types=1);

namespace Uapki;

/** All the methods of the library */
abstract class SessionMethods extends MemoryMethods
{
    /**
     * Storage providers (PROVIDERS)
     *
     * @return list<CmProvider>
     * @throws UapkiException
     */
    public function listProviders(): array
    {
        return $this->call('PROVIDERS', [], 'providers: CmProvider[]');
    }

    /**
     * Storages of a provider (STORAGES)
     *
     * @param string $provider Identifier of the provider, e.g. "PKCS11"
     * @return list<KeyStorage>
     * @throws UapkiException
     */
    public function listStorages(string $provider): array
    {
        return $this->call('STORAGES', ['provider' => [$provider, 'string']], 'storages: KeyStorage[]');
    }

    /**
     * Information about a storage (STORAGE_INFO)
     *
     * @param string $provider Identifier of the provider
     * @param string $storage Identifier of the storage
     * @throws UapkiException
     */
    public function storageInfo(string $provider, string $storage): KeyStorage
    {
        return $this->call('STORAGE_INFO', ['provider' => [$provider, 'string'], 'storage' => [$storage, 'string']], 'KeyStorage');
    }

    /**
     * Opens a key storage (OPEN)
     *
     * @param string $provider "PKCS12" (files) or "PKCS11" (devices)
     * @param string $storage File name, "file://memory" or serial number of the device
     * @param string|null $password Password
     * @param StorageMode|string|null $mode RW by default
     * @param string|null $username User; depends on the provider
     * @param OpenParams|null $openParams Additional parameters
     * @throws UapkiException
     */
    public function openStorage(
        string $provider,
        string $storage,
        ?string $password = null,
        StorageMode|string|null $mode = null,
        ?string $username = null,
        ?OpenParams $openParams = null,
    ): KeyStorageInfo {
        return $this->call('OPEN', [
            'provider' => [$provider, 'string'],
            'storage' => [$storage, 'string'],
            'password' => [$password, 'string?'],
            'mode' => [$mode, 'StorageMode?'],
            'username' => [$username, 'string?'],
            'openParams' => [$openParams, 'OpenParams?'],
        ], 'KeyStorageInfo');
    }

    /**
     * Closes the storage (CLOSE)
     *
     * @throws UapkiException
     */
    public function closeStorage(): void
    {
        $this->call('CLOSE', []);
    }

    /**
     * Keys of the storage (KEYS)
     *
     * @param bool|null $returnPublicKey Return the public keys; false by default
     * @return list<Key>
     * @throws UapkiException
     */
    public function listKeys(?bool $returnPublicKey = null): array
    {
        return $this->call('KEYS', ['returnPublicKey' => [$returnPublicKey, 'bool?']], 'keys: Key[]');
    }

    /**
     * Selects the key for the next operations: by its identifier or by its certificate (SELECT_KEY)
     *
     * @param string|null $id Key identifier
     * @param string|null $certId Certificate in the cache
     * @throws UapkiException
     */
    public function selectKey(?string $id = null, ?string $certId = null): Key
    {
        return $this->call('SELECT_KEY', ['id' => [$id, 'hex?'], 'certId' => [$certId, 'string?']], 'Key');
    }

    /**
     * State of the selected key (KEY_STATE)
     *
     * @throws UapkiException
     */
    public function keyState(): KeyState
    {
        return $this->call('KEY_STATE', [], 'KeyState');
    }

    /**
     * Creates a key and selects it (CREATE_KEY)
     *
     * @param KeyAlgo|string $mechanismId Key algorithm
     * @param KeyParameter|string|null $parameterId Curve or length of an RSA key
     * @param string|null $label Label
     * @param string|null $application Label of the application
     * @param string|null $pivSlot PIV slot: "9A", "9C", "9D" or "9E"
     * @param KeyFlags|null $flags Purpose of the key
     * @throws UapkiException
     */
    public function createKey(
        KeyAlgo|string $mechanismId,
        KeyParameter|string|null $parameterId = null,
        ?string $label = null,
        ?string $application = null,
        ?string $pivSlot = null,
        ?KeyFlags $flags = null,
    ): string {
        return $this->call('CREATE_KEY', [
            'mechanismId' => [$mechanismId, 'KeyAlgo'],
            'parameterId' => [$parameterId, 'KeyParameter?'],
            'label' => [$label, 'string?'],
            'application' => [$application, 'string?'],
            'pivSlot' => [$pivSlot, 'string?'],
            'flags' => [$flags, 'KeyFlags?'],
        ], 'id: hex');
    }

    /**
     * Selected key as PKCS #8; with a password it is encrypted (EXPORT_KEY)
     *
     * @param string|null $password Password
     * @param CipherAlgo|string|null $cipher Encryption algorithm
     * @param string|null $kdf Function of PBKDF2 (OID)
     * @param int|null $iterations Number of iterations; 10000 by default, at least 1000
     * @throws UapkiException
     */
    public function exportKey(
        ?string $password = null,
        CipherAlgo|string|null $cipher = null,
        ?string $kdf = null,
        ?int $iterations = null,
    ): ExportedKey {
        return $this->call('EXPORT_KEY', [
            'password' => [$password, 'string?'],
            'cipher' => [$cipher, 'CipherAlgo?'],
            'kdf' => [$kdf, 'string?'],
            'iterations' => [$iterations, 'int?'],
        ], 'ExportedKey');
    }

    /**
     * Writes a key (PKCS #8) to the storage and selects it (IMPORT_KEY)
     *
     * @param string $bytes PrivateKeyInfo or EncryptedPrivateKeyInfo
     * @param string|null $password Password of an encrypted key
     * @param string|null $label Label
     * @param KeyFlags|null $flags Purpose of the key
     * @throws UapkiException
     */
    public function importKey(
        string $bytes,
        ?string $password = null,
        ?string $label = null,
        ?KeyFlags $flags = null,
    ): string {
        return $this->call('IMPORT_KEY', [
            'bytes' => [$bytes, 'bytes'],
            'password' => [$password, 'string?'],
            'label' => [$label, 'string?'],
            'flags' => [$flags, 'KeyFlags?'],
        ], 'id: hex');
    }

    /**
     * Deletes a key (DELETE_KEY)
     *
     * @param string $id Key identifier
     * @throws UapkiException
     */
    public function deleteKey(string $id): void
    {
        $this->call('DELETE_KEY', ['id' => [$id, 'hex']]);
    }

    /**
     * Certificate request signed by the selected key (GET_CSR)
     *
     * @param SignAlgo|string|null $signAlgo Signature algorithm; by the key by default
     * @param string|null $signAlgoParams Its parameters (DER)
     * @param string|null $subject Subject (DER of Name)
     * @param string|null $attributes Requested extensions (DER of Extensions)
     * @param bool|null $ignoreProviderGetCsr Do not use the function of the storage provider
     * @throws UapkiException
     */
    public function getCsr(
        SignAlgo|string|null $signAlgo = null,
        ?string $signAlgoParams = null,
        ?string $subject = null,
        ?string $attributes = null,
        ?bool $ignoreProviderGetCsr = null,
    ): string {
        return $this->call('GET_CSR', [
            'signAlgo' => [$signAlgo, 'SignAlgo?'],
            'signAlgoParams' => [$signAlgoParams, 'bytes?'],
            'subject' => [$subject, 'bytes?'],
            'attributes' => [$attributes, 'bytes?'],
            'ignoreProviderGetCsr' => [$ignoreProviderGetCsr, 'bool?'],
        ], 'bytes: bytes');
    }

    /**
     * Certificate request for a key outside the library, first pass: what the key signs (BUILD_CSR_2PASS)
     *
     * @param CsrPublicKey $subjectPublicKeyInfo Public key
     * @param string|null $subject Subject (DER of Name)
     * @param ExtensionRequest|null $extensionRequest Requested extensions
     * @param HashAlgo|string|null $digestAlgo Hash algorithm of digestBytes of the result
     * @throws UapkiException
     */
    public function buildCsrStep1(
        CsrPublicKey $subjectPublicKeyInfo,
        ?string $subject = null,
        ?ExtensionRequest $extensionRequest = null,
        HashAlgo|string|null $digestAlgo = null,
    ): TwoPassTbs {
        return $this->call('BUILD_CSR_2PASS.step1', [
            'subject' => [$subject, 'bytes?'],
            'subjectPublicKeyInfo' => [$subjectPublicKeyInfo, 'CsrPublicKey'],
            'extensionRequest' => [$extensionRequest, 'ExtensionRequest?'],
            'digestAlgo' => [$digestAlgo, 'HashAlgo?'],
        ], 'TwoPassTbs');
    }

    /**
     * Certificate request for a key outside the library, second pass: the result with the signature (BUILD_CSR_2PASS)
     *
     * @param string $bytes What was signed: bytes of the first pass
     * @param SignAlgo|string $signAlgo Signature algorithm
     * @param string $signBytes Signature
     * @param string|null $signAlgoParams Its parameters (DER)
     * @throws UapkiException
     */
    public function buildCsrStep2(
        string $bytes,
        SignAlgo|string $signAlgo,
        string $signBytes,
        ?string $signAlgoParams = null,
    ): string {
        return $this->call('BUILD_CSR_2PASS.step2', [
            'bytes' => [$bytes, 'bytes'],
            'signAlgo' => [$signAlgo, 'SignAlgo'],
            'signAlgoParams' => [$signAlgoParams, 'bytes?'],
            'signBytes' => [$signBytes, 'bytes'],
        ], 'bytes: bytes');
    }

    /**
     * Verifies a certificate request (VERIFY_CSR)
     *
     * @param string $bytes Certificate request
     * @throws UapkiException
     */
    public function verifyCsr(string $bytes): VerifyCsrInfo
    {
        return $this->call('VERIFY_CSR', ['bytes' => [$bytes, 'bytes']], 'VerifyCsrInfo');
    }

    /**
     * Changes the password of the storage (CHANGE_PASSWORD)
     *
     * @param string $newPassword New password
     * @throws UapkiException
     */
    public function changePassword(string $newPassword): void
    {
        $this->call('CHANGE_PASSWORD', ['newPassword' => [$newPassword, 'string']]);
    }

    /**
     * Prepares the selected key for use; most storages do not need it (INIT_KEY_USAGE)
     *
     * @param array<string, mixed> $parameters
     * @throws UapkiException
     */
    public function initKeyUsage(array $parameters = []): void
    {
        $this->call('INIT_KEY_USAGE', array_map(static fn (mixed $value): array => [$value, 'any'], $parameters));
    }

    /**
     * Signs with the selected key (SIGN)
     *
     * @param SignParams $signParams Parameters of the signatures
     * @param list<DataToSign> $dataTbs Data: a signature is made for each element
     * @param SignOptions|null $options Options
     * @throws UapkiException
     */
    public function sign(SignParams $signParams, array $dataTbs, ?SignOptions $options = null): SignResult
    {
        return $this->call('SIGN', [
            'signParams' => [$signParams, 'SignParams'],
            'dataTbs' => [$dataTbs, 'DataToSign[]'],
            'options' => [$options, 'SignOptions?'],
        ], 'SignResult');
    }

    /**
     * CMS or CAdES signature by a key outside the library, first pass: what the key signs (BUILD_CMS_2PASS)
     *
     * @param string $messageDigest Hash of the content
     * @param HashAlgo|string|null $digestAlgo Hash algorithm
     * @param string|null $digestAlgoParams Its parameters (DER)
     * @param string|null $contentType Content type (OID); data by default
     * @param bool|null $includeTime Add the time of the computer; false by default
     * @param \DateTimeImmutable|null $signingTime Add this signing time
     * @param string|null $certId Certificate of the signer in the cache
     * @param bool|null $includeSigningCert Add signing-certificate-v2, mandatory for CAdES; false by default
     * @param bool|null $includeContentTS Add a content time-stamp; false by default
     * @param list<AttributeInfo>|null $signedAttributes Other signed attributes
     * @throws UapkiException
     */
    public function buildCmsStep1(
        string $messageDigest,
        HashAlgo|string|null $digestAlgo = null,
        ?string $digestAlgoParams = null,
        ?string $contentType = null,
        ?bool $includeTime = null,
        ?\DateTimeImmutable $signingTime = null,
        ?string $certId = null,
        ?bool $includeSigningCert = null,
        ?bool $includeContentTS = null,
        ?array $signedAttributes = null,
    ): TwoPassTbs {
        return $this->call('BUILD_CMS_2PASS.step1', [
            'digestAlgo' => [$digestAlgo, 'HashAlgo?'],
            'digestAlgoParams' => [$digestAlgoParams, 'bytes?'],
            'contentType' => [$contentType, 'string?'],
            'messageDigest' => [$messageDigest, 'bytes'],
            'includeTime' => [$includeTime, 'bool?'],
            'signingTime' => [$signingTime, 'time?'],
            'certId' => [$certId, 'string?'],
            'includeSigningCert' => [$includeSigningCert, 'bool?'],
            'includeContentTS' => [$includeContentTS, 'bool?'],
            'signedAttributes' => [$signedAttributes, 'AttributeInfo[]?'],
        ], 'TwoPassTbs');
    }

    /**
     * CMS or CAdES signature by a key outside the library, second pass: the result with the signature
     * (BUILD_CMS_2PASS)
     *
     * @param string $bytes Signed attributes: bytes of the first pass
     * @param SignatureFormat|string $signatureFormat Format of the result
     * @param SignAlgo|string $signAlgo Signature algorithm
     * @param string $signBytes Signature
     * @param HashAlgo|string $digestAlgo Hash algorithm
     * @param string|null $signAlgoParams Its parameters (DER)
     * @param string|null $digestAlgoParams Its parameters (DER)
     * @param string|null $certId Certificate of the signer in the cache; mandatory for CAdES
     * @param string|null $keyId CMS: key identifier
     * @param string|null $contentBytes Content, if it goes into the signature
     * @param bool|null $includeCert Add the certificate of the signer; false by default
     * @param list<AttributeInfo>|null $unsignedAttributes Unsigned attributes
     * @param SignOptions|null $options Options
     * @throws UapkiException
     */
    public function buildCmsStep2(
        string $bytes,
        SignatureFormat|string $signatureFormat,
        SignAlgo|string $signAlgo,
        string $signBytes,
        HashAlgo|string $digestAlgo,
        ?string $signAlgoParams = null,
        ?string $digestAlgoParams = null,
        ?string $certId = null,
        ?string $keyId = null,
        ?string $contentBytes = null,
        ?bool $includeCert = null,
        ?array $unsignedAttributes = null,
        ?SignOptions $options = null,
    ): SignedDocument {
        return $this->call('BUILD_CMS_2PASS.step2', [
            'bytes' => [$bytes, 'bytes'],
            'signatureFormat' => [$signatureFormat, 'SignatureFormat'],
            'signAlgo' => [$signAlgo, 'SignAlgo'],
            'signAlgoParams' => [$signAlgoParams, 'bytes?'],
            'signBytes' => [$signBytes, 'bytes'],
            'digestAlgo' => [$digestAlgo, 'HashAlgo'],
            'digestAlgoParams' => [$digestAlgoParams, 'bytes?'],
            'certId' => [$certId, 'string?'],
            'keyId' => [$keyId, 'hex?'],
            'contentBytes' => [$contentBytes, 'bytes?'],
            'includeCert' => [$includeCert, 'bool?'],
            'unsignedAttributes' => [$unsignedAttributes, 'AttributeInfo[]?'],
            'options' => [$options, 'SignOptions?'],
        ], 'SignedDocument');
    }

    /**
     * XAdES signature by a key outside the library, first pass: what the key signs (BUILD_XADES_2PASS)
     *
     * @param string $certId Certificate of the signer in the cache
     * @param SignAlgo|string $signAlgo Signature algorithm
     * @param XadesPackaging|string|null $packaging Place of the signature; ENVELOPED by default
     * @param HashAlgo|string|null $digestAlgo Hash algorithm of the references
     * @param \DateTimeImmutable|null $signingTime Signing time; the time of the computer by default
     * @param bool|null $envelopedSignatureTransform ENVELOPED: exclude the signature by the enveloped-signature
     *     transform, not by XPath Filter 2.0; false by default
     * @param bool|null $includeContentTS Add a content time-stamp; false by default
     * @param SignaturePolicyParams|null $signaturePolicy Signature policy
     * @param string|null $bytes The data
     * @param string|null $file The data: a file
     * @param \FFI\CData|null $ptr The data: an address in the memory of the process, with size
     * @param int|null $size The data: number of bytes at ptr
     * @param string|null $uri URI of the data in the signature
     * @param string|null $mimeType MIME type of the data
     * @param bool|null $isDigest bytes is the hash of the data; false by default
     * @param list<XadesData>|null $references Several documents under one signature, in place of the data above
     * @throws UapkiException
     */
    public function buildXadesStep1(
        string $certId,
        SignAlgo|string $signAlgo,
        XadesPackaging|string|null $packaging = null,
        HashAlgo|string|null $digestAlgo = null,
        ?\DateTimeImmutable $signingTime = null,
        ?bool $envelopedSignatureTransform = null,
        ?bool $includeContentTS = null,
        ?SignaturePolicyParams $signaturePolicy = null,
        ?string $bytes = null,
        ?string $file = null,
        ?\FFI\CData $ptr = null,
        ?int $size = null,
        ?string $uri = null,
        ?string $mimeType = null,
        ?bool $isDigest = null,
        ?array $references = null,
    ): XadesTbs {
        return $this->call('BUILD_XADES_2PASS.step1', [
            'certId' => [$certId, 'string'],
            'signAlgo' => [$signAlgo, 'SignAlgo'],
            'packaging' => [$packaging, 'XadesPackaging?'],
            'digestAlgo' => [$digestAlgo, 'HashAlgo?'],
            'signingTime' => [$signingTime, 'time?'],
            'envelopedSignatureTransform' => [$envelopedSignatureTransform, 'bool?'],
            'includeContentTS' => [$includeContentTS, 'bool?'],
            'signaturePolicy' => [$signaturePolicy, 'SignaturePolicyParams?'],
            'bytes' => [$bytes, 'bytes?'],
            'file' => [$file, 'string?'],
            'ptr' => [$ptr, 'address?'],
            'size' => [$size, 'int?'],
            'uri' => [$uri, 'string?'],
            'mimeType' => [$mimeType, 'string?'],
            'isDigest' => [$isDigest, 'bool?'],
            'references' => [$references, 'XadesData[]?'],
        ], 'XadesTbs');
    }

    /**
     * XAdES signature by a key outside the library, second pass: the result with the signature (BUILD_XADES_2PASS)
     *
     * @param string $bytes Document of the first pass
     * @param string $signatureId signatureId of the first pass
     * @param string $signBytes Signature
     * @param SignatureFormat|string|null $signatureFormat Format of the result; XAdES-B-B by default
     * @param string|null $content DETACHED: the data
     * @param string|null $file DETACHED: the data, a file
     * @param list<XadesData>|null $references DETACHED: the documents
     * @param SignOptions|null $options Options
     * @throws UapkiException
     */
    public function buildXadesStep2(
        string $bytes,
        string $signatureId,
        string $signBytes,
        SignatureFormat|string|null $signatureFormat = null,
        ?string $content = null,
        ?string $file = null,
        ?array $references = null,
        ?SignOptions $options = null,
    ): SignedDocument {
        return $this->call('BUILD_XADES_2PASS.step2', [
            'signatureFormat' => [$signatureFormat, 'SignatureFormat?'],
            'bytes' => [$bytes, 'bytes'],
            'signatureId' => [$signatureId, 'string'],
            'signBytes' => [$signBytes, 'bytes'],
            'content' => [$content, 'bytes?'],
            'file' => [$file, 'string?'],
            'references' => [$references, 'XadesData[]?'],
            'options' => [$options, 'SignOptions?'],
        ], 'SignedDocument');
    }

    /**
     * Adds time-stamps and validation data to a CAdES signature (AUGMENT_CMS)
     *
     * @param SignedData $signature The signature
     * @param SignatureFormat|string $signatureFormat CAdES-T, CAdES-B-LT, CAdES-B-LTA or CAdES-A
     * @param int|null $signerInfoIndex Augment only the signature with this index; all by default
     * @param AugmentOptions|null $options Options
     * @throws UapkiException
     */
    public function augmentCms(
        SignedData $signature,
        SignatureFormat|string $signatureFormat,
        ?int $signerInfoIndex = null,
        ?AugmentOptions $options = null,
    ): AugmentResult {
        return $this->call('AUGMENT_CMS', [
            'signature' => [$signature, 'SignedData'],
            'signatureFormat' => [$signatureFormat, 'SignatureFormat'],
            'signerInfoIndex' => [$signerInfoIndex, 'int?'],
            'options' => [$options, 'AugmentOptions?'],
        ], 'AugmentResult');
    }

    /**
     * Adds time-stamps and validation data to an XAdES signature (AUGMENT_XADES)
     *
     * @param SignedData $signature The document with the signature
     * @param SignatureFormat|string $signatureFormat XAdES-B-T, XAdES-B-LT or XAdES-B-LTA
     * @param int|null $signerInfoIndex Augment only the signature with this index; all by default
     * @param AugmentOptions|null $options Options
     * @throws UapkiException
     */
    public function augmentXades(
        SignedData $signature,
        SignatureFormat|string $signatureFormat,
        ?int $signerInfoIndex = null,
        ?AugmentOptions $options = null,
    ): AugmentResult {
        return $this->call('AUGMENT_XADES', [
            'signature' => [$signature, 'SignedData'],
            'signatureFormat' => [$signatureFormat, 'SignatureFormat'],
            'signerInfoIndex' => [$signerInfoIndex, 'int?'],
            'options' => [$options, 'AugmentOptions?'],
        ], 'AugmentResult');
    }

    /**
     * Adds to and removes from CMS signed data (MODIFY_CMS)
     *
     * @param string $bytes CMS signed data
     * @param ModifyCmsAdd|null $add What to add
     * @param ModifyCmsOptions|null $options What to return
     * @param ModifyCmsRemove|null $remove What to remove
     * @throws UapkiException
     */
    public function modifyCms(
        string $bytes,
        ?ModifyCmsAdd $add = null,
        ?ModifyCmsOptions $options = null,
        ?ModifyCmsRemove $remove = null,
    ): ModifyCmsResult {
        return $this->call('MODIFY_CMS', [
            'bytes' => [$bytes, 'bytes'],
            'add' => [$add, 'ModifyCmsAdd?'],
            'options' => [$options, 'ModifyCmsOptions?'],
            'remove' => [$remove, 'ModifyCmsRemove?'],
        ], 'ModifyCmsResult');
    }

    /**
     * Validates a signature: CMS, CAdES, XAdES or, with signParams and signerPubkey, RAW (VERIFY)
     *
     * @param SignedData $signature The signature
     * @param VerifyOptions|null $options Options
     * @param RawSignParams|null $signParams A RAW signature: its algorithm
     * @param SignerPublicKey|null $signerPubkey A RAW signature: public key of the signer
     * @param bool|null $returnContent Return the content of the signature; true by default
     * @throws UapkiException
     */
    public function verify(
        SignedData $signature,
        ?VerifyOptions $options = null,
        ?RawSignParams $signParams = null,
        ?SignerPublicKey $signerPubkey = null,
        ?bool $returnContent = null,
    ): ValidationResult {
        return $this->call('VERIFY', [
            'signature' => [$signature, 'SignedData'],
            'options' => [$options, 'VerifyOptions?'],
            'signParams' => [$signParams, 'RawSignParams?'],
            'signerPubkey' => [$signerPubkey, 'SignerPublicKey?'],
            'returnContent' => [$returnContent, 'bool?'],
        ], 'ValidationResult');
    }

    /**
     * Encrypts data for the recipients (CMS EnvelopedData) (ENCRYPT)
     *
     * @param ContentToEncrypt $content Data
     * @param list<EncryptRecipient> $recipientInfos Recipients
     * @param list<string>|null $originatorCertIds Certificates of the sender in the cache
     * @param list<AttributeInfo>|null $unprotectedAttrs Unprotected attributes
     * @param DataOutput|null $output Where to write the result; in bytes of the result by default
     * @throws UapkiException
     */
    public function encrypt(
        ContentToEncrypt $content,
        array $recipientInfos,
        ?array $originatorCertIds = null,
        ?array $unprotectedAttrs = null,
        ?DataOutput $output = null,
    ): EncryptResult {
        return $this->call('ENCRYPT', [
            'content' => [$content, 'ContentToEncrypt'],
            'recipientInfos' => [$recipientInfos, 'EncryptRecipient[]'],
            'originatorCertIds' => [$originatorCertIds, 'string[]?'],
            'unprotectedAttrs' => [$unprotectedAttrs, 'AttributeInfo[]?'],
            'output' => [$output, 'DataOutput?'],
        ], 'EncryptResult');
    }

    /**
     * Decrypts data with the selected key (DECRYPT)
     *
     * @param string|null $bytes The data
     * @param string|null $file The data: a file
     * @param \FFI\CData|null $ptr The data: an address in the memory of the process, with size
     * @param int|null $size The data: number of bytes at ptr
     * @param DataOutput|null $output Where to write the data; in content of the result by default
     * @param DecryptOptions|null $options Options
     * @throws UapkiException
     */
    public function decrypt(
        ?string $bytes = null,
        ?string $file = null,
        ?\FFI\CData $ptr = null,
        ?int $size = null,
        ?DataOutput $output = null,
        ?DecryptOptions $options = null,
    ): DecryptedData {
        return $this->call('DECRYPT', [
            'bytes' => [$bytes, 'bytes?'],
            'file' => [$file, 'string?'],
            'ptr' => [$ptr, 'address?'],
            'size' => [$size, 'int?'],
            'output' => [$output, 'DataOutput?'],
            'options' => [$options, 'DecryptOptions?'],
        ], 'DecryptedData');
    }

    /**
     * Validates a certificate (VERIFY_CERT)
     *
     * @param string|null $bytes Certificate
     * @param string|null $certId Certificate in the cache
     * @param CertValidationType|string|null $validationType Check the revocation status by CRL or by OCSP; not checked
     *     by default
     * @param \DateTimeImmutable|null $validateTime Time of the validation; now by default
     * @param bool|null $checkTrustedRoot The chain has to end with a trusted certificate; false by default
     * @throws UapkiException
     */
    public function verifyCert(
        ?string $bytes = null,
        ?string $certId = null,
        CertValidationType|string|null $validationType = null,
        ?\DateTimeImmutable $validateTime = null,
        ?bool $checkTrustedRoot = null,
    ): CertValidation {
        return $this->call('VERIFY_CERT', [
            'bytes' => [$bytes, 'bytes?'],
            'certId' => [$certId, 'string?'],
            'validationType' => [$validationType, 'CertValidationType?'],
            'validateTime' => [$validateTime, 'time?'],
            'checkTrustedRoot' => [$checkTrustedRoot, 'bool?'],
        ], 'CertValidation');
    }

    /**
     * Bundle of certificates and CRLs (CMS) (GENERATE_CERTBUNDLE)
     *
     * @param list<string>|null $certificates Certificates
     * @param list<string>|null $crls CRLs
     * @throws UapkiException
     */
    public function generateCertBundle(?array $certificates = null, ?array $crls = null): string
    {
        return $this->call('GENERATE_CERTBUNDLE', ['certificates' => [$certificates, 'bytes[]?'], 'crls' => [$crls, 'bytes[]?']], 'bytes: bytes');
    }

    /**
     * Asks an OCSP responder about a certificate (CERT_STATUS_BY_OCSP)
     *
     * @param string $serialNumber Serial number of the certificate
     * @param string|null $url Address of the responder; from the certificate of the issuer by default
     * @param HashAlgo|string|null $hashAlgo Hash algorithm of the request
     * @param string|null $issuerCertId Certificate of the issuer in the cache
     * @param string|null $issuerBytes Name of the issuer (DER)
     * @param string|null $issuerNameHash Hash of the name of the issuer
     * @param string|null $issuerKeyHash Hash of the public key of the issuer
     * @param int|null $nonceLen Length of the nonce; no nonce by default
     * @throws UapkiException
     */
    public function certStatusByOcsp(
        string $serialNumber,
        ?string $url = null,
        HashAlgo|string|null $hashAlgo = null,
        ?string $issuerCertId = null,
        ?string $issuerBytes = null,
        ?string $issuerNameHash = null,
        ?string $issuerKeyHash = null,
        ?int $nonceLen = null,
    ): ValidateByOcspInfo {
        return $this->call('CERT_STATUS_BY_OCSP', [
            'url' => [$url, 'string?'],
            'serialNumber' => [$serialNumber, 'hex'],
            'hashAlgo' => [$hashAlgo, 'HashAlgo?'],
            'issuerCertId' => [$issuerCertId, 'string?'],
            'issuerBytes' => [$issuerBytes, 'bytes?'],
            'issuerNameHash' => [$issuerNameHash, 'hex?'],
            'issuerKeyHash' => [$issuerKeyHash, 'hex?'],
            'nonceLen' => [$nonceLen, 'int?'],
        ], 'ValidateByOcspInfo');
    }

    /**
     * Random bytes (RANDOM_BYTES)
     *
     * @param int $length Number of bytes
     * @throws UapkiException
     */
    public function randomBytes(int $length): string
    {
        return $this->call('RANDOM_BYTES', ['length' => [$length, 'int']], 'bytes: bytes');
    }

    /**
     * Hash of data. signAlgo in place of hashAlgo gives what a key of this algorithm signs (DIGEST)
     *
     * @param HashAlgo|string|null $hashAlgo Hash algorithm
     * @param SignAlgo|string|null $signAlgo Signature algorithm
     * @param SignerPublicKey|null $signerPubkey ML-DSA, DSTU 9212: public key of the signer, needed for the message
     *     representative
     * @param string|null $bytes The data
     * @param string|null $file The data: a file
     * @param \FFI\CData|null $ptr The data: an address in the memory of the process, with size
     * @param int|null $size The data: number of bytes at ptr
     * @throws UapkiException
     */
    public function digest(
        HashAlgo|string|null $hashAlgo = null,
        SignAlgo|string|null $signAlgo = null,
        ?SignerPublicKey $signerPubkey = null,
        ?string $bytes = null,
        ?string $file = null,
        ?\FFI\CData $ptr = null,
        ?int $size = null,
    ): DigestInfo {
        return $this->call('DIGEST', [
            'hashAlgo' => [$hashAlgo, 'HashAlgo?'],
            'signAlgo' => [$signAlgo, 'SignAlgo?'],
            'signerPubkey' => [$signerPubkey, 'SignerPublicKey?'],
            'bytes' => [$bytes, 'bytes?'],
            'file' => [$file, 'string?'],
            'ptr' => [$ptr, 'address?'],
            'size' => [$size, 'int?'],
        ], 'DigestInfo');
    }

    /**
     * Decodes DER values (ASN1_DECODE)
     *
     * @param list<Asn1Data> $items Values
     * @return list<Asn1DecodedItem>
     * @throws UapkiException
     */
    public function asn1Decode(array $items): array
    {
        return $this->call('ASN1_DECODE', ['items' => [$items, 'Asn1Data[]']], 'decoded: Asn1DecodedItem[]');
    }

    /**
     * Encodes values in DER (ASN1_ENCODE)
     *
     * @param list<Asn1Item> $items Values
     * @return list<Asn1EncodedItem>
     * @throws UapkiException
     */
    public function asn1Encode(array $items): array
    {
        return $this->call('ASN1_ENCODE', ['items' => [$items, 'Asn1Item[]']], 'encoded: Asn1EncodedItem[]');
    }
}
