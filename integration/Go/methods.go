// Generated from integration/api/uapki-api.json by generate.py. DO NOT EDIT.

package uapki

// MemoryMethods: the methods that also work on the shared memory of sessions
type MemoryMethods struct {
	caller caller
}

// Version (VERSION): version of the library
func (m MemoryMethods) Version() (*VersionInfo, error) {
	return callObject[VersionInfo](m.caller, "VERSION", "", nil)
}

// SelfTest (SELF_TEST): self-tests of the cryptographic algorithms. run: false - only return the state; true by default
func (m MemoryMethods) SelfTest(run *bool) (*SelfTestResult, error) {
	return callObject[SelfTestResult](m.caller, "SELF_TEST", "", optional("run", run))
}

// Init (INIT): initializes the library: caches, services and storage providers. Without parameters - a cache in memory
// and no storage providers
func (m MemoryMethods) Init(request InitRequest) (*InitResponse, error) {
	return callObject[InitResponse](m.caller, "INIT", "", request)
}

// Deinit (DEINIT): frees everything INIT has made
func (m MemoryMethods) Deinit() error {
	return callNone(m.caller, "DEINIT", nil)
}

// AddCert (ADD_CERT): adds certificates to the cache or to the storage
func (m MemoryMethods) AddCert(request AddCertRequest) ([]AddedCert, error) {
	return call[[]AddedCert](m.caller, "ADD_CERT", "added", request)
}

// SearchCerts (SEARCH_CERTS): finds the certificates of a key on the CMP servers of CAs and adds them to the cache. All
// the servers are asked at once; if none of them answers, the error is CONNECTION_ERROR
func (m MemoryMethods) SearchCerts(request SearchCertsRequest) (*SearchCertsResult, error) {
	return callObject[SearchCertsResult](m.caller, "SEARCH_CERTS", "", request)
}

// CertInfo (CERT_INFO): decodes a certificate
func (m MemoryMethods) CertInfo(request CertInfoRequest) (*Certificate, error) {
	return callObject[Certificate](m.caller, "CERT_INFO", "", request)
}

// GetCert (GET_CERT): certificate from the cache. certID: Certificate in the cache
func (m MemoryMethods) GetCert(certID string) ([]byte, error) {
	return call[[]byte](m.caller, "GET_CERT", "bytes", map[string]any{"certId": certID})
}

// ListCerts (LIST_CERTS): certificates of the cache or of the storage
func (m MemoryMethods) ListCerts(request ListCertsRequest) (*CertsList, error) {
	return callObject[CertsList](m.caller, "LIST_CERTS", "", request)
}

// RemoveCert (REMOVE_CERT): removes a certificate. Without bytes and certId - all the temporary certificates
func (m MemoryMethods) RemoveCert(request RemoveCertRequest) error {
	return callNone(m.caller, "REMOVE_CERT", request)
}

// AddTrustList (ADD_TRUST_LIST): accepts a trusted list (ETSI TS 119 612)
func (m MemoryMethods) AddTrustList(request AddTrustListRequest) (*TrustListInfo, error) {
	return callObject[TrustListInfo](m.caller, "ADD_TRUST_LIST", "", request)
}

// ListTrustLists (LIST_TRUST_LISTS): accepted trusted lists
func (m MemoryMethods) ListTrustLists() ([]AcceptedTrustList, error) {
	return call[[]AcceptedTrustList](m.caller, "LIST_TRUST_LISTS", "trustLists", nil)
}

// ListTrustListUpdates (LIST_TRUST_LISTS): the addresses of the trusted lists (INIT, trustListCache.trustListUrls) and
// the last request to each of them
func (m MemoryMethods) ListTrustListUpdates() ([]TrustListUpdateInfo, error) {
	return call[[]TrustListUpdateInfo](m.caller, "LIST_TRUST_LISTS/updates", "updates", nil)
}

// RemoveTrustList (REMOVE_TRUST_LIST): removes an accepted trusted list: its certificates are not trusted by it any
// more, its file is deleted. listID: Identifier of the list (listId of LIST_TRUST_LISTS)
func (m MemoryMethods) RemoveTrustList(listID string) error {
	return callNone(m.caller, "REMOVE_TRUST_LIST", map[string]any{"listId": listID})
}

// AddCRL (ADD_CRL): adds a CRL to the cache
func (m MemoryMethods) AddCRL(request AddCRLRequest) (*AddedCRL, error) {
	return callObject[AddedCRL](m.caller, "ADD_CRL", "", request)
}

// CRLInfo (CRL_INFO): decodes a CRL
func (m MemoryMethods) CRLInfo(request CRLInfoRequest) (*CRLInfo, error) {
	return callObject[CRLInfo](m.caller, "CRL_INFO", "", request)
}

// ListCRLs (LIST_CRLS): CRLs of the cache
func (m MemoryMethods) ListCRLs(request ListCRLsRequest) (*CRLsList, error) {
	return callObject[CRLsList](m.caller, "LIST_CRLS", "", request)
}

// RemoveCRL (REMOVE_CRL): removes a CRL. Without crlId - all the temporary CRLs
func (m MemoryMethods) RemoveCRL(request RemoveCRLRequest) error {
	return callNone(m.caller, "REMOVE_CRL", request)
}

// SessionMethods: all the methods of the library
type SessionMethods struct {
	MemoryMethods
}

// ListProviders (PROVIDERS): storage providers
func (m SessionMethods) ListProviders() ([]CMProvider, error) {
	return call[[]CMProvider](m.caller, "PROVIDERS", "providers", nil)
}

// ListStorages (STORAGES): storages of a provider. provider: Identifier of the provider, e.g. "PKCS11"
func (m SessionMethods) ListStorages(provider string) ([]KeyStorage, error) {
	return call[[]KeyStorage](m.caller, "STORAGES", "storages", map[string]any{"provider": provider})
}

// StorageInfo (STORAGE_INFO): information about a storage
func (m SessionMethods) StorageInfo(request StorageInfoRequest) (*KeyStorage, error) {
	return callObject[KeyStorage](m.caller, "STORAGE_INFO", "", request)
}

// OpenStorage (OPEN): opens a key storage
func (m SessionMethods) OpenStorage(request OpenStorageRequest) (*KeyStorageInfo, error) {
	return callObject[KeyStorageInfo](m.caller, "OPEN", "", request)
}

// CloseStorage (CLOSE): closes the storage
func (m SessionMethods) CloseStorage() error {
	return callNone(m.caller, "CLOSE", nil)
}

// ListKeys (KEYS): keys of the storage. returnPublicKey: Return the public keys; false by default
func (m SessionMethods) ListKeys(returnPublicKey bool) ([]Key, error) {
	return call[[]Key](m.caller, "KEYS", "keys", optional("returnPublicKey", returnPublicKey))
}

// SelectKey (SELECT_KEY): selects the key for the next operations: by its identifier or by its certificate
func (m SessionMethods) SelectKey(request SelectKeyRequest) (*Key, error) {
	return callObject[Key](m.caller, "SELECT_KEY", "", request)
}

// KeyState (KEY_STATE): state of the selected key
func (m SessionMethods) KeyState() (*KeyState, error) {
	return callObject[KeyState](m.caller, "KEY_STATE", "", nil)
}

// CreateKey (CREATE_KEY): creates a key and selects it
func (m SessionMethods) CreateKey(request CreateKeyRequest) (string, error) {
	return call[string](m.caller, "CREATE_KEY", "id", request)
}

// ExportKey (EXPORT_KEY): selected key as PKCS #8; with a password it is encrypted
func (m SessionMethods) ExportKey(request ExportKeyRequest) (*ExportedKey, error) {
	return callObject[ExportedKey](m.caller, "EXPORT_KEY", "", request)
}

// ImportKey (IMPORT_KEY): writes a key (PKCS #8) to the storage and selects it
func (m SessionMethods) ImportKey(request ImportKeyRequest) (string, error) {
	return call[string](m.caller, "IMPORT_KEY", "id", request)
}

// DeleteKey (DELETE_KEY): deletes a key. id: Key identifier
func (m SessionMethods) DeleteKey(id string) error {
	return callNone(m.caller, "DELETE_KEY", map[string]any{"id": id})
}

// GetCSR (GET_CSR): certificate request signed by the selected key
func (m SessionMethods) GetCSR(request GetCSRRequest) ([]byte, error) {
	return call[[]byte](m.caller, "GET_CSR", "bytes", request)
}

// BuildCSRStep1 (BUILD_CSR_2PASS): certificate request for a key outside the library, first pass: what the key signs
func (m SessionMethods) BuildCSRStep1(request BuildCSRStep1Request) (*TwoPassTBS, error) {
	return callObject[TwoPassTBS](m.caller, "BUILD_CSR_2PASS.step1", "", request)
}

// BuildCSRStep2 (BUILD_CSR_2PASS): certificate request for a key outside the library, second pass: the result with the
// signature
func (m SessionMethods) BuildCSRStep2(request BuildCSRStep2Request) ([]byte, error) {
	return call[[]byte](m.caller, "BUILD_CSR_2PASS.step2", "bytes", request)
}

// VerifyCSR (VERIFY_CSR): verifies a certificate request. bytes: Certificate request
func (m SessionMethods) VerifyCSR(bytes []byte) (*VerifyCSRInfo, error) {
	return callObject[VerifyCSRInfo](m.caller, "VERIFY_CSR", "", map[string]any{"bytes": bytes})
}

// ChangePassword (CHANGE_PASSWORD): changes the password of the storage. newPassword: New password
func (m SessionMethods) ChangePassword(newPassword string) error {
	return callNone(m.caller, "CHANGE_PASSWORD", map[string]any{"newPassword": newPassword})
}

// InitKeyUsage (INIT_KEY_USAGE): prepares the selected key for use; most storages do not need it
func (m SessionMethods) InitKeyUsage(parameters map[string]any) error {
	return callNone(m.caller, "INIT_KEY_USAGE", parameters)
}

// Sign (SIGN): signs with the selected key
func (m SessionMethods) Sign(request SignRequest) (*SignResult, error) {
	return callObject[SignResult](m.caller, "SIGN", "", request)
}

// BuildCMSStep1 (BUILD_CMS_2PASS): CMS or CAdES signature by a key outside the library, first pass: what the key signs
func (m SessionMethods) BuildCMSStep1(request BuildCMSStep1Request) (*TwoPassTBS, error) {
	return callObject[TwoPassTBS](m.caller, "BUILD_CMS_2PASS.step1", "", request)
}

// BuildCMSStep2 (BUILD_CMS_2PASS): CMS or CAdES signature by a key outside the library, second pass: the result with
// the signature
func (m SessionMethods) BuildCMSStep2(request BuildCMSStep2Request) (*SignedDocument, error) {
	return callObject[SignedDocument](m.caller, "BUILD_CMS_2PASS.step2", "", request)
}

// BuildXAdESStep1 (BUILD_XADES_2PASS): XAdES signature by a key outside the library, first pass: what the key signs
func (m SessionMethods) BuildXAdESStep1(request BuildXAdESStep1Request) (*XAdESTBS, error) {
	return callObject[XAdESTBS](m.caller, "BUILD_XADES_2PASS.step1", "", request)
}

// BuildXAdESStep2 (BUILD_XADES_2PASS): XAdES signature by a key outside the library, second pass: the result with the
// signature
func (m SessionMethods) BuildXAdESStep2(request BuildXAdESStep2Request) (*SignedDocument, error) {
	return callObject[SignedDocument](m.caller, "BUILD_XADES_2PASS.step2", "", request)
}

// AugmentCMS (AUGMENT_CMS): adds time-stamps and validation data to a CAdES signature
func (m SessionMethods) AugmentCMS(request AugmentCMSRequest) (*AugmentResult, error) {
	return callObject[AugmentResult](m.caller, "AUGMENT_CMS", "", request)
}

// AugmentXAdES (AUGMENT_XADES): adds time-stamps and validation data to an XAdES signature
func (m SessionMethods) AugmentXAdES(request AugmentXAdESRequest) (*AugmentResult, error) {
	return callObject[AugmentResult](m.caller, "AUGMENT_XADES", "", request)
}

// ModifyCMS (MODIFY_CMS): adds to and removes from CMS signed data
func (m SessionMethods) ModifyCMS(request ModifyCMSRequest) (*ModifyCMSResult, error) {
	return callObject[ModifyCMSResult](m.caller, "MODIFY_CMS", "", request)
}

// Verify (VERIFY): validates a signature: CMS, CAdES, XAdES or, with signParams and signerPubkey, RAW
func (m SessionMethods) Verify(request VerifyRequest) (*ValidationResult, error) {
	return callObject[ValidationResult](m.caller, "VERIFY", "", request)
}

// Encrypt (ENCRYPT): encrypts data for the recipients (CMS EnvelopedData)
func (m SessionMethods) Encrypt(request EncryptRequest) (*EncryptResult, error) {
	return callObject[EncryptResult](m.caller, "ENCRYPT", "", request)
}

// Decrypt (DECRYPT): decrypts data with the selected key
func (m SessionMethods) Decrypt(request DecryptRequest) (*DecryptedData, error) {
	return callObject[DecryptedData](m.caller, "DECRYPT", "", request)
}

// VerifyCert (VERIFY_CERT): validates a certificate
func (m SessionMethods) VerifyCert(request VerifyCertRequest) (*CertValidation, error) {
	return callObject[CertValidation](m.caller, "VERIFY_CERT", "", request)
}

// GenerateCertBundle (GENERATE_CERTBUNDLE): bundle of certificates and CRLs (CMS)
func (m SessionMethods) GenerateCertBundle(request GenerateCertBundleRequest) ([]byte, error) {
	return call[[]byte](m.caller, "GENERATE_CERTBUNDLE", "bytes", request)
}

// CertStatusByOCSP (CERT_STATUS_BY_OCSP): asks an OCSP responder about a certificate
func (m SessionMethods) CertStatusByOCSP(request CertStatusByOCSPRequest) (*ValidateByOCSPInfo, error) {
	return callObject[ValidateByOCSPInfo](m.caller, "CERT_STATUS_BY_OCSP", "", request)
}

// RandomBytes (RANDOM_BYTES): random bytes. length: Number of bytes
func (m SessionMethods) RandomBytes(length int) ([]byte, error) {
	return call[[]byte](m.caller, "RANDOM_BYTES", "bytes", map[string]any{"length": length})
}

// Digest (DIGEST): hash of data. signAlgo in place of hashAlgo gives what a key of this algorithm signs
func (m SessionMethods) Digest(request DigestRequest) (*DigestInfo, error) {
	return callObject[DigestInfo](m.caller, "DIGEST", "", request)
}

// ASN1Decode (ASN1_DECODE): decodes DER values. items: Values
func (m SessionMethods) ASN1Decode(items []ASN1Data) ([]ASN1DecodedItem, error) {
	return call[[]ASN1DecodedItem](m.caller, "ASN1_DECODE", "decoded", map[string]any{"items": items})
}

// ASN1Encode (ASN1_ENCODE): encodes values in DER. items: Values
func (m SessionMethods) ASN1Encode(items []ASN1Item) ([]ASN1EncodedItem, error) {
	return call[[]ASN1EncodedItem](m.caller, "ASN1_ENCODE", "encoded", map[string]any{"items": items})
}
