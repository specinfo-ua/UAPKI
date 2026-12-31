// Generated from integration/api/uapki-api.json by generate.py. DO NOT EDIT.

package uapki

// KeyAlgo: Key algorithms (mechanismId of a key, keyAlgo of a certificate)
type KeyAlgo string

const (
	KeyAlgoDSTU4145           KeyAlgo = "1.2.804.2.1.1.1.1.3.1"
	KeyAlgoECDSA              KeyAlgo = "1.2.840.10045.2.1"
	KeyAlgoRSA                KeyAlgo = "1.2.840.113549.1.1.1"
	KeyAlgoML_DSA_44          KeyAlgo = "2.16.840.1.101.3.4.3.17"
	KeyAlgoML_DSA_65          KeyAlgo = "2.16.840.1.101.3.4.3.18"
	KeyAlgoML_DSA_87          KeyAlgo = "2.16.840.1.101.3.4.3.19"
	KeyAlgoSLH_DSA_SHA2_128S  KeyAlgo = "2.16.840.1.101.3.4.3.20"
	KeyAlgoSLH_DSA_SHA2_128F  KeyAlgo = "2.16.840.1.101.3.4.3.21"
	KeyAlgoSLH_DSA_SHA2_192S  KeyAlgo = "2.16.840.1.101.3.4.3.22"
	KeyAlgoSLH_DSA_SHA2_192F  KeyAlgo = "2.16.840.1.101.3.4.3.23"
	KeyAlgoSLH_DSA_SHA2_256S  KeyAlgo = "2.16.840.1.101.3.4.3.24"
	KeyAlgoSLH_DSA_SHA2_256F  KeyAlgo = "2.16.840.1.101.3.4.3.25"
	KeyAlgoSLH_DSA_SHAKE_128S KeyAlgo = "2.16.840.1.101.3.4.3.26"
	KeyAlgoSLH_DSA_SHAKE_128F KeyAlgo = "2.16.840.1.101.3.4.3.27"
	KeyAlgoSLH_DSA_SHAKE_192S KeyAlgo = "2.16.840.1.101.3.4.3.28"
	KeyAlgoSLH_DSA_SHAKE_192F KeyAlgo = "2.16.840.1.101.3.4.3.29"
	KeyAlgoSLH_DSA_SHAKE_256S KeyAlgo = "2.16.840.1.101.3.4.3.30"
	KeyAlgoSLH_DSA_SHAKE_256F KeyAlgo = "2.16.840.1.101.3.4.3.31"
	KeyAlgoSM2                KeyAlgo = "1.0.14888.3.0.14"
	KeyAlgoED25519            KeyAlgo = "1.3.101.112"
	KeyAlgoED448              KeyAlgo = "1.3.101.113"
	KeyAlgoX25519             KeyAlgo = "1.3.101.110"
	KeyAlgoX448               KeyAlgo = "1.3.101.111"
	KeyAlgoDSTU9212_128_64    KeyAlgo = "1.2.804.2.1.1.1.1.3.9.1"
	KeyAlgoDSTU9212_256_128   KeyAlgo = "1.2.804.2.1.1.1.1.3.9.2"
	KeyAlgoDSTU9212_384_192   KeyAlgo = "1.2.804.2.1.1.1.1.3.9.3"
	KeyAlgoDSTU9212_512_256   KeyAlgo = "1.2.804.2.1.1.1.1.3.9.4"
	KeyAlgoML_KEM_512         KeyAlgo = "2.16.840.1.101.3.4.4.1"
	KeyAlgoML_KEM_768         KeyAlgo = "2.16.840.1.101.3.4.4.2"
	KeyAlgoML_KEM_1024        KeyAlgo = "2.16.840.1.101.3.4.4.3"
	KeyAlgoDSTU8961_256_128   KeyAlgo = "1.2.804.2.1.1.1.1.3.10.1"
	KeyAlgoDSTU8961_384_192   KeyAlgo = "1.2.804.2.1.1.1.1.3.10.2"
	KeyAlgoDSTU8961_512_256   KeyAlgo = "1.2.804.2.1.1.1.1.3.10.3"
)

// KeyParameter: Key parameters (parameterId of a key): the curve or the length of an RSA key
type KeyParameter string

const (
	KeyParameterM233_PB  KeyParameter = "1.2.804.2.1.1.1.1.3.1.1.2.5"
	KeyParameterM257_PB  KeyParameter = "1.2.804.2.1.1.1.1.3.1.1.2.6"
	KeyParameterM307_PB  KeyParameter = "1.2.804.2.1.1.1.1.3.1.1.2.7"
	KeyParameterM367_PB  KeyParameter = "1.2.804.2.1.1.1.1.3.1.1.2.8"
	KeyParameterM431_PB  KeyParameter = "1.2.804.2.1.1.1.1.3.1.1.2.9"
	KeyParameterP256     KeyParameter = "1.2.840.10045.3.1.7"
	KeyParameterP384     KeyParameter = "1.3.132.0.34"
	KeyParameterP521     KeyParameter = "1.3.132.0.35"
	KeyParameterRSA_1024 KeyParameter = "1024"
	KeyParameterRSA_1536 KeyParameter = "1536"
	KeyParameterRSA_2048 KeyParameter = "2048"
	KeyParameterRSA_3072 KeyParameter = "3072"
	KeyParameterRSA_4096 KeyParameter = "4096"
	KeyParameterSM2      KeyParameter = "1.2.156.10197.1.301"
)

// SignAlgo: Signature algorithms
type SignAlgo string

const (
	SignAlgoDSTU4145_GOST34311   SignAlgo = "1.2.804.2.1.1.1.1.3.1.1"
	SignAlgoDSTU4145_KUPYNA256   SignAlgo = "1.2.804.2.1.1.1.1.3.6.1.1"
	SignAlgoDSTU4145_KUPYNA384   SignAlgo = "1.2.804.2.1.1.1.1.3.6.2.1"
	SignAlgoDSTU4145_KUPYNA512   SignAlgo = "1.2.804.2.1.1.1.1.3.6.3.1"
	SignAlgoECDSA_SHA            SignAlgo = "1.2.840.10045.4.1"
	SignAlgoECDSA_SHA224         SignAlgo = "1.2.840.10045.4.3.1"
	SignAlgoECDSA_SHA256         SignAlgo = "1.2.840.10045.4.3.2"
	SignAlgoECDSA_SHA384         SignAlgo = "1.2.840.10045.4.3.3"
	SignAlgoECDSA_SHA512         SignAlgo = "1.2.840.10045.4.3.4"
	SignAlgoRSA_PKCS1_SHA        SignAlgo = "1.2.840.113549.1.1.5"
	SignAlgoRSA_PKCS1_SHA224     SignAlgo = "1.2.840.113549.1.1.14"
	SignAlgoRSA_PKCS1_SHA256     SignAlgo = "1.2.840.113549.1.1.11"
	SignAlgoRSA_PKCS1_SHA384     SignAlgo = "1.2.840.113549.1.1.12"
	SignAlgoRSA_PKCS1_SHA512     SignAlgo = "1.2.840.113549.1.1.13"
	SignAlgoRSA_PSS              SignAlgo = "1.2.840.113549.1.1.10"
	SignAlgoML_DSA_44            SignAlgo = "2.16.840.1.101.3.4.3.17"
	SignAlgoML_DSA_65            SignAlgo = "2.16.840.1.101.3.4.3.18"
	SignAlgoML_DSA_87            SignAlgo = "2.16.840.1.101.3.4.3.19"
	SignAlgoSLH_DSA_SHA2_128S    SignAlgo = "2.16.840.1.101.3.4.3.20"
	SignAlgoSLH_DSA_SHA2_128F    SignAlgo = "2.16.840.1.101.3.4.3.21"
	SignAlgoSLH_DSA_SHA2_192S    SignAlgo = "2.16.840.1.101.3.4.3.22"
	SignAlgoSLH_DSA_SHA2_192F    SignAlgo = "2.16.840.1.101.3.4.3.23"
	SignAlgoSLH_DSA_SHA2_256S    SignAlgo = "2.16.840.1.101.3.4.3.24"
	SignAlgoSLH_DSA_SHA2_256F    SignAlgo = "2.16.840.1.101.3.4.3.25"
	SignAlgoSLH_DSA_SHAKE_128S   SignAlgo = "2.16.840.1.101.3.4.3.26"
	SignAlgoSLH_DSA_SHAKE_128F   SignAlgo = "2.16.840.1.101.3.4.3.27"
	SignAlgoSLH_DSA_SHAKE_192S   SignAlgo = "2.16.840.1.101.3.4.3.28"
	SignAlgoSLH_DSA_SHAKE_192F   SignAlgo = "2.16.840.1.101.3.4.3.29"
	SignAlgoSLH_DSA_SHAKE_256S   SignAlgo = "2.16.840.1.101.3.4.3.30"
	SignAlgoSLH_DSA_SHAKE_256F   SignAlgo = "2.16.840.1.101.3.4.3.31"
	SignAlgoECDSA_SHA3_224       SignAlgo = "2.16.840.1.101.3.4.3.9"
	SignAlgoECDSA_SHA3_256       SignAlgo = "2.16.840.1.101.3.4.3.10"
	SignAlgoECDSA_SHA3_384       SignAlgo = "2.16.840.1.101.3.4.3.11"
	SignAlgoECDSA_SHA3_512       SignAlgo = "2.16.840.1.101.3.4.3.12"
	SignAlgoRSA_PKCS1_SHA512_224 SignAlgo = "1.2.840.113549.1.1.15"
	SignAlgoRSA_PKCS1_SHA512_256 SignAlgo = "1.2.840.113549.1.1.16"
	SignAlgoRSA_PKCS1_SHA3_224   SignAlgo = "2.16.840.1.101.3.4.3.13"
	SignAlgoRSA_PKCS1_SHA3_256   SignAlgo = "2.16.840.1.101.3.4.3.14"
	SignAlgoRSA_PKCS1_SHA3_384   SignAlgo = "2.16.840.1.101.3.4.3.15"
	SignAlgoRSA_PKCS1_SHA3_512   SignAlgo = "2.16.840.1.101.3.4.3.16"
	SignAlgoRSA_PKCS1_SM3        SignAlgo = "1.2.156.10197.1.504"
	SignAlgoSM2_SM3              SignAlgo = "1.2.156.10197.1.501"
	SignAlgoED25519              SignAlgo = "1.3.101.112"
	SignAlgoED448                SignAlgo = "1.3.101.113"
	SignAlgoDSTU9212_128_64      SignAlgo = "1.2.804.2.1.1.1.1.3.9.1"
	SignAlgoDSTU9212_256_128     SignAlgo = "1.2.804.2.1.1.1.1.3.9.2"
	SignAlgoDSTU9212_384_192     SignAlgo = "1.2.804.2.1.1.1.1.3.9.3"
	SignAlgoDSTU9212_512_256     SignAlgo = "1.2.804.2.1.1.1.1.3.9.4"
)

// HashAlgo: Hash algorithms
type HashAlgo string

const (
	HashAlgoGOST34311  HashAlgo = "1.2.804.2.1.1.1.1.2.1"
	HashAlgoKUPYNA256  HashAlgo = "1.2.804.2.1.1.1.1.2.2.1"
	HashAlgoKUPYNA384  HashAlgo = "1.2.804.2.1.1.1.1.2.2.2"
	HashAlgoKUPYNA512  HashAlgo = "1.2.804.2.1.1.1.1.2.2.3"
	HashAlgoSHA        HashAlgo = "1.3.14.3.2.26"
	HashAlgoSHA224     HashAlgo = "2.16.840.1.101.3.4.2.4"
	HashAlgoSHA256     HashAlgo = "2.16.840.1.101.3.4.2.1"
	HashAlgoSHA384     HashAlgo = "2.16.840.1.101.3.4.2.2"
	HashAlgoSHA512     HashAlgo = "2.16.840.1.101.3.4.2.3"
	HashAlgoSHA3_224   HashAlgo = "2.16.840.1.101.3.4.2.7"
	HashAlgoSHA3_256   HashAlgo = "2.16.840.1.101.3.4.2.8"
	HashAlgoSHA3_384   HashAlgo = "2.16.840.1.101.3.4.2.9"
	HashAlgoSHA3_512   HashAlgo = "2.16.840.1.101.3.4.2.10"
	HashAlgoSHAKE128   HashAlgo = "2.16.840.1.101.3.4.2.11"
	HashAlgoSHAKE256   HashAlgo = "2.16.840.1.101.3.4.2.12"
	HashAlgoSHA512_224 HashAlgo = "2.16.840.1.101.3.4.2.5"
	HashAlgoSHA512_256 HashAlgo = "2.16.840.1.101.3.4.2.6"
	HashAlgoSM3        HashAlgo = "1.2.156.10197.1.401"
)

// CipherAlgo: Encryption algorithms: of data (ENCRYPT) and of an exported key (EXPORT_KEY)
type CipherAlgo string

const (
	CipherAlgoDSTU7624_CFB    CipherAlgo = "1.2.804.2.1.1.1.1.1.3.3.2"
	CipherAlgoGOST28147_CFB   CipherAlgo = "1.2.804.2.1.1.1.1.1.1.3"
	CipherAlgoAES128_CBC      CipherAlgo = "2.16.840.1.101.3.4.1.2"
	CipherAlgoAES192_CBC      CipherAlgo = "2.16.840.1.101.3.4.1.22"
	CipherAlgoAES256_CBC      CipherAlgo = "2.16.840.1.101.3.4.1.42"
	CipherAlgoDSTU7624_CBC    CipherAlgo = "1.2.804.2.1.1.1.1.1.3.5.2"
	CipherAlgoDSTU7624_128_KW CipherAlgo = "1.2.804.2.1.1.1.1.1.3.10.1"
	CipherAlgoDSTU7624_256_KW CipherAlgo = "1.2.804.2.1.1.1.1.1.3.10.2"
	CipherAlgoDSTU7624_512_KW CipherAlgo = "1.2.804.2.1.1.1.1.1.3.10.3"
	CipherAlgoAES128_KW       CipherAlgo = "2.16.840.1.101.3.4.1.5"
	CipherAlgoAES192_KW       CipherAlgo = "2.16.840.1.101.3.4.1.25"
	CipherAlgoAES256_KW       CipherAlgo = "2.16.840.1.101.3.4.1.45"
	CipherAlgoAES128_KWP      CipherAlgo = "2.16.840.1.101.3.4.1.8"
	CipherAlgoAES192_KWP      CipherAlgo = "2.16.840.1.101.3.4.1.28"
	CipherAlgoAES256_KWP      CipherAlgo = "2.16.840.1.101.3.4.1.48"
)

// SignatureFormat: Signature formats
type SignatureFormat string

const (
	SignatureFormatRAW         SignatureFormat = "RAW"
	SignatureFormatCMS         SignatureFormat = "CMS"
	SignatureFormatCAdES_BES   SignatureFormat = "CAdES-BES"
	SignatureFormatCAdES_T     SignatureFormat = "CAdES-T"
	SignatureFormatCAdES_C     SignatureFormat = "CAdES-C"
	SignatureFormatCAdES_XL    SignatureFormat = "CAdES-XL"
	SignatureFormatCAdES_A     SignatureFormat = "CAdES-A"
	SignatureFormatCAdES_B_LT  SignatureFormat = "CAdES-B-LT"
	SignatureFormatCAdES_B_LTA SignatureFormat = "CAdES-B-LTA"
	SignatureFormatXAdES_B_B   SignatureFormat = "XAdES-B-B"
	SignatureFormatXAdES_B_T   SignatureFormat = "XAdES-B-T"
	SignatureFormatXAdES_B_LT  SignatureFormat = "XAdES-B-LT"
	SignatureFormatXAdES_B_LTA SignatureFormat = "XAdES-B-LTA"
	SignatureFormatXAdES_BES   SignatureFormat = "XAdES-BES"
	SignatureFormatXAdES_T     SignatureFormat = "XAdES-T"
	SignatureFormatXAdES_LT    SignatureFormat = "XAdES-LT"
	SignatureFormatXAdES_A     SignatureFormat = "XAdES-A"
	SignatureFormatXMLDSig     SignatureFormat = "XMLDSig"
)

// XAdESPackaging: Place of an XAdES signature
type XAdESPackaging string

const (
	XAdESPackagingEnveloped  XAdESPackaging = "ENVELOPED"
	XAdESPackagingEnveloping XAdESPackaging = "ENVELOPING"
	XAdESPackagingDetached   XAdESPackaging = "DETACHED"
)

// StorageMode: Access to a key storage
type StorageMode string

const (
	StorageModeRW     StorageMode = "RW"
	StorageModeRO     StorageMode = "RO"
	StorageModeCreate StorageMode = "CREATE"
)

// ValidationType: What VERIFY checks: the structure and the signature, also the chain, also the revocation status;
// FULL-ETSI is a report by ETSI EN 319 102-1
type ValidationType string

const (
	ValidationTypeStruct   ValidationType = "STRUCT"
	ValidationTypeChain    ValidationType = "CHAIN"
	ValidationTypeFull     ValidationType = "FULL"
	ValidationTypeFullETSI ValidationType = "FULL-ETSI"
)

// CertValidationType: How VERIFY_CERT gets the revocation status
type CertValidationType string

const (
	CertValidationTypeCRL  CertValidationType = "CRL"
	CertValidationTypeOCSP CertValidationType = "OCSP"
)

// ValidationPolicyName: Policies of the library for FULL-ETSI
type ValidationPolicyName string

const (
	ValidationPolicyNameUkraineDefault ValidationPolicyName = "UkraineDefault"
	ValidationPolicyNameETSIStrict     ValidationPolicyName = "EtsiStrict"
)

// SignatureStatus: Status of signed data (validation types STRUCT, CHAIN, FULL)
type SignatureStatus string

const (
	SignatureStatusUndefined     SignatureStatus = "UNDEFINED"
	SignatureStatusIndeterminate SignatureStatus = "INDETERMINATE"
	SignatureStatusTotalFailed   SignatureStatus = "TOTAL-FAILED"
	SignatureStatusTotalValid    SignatureStatus = "TOTAL-VALID"
)

// VerifyStatus: Status of one signature or digest
type VerifyStatus string

const (
	VerifyStatusUndefined            VerifyStatus = "UNDEFINED"
	VerifyStatusNotPresent           VerifyStatus = "NOT PRESENT"
	VerifyStatusIndeterminate        VerifyStatus = "INDETERMINATE"
	VerifyStatusFailed               VerifyStatus = "FAILED"
	VerifyStatusInvalid              VerifyStatus = "INVALID"
	VerifyStatusValidWithoutKeyusage VerifyStatus = "VALID WITHOUT KEYUSAGE"
	VerifyStatusValid                VerifyStatus = "VALID"
)

// CertStatus: Revocation status of a certificate
type CertStatus string

const (
	CertStatusUndefined CertStatus = "UNDEFINED"
	CertStatusGood      CertStatus = "GOOD"
	CertStatusRevoked   CertStatus = "REVOKED"
	CertStatusUnknown   CertStatus = "UNKNOWN"
)

// KeyPresence: Confirmation a key needs before each operation
type KeyPresence string

const (
	KeyPresenceNone       KeyPresence = "NONE"
	KeyPresenceButton     KeyPresence = "BUTTON"
	KeyPresenceButtonEach KeyPresence = "BUTTON_EACH"
	KeyPresenceConfirm    KeyPresence = "CONFIRM"
)

// Certificate: A certificate with its decoded fields
type Certificate struct {
	// The certificate (DER)
	Bytes []byte `json:"bytes,omitzero"`
	// Certificate version
	Version int `json:"version"`
	// Unique number of the certificate in the CA
	SerialNumber string `json:"serialNumber"`
	// Description of the certificate issuer
	Issuer map[string]string `json:"issuer"`
	// Certificate validity period
	Validity Validity `json:"validity"`
	// Description of the certificate subject
	Subject map[string]string `json:"subject"`
	// Public key of the certificate subject
	SubjectPublicKeyInfo SubjectPublicKeyInfo `json:"subjectPublicKeyInfo"`
	// Electronic signature of the certificate
	SignatureInfo SignatureInfo `json:"signatureInfo"`
	// The certificate is self-signed
	SelfSigned bool `json:"selfSigned"`
	// Trusted: given at initialization or a certificate of a provided service of a trusted list
	Trusted bool `json:"trusted"`
	// The certificate verifies the signature of trusted lists (INIT, trustListCache.trustListSignerCerts)
	TrustListSigner bool `json:"trustListSigner"`
	// The services of trusted lists this certificate is the certificate of
	TrustServices []TrustService `json:"trustServices,omitzero"`
	// A certificate of a CA
	IsCA bool `json:"isCa"`
	// A certificate of a TSP-service
	IsTSP bool `json:"isTsp"`
	// A certificate of an OCSP-service
	IsOCSP bool `json:"isOcsp"`
	// A certificate of a CMP-service
	IsCMP bool `json:"isCmp"`
	// Extensions
	Extensions []Extension `json:"extensions"`
}

// CertStatusInfo: What the library knows about the revocation status of a certificate
type CertStatusInfo struct {
	// "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
	Status CertStatus `json:"status"`
	// Time at which the status is valid
	ValidTime Time `json:"validTime"`
}

// CertificateShortInfo: A certificate of the cache or of a storage, in short
type CertificateShortInfo struct {
	// Certificate identifier
	CertID string `json:"certId"`
	// Unique certificate number in the CA
	SerialNumber string `json:"serialNumber"`
	// Description of the certificate issuer
	Issuer map[string]string `json:"issuer"`
	// Description of the certificate owner
	Subject map[string]string `json:"subject"`
	// Certificate validity period
	Validity Validity `json:"validity"`
	// Key identifier of the certificate owner
	SubjectKeyIdentifier string `json:"subjectKeyIdentifier"`
	// Key identifier of the certificate issuer
	AuthorityKeyIdentifier string `json:"authorityKeyIdentifier"`
	// Key usage
	KeyUsage KeyUsage `json:"keyUsage"`
	// Extended key usage identifiers
	ExtendedKeyUsage []string `json:"extendedKeyUsage"`
	// A certificate of a CA
	IsCA bool `json:"isCa,omitzero"`
	// A certificate of a TSP-service
	IsTSP bool `json:"isTsp,omitzero"`
	// A certificate of an OCSP-service
	IsOCSP bool `json:"isOcsp,omitzero"`
	// A certificate of a CMP-service
	IsCMP bool `json:"isCmp,omitzero"`
	// The same as extendedKeyUsage: the old name
	ExtKeyUsage []string `json:"extKeyUsage,omitzero"`
	// Known certificate status by CRL
	StatusByCRL *CertStatusInfo `json:"statusByCRL,omitzero"`
	// Known certificate status by OCSP
	StatusByOCSP *CertStatusInfo `json:"statusByOCSP,omitzero"`
	// Key algorithm identifier
	KeyAlgo KeyAlgo `json:"keyAlgo"`
}

// CertsList: A part of the list of the certificates
type CertsList struct {
	// Certificate identifiers
	CertIDs []string `json:"certIds"`
	// Information about the certificates, if it is asked for
	CertInfos []CertificateShortInfo `json:"certInfos,omitzero"`
	// How many certificates match the request
	Count int `json:"count"`
	// Index of the first certificate
	Offset int `json:"offset"`
	// Maximum number of certificates
	PageSize int `json:"pageSize"`
}

// AddedCert: Result of adding one certificate
type AddedCert struct {
	// 0 - added; otherwise the certificate is not added and there is no certId
	ErrorCode int `json:"errorCode"`
	// Identifier in the certificate cache
	CertID string `json:"certId,omitzero"`
	// The certificate was not there before
	IsUnique bool `json:"isUnique"`
}

// SearchCertsResult: Result of the search of the certificates of a key
type SearchCertsResult struct {
	// The certificates of the answer, they are in the certificate cache; empty - not found
	Added []AddedCert `json:"added"`
	// The server that has the certificate
	URL string `json:"url,omitzero"`
	// Not found: the servers that did not answer or whose answer cannot be used
	NotAnswered []string `json:"notAnswered,omitzero"`
}

// CRLShortInfo: A CRL used for the status of a certificate
type CRLShortInfo struct {
	// CRL storage URL
	URL string `json:"url,omitzero"`
	// CRL identifier in the CRL cache
	CRLID string `json:"crlId"`
	// Status of the CRL's electronic signature: "VALID", "INVALID", "FAILED"
	StatusSignature VerifyStatus `json:"statusSignature"`
}

// ValidateByCRLInfo: Revocation status by CRL
type ValidateByCRLInfo struct {
	// Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"
	Status CertStatus `json:"status"`
	// Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
	// "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
	// "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
	RevocationReason string `json:"revocationReason,omitzero"`
	// Revocation time
	RevocationTime Time `json:"revocationTime,omitzero"`
	// Information about the full CRL
	Full CRLShortInfo `json:"full"`
	// Information about the delta CRL
	Delta *CRLShortInfo `json:"delta,omitzero"`
}

// ValidateByOCSPInfo: The answer of an OCSP responder about a certificate
type ValidateByOCSPInfo struct {
	// OCSP request (CERT_STATUS_BY_OCSP only)
	RequestBytes []byte `json:"requestBytes,omitzero"`
	// OCSP response (CERT_STATUS_BY_OCSP only)
	Bytes []byte `json:"bytes,omitzero"`
	// The certificate is of an OCSP responder with the extension ocsp-no-check: its status is not asked for
	OCSPNoCheck bool `json:"ocspNoCheck"`
	// Why the status is not asked for: "ocspNoCheck" or "noRevocationAvailable"; absent if it is asked for
	RevocationNotChecked string `json:"revocationNotChecked,omitzero"`
	// Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"
	Status CertStatus `json:"status,omitzero"`
	// Revocation reason
	RevocationReason string `json:"revocationReason,omitzero"`
	// Revocation time
	RevocationTime Time `json:"revocationTime,omitzero"`
	// OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST", "INTERNAL_ERROR", "TRY_LATER",
	// "SIG_REQUIRED", "UNAUTHORIZED"
	ResponseStatus string `json:"responseStatus,omitzero"`
	// Responder: the SHA-1 hash of its key or its name
	ResponderID *Responder `json:"responderId,omitzero"`
	// Status of the OCSP response's electronic signature: "VALID", "INVALID", "FAILED"; "INDETERMINATE" - not verified:
	// the certificate of the responder is not found
	StatusSignature VerifyStatus `json:"statusSignature,omitzero"`
	// OCSP response creation time
	ProducedAt Time `json:"producedAt,omitzero"`
	// Creation time of the current OCSP record
	ThisUpdate Time `json:"thisUpdate,omitzero"`
	// Creation time of the next OCSP record
	NextUpdate Time `json:"nextUpdate,omitzero"`
	// Certificates of the response
	CertIDs []string `json:"certIds,omitzero"`
	// Certificate the response is signed with
	CertID string `json:"certId,omitzero"`
	// The certificate tells its status itself: the response is signed with its key (CERT_STATUS_BY_OCSP only)
	SignedBySubject bool `json:"signedBySubject,omitzero"`
	// Certificates of the response (CERT_STATUS_BY_OCSP only)
	Certificates [][]byte `json:"certificates,omitzero"`
	// The right of the responder to answer for the issuer (RFC 6960, 4.2.2.2): "AUTHORIZED", "NOT_AUTHORIZED";
	// "NOT_CHECKED" - the issuer or the certificate of the responder is not known (CERT_STATUS_BY_OCSP only)
	ResponderAuthorization string `json:"responderAuthorization,omitzero"`
	// The right of the responder is given by a trusted list (CERT_STATUS_BY_OCSP only)
	ResponderByTrustList bool `json:"responderByTrustList,omitzero"`
	// The nonce of the response is the one of the request; absent - the request has no nonce (CERT_STATUS_BY_OCSP only)
	NonceMatches *bool `json:"nonceMatches,omitzero"`
}

// CertValidation: Result of the validation of a certificate
type CertValidation struct {
	// Validation check time value
	ValidateTime Time `json:"validateTime"`
	// User certificate identifier
	SubjectCertID string `json:"subjectCertId"`
	// User certificate validity period
	Validity Validity `json:"validity"`
	// The certificate has expired
	Expired bool `json:"expired"`
	// The certificate is self-signed
	SelfSigned bool `json:"selfSigned"`
	// The certificate is trusted
	Trusted bool `json:"trusted"`
	// Status of the certificate's electronic signature: "VALID", "INVALID", "FAILED"
	StatusSignature VerifyStatus `json:"statusSignature"`
	// Issuer certificate identifier
	IssuerCertID string `json:"issuerCertId,omitzero"`
	// Result of checking the user certificate using CRL
	ValidateByCRL *ValidateByCRLInfo `json:"validateByCRL,omitzero"`
	// Result of checking the user certificate using OCSP
	ValidateByOCSP *ValidateByOCSPInfo `json:"validateByOCSP,omitzero"`
}

// QCStatements: A statement of the extension qcStatements
type QCStatements struct {
	// Identifier of the statement (OID)
	StatementID string `json:"statementId"`
	// Value of the statement, in text
	StatementInfo string `json:"statementInfo,omitzero"`
}

// OtherName: otherName of GeneralName
type OtherName struct {
	// Type of the name (OID)
	TypeID string `json:"typeId"`
	// The value (DER)
	Value []byte `json:"value,omitzero"`
}

// GeneralNames: An element of GeneralNames: one of the fields
type GeneralNames struct {
	// dNSName
	DNS string `json:"dns,omitzero"`
	// rfc822Name
	Email string `json:"email,omitzero"`
	// uniformResourceIdentifier
	URI string `json:"uri,omitzero"`
	// otherName
	OtherName *OtherName `json:"otherName,omitzero"`
	// A name of another kind (DER)
	Bytes []byte `json:"bytes,omitzero"`
}

// PolicyQualifier: A qualifier of a certificate policy
type PolicyQualifier struct {
	// Identifier of the qualifier (OID)
	PolicyQualifierID string `json:"policyQualifierId"`
	// The value (DER)
	Qualifier []byte `json:"qualifier,omitzero"`
	// The address of the certification practice statement
	CPS string `json:"cps,omitzero"`
}

// CertificatePolicy: A certificate policy
type CertificatePolicy struct {
	// Identifier of the policy (OID)
	PolicyIdentifier string `json:"policyIdentifier"`
	// Qualifiers of the policy
	PolicyQualifiers []PolicyQualifier `json:"policyQualifiers,omitzero"`
}

// Attribute: An attribute of the extension subjectDirectoryAttributes
type Attribute struct {
	// Attribute type (OID)
	Type string `json:"type"`
	// Value, if it is a string; otherwise it is in bytes
	Value string `json:"value,omitzero"`
	// The value (DER)
	Bytes []byte `json:"bytes,omitzero"`
	// "DRFO", "EDRPOU", "EDDR"
	FriendlyName string `json:"friendlyName,omitzero"`
}

// AttributeInfo: An attribute
type AttributeInfo struct {
	// Attribute type (OID)
	Type string `json:"type"`
	// Attribute value (DER)
	Bytes []byte `json:"bytes,omitzero"`
}

// CAInfoAccessDescriptor: An element of authorityInfoAccess or subjectInfoAccess: one of the fields
type CAInfoAccessDescriptor struct {
	// Address of the OCSP responder
	OCSP string `json:"ocsp,omitzero"`
	// Address of the certificates of the issuer
	CAIssuers string `json:"caIssuers,omitzero"`
	// Address of the time-stamping service
	TimeStamping string `json:"timeStamping,omitzero"`
	// An access of another kind: its method (OID) and location (DER)
	AccessMethod string `json:"accessMethod,omitzero"`
	// Location that is not a URI (DER of GeneralName)
	AccessLocation []byte `json:"accessLocation,omitzero"`
}

// DecodedExtensionValue: Decoded value of an extension: the fields of the extension
type DecodedExtensionValue struct {
	// keyUsage: the bit digitalSignature
	DigitalSignature bool `json:"digitalSignature,omitzero"`
	// keyUsage: the bit nonRepudiation (contentCommitment)
	ContentCommitment bool `json:"contentCommitment,omitzero"`
	// keyUsage: the bit keyEncipherment
	KeyEncipherment bool `json:"keyEncipherment,omitzero"`
	// keyUsage: the bit dataEncipherment
	DataEncipherment bool `json:"dataEncipherment,omitzero"`
	// keyUsage: the bit keyAgreement
	KeyAgreement bool `json:"keyAgreement,omitzero"`
	// keyUsage: the bit keyCertSign
	KeyCertSign bool `json:"keyCertSign,omitzero"`
	// keyUsage: the bit cRLSign
	CRLSign bool `json:"crlSign,omitzero"`
	// keyUsage: the bit encipherOnly
	EncipherOnly bool `json:"encipherOnly,omitzero"`
	// keyUsage: the bit decipherOnly
	DecipherOnly bool `json:"decipherOnly,omitzero"`
	// Key identifier (subjectKeyIdentifier, authorityKeyIdentifier)
	KeyIdentifier string `json:"keyIdentifier,omitzero"`
	// Serial number of the certificate of the issuer (authorityKeyIdentifier)
	AuthorityCertSerialNumber string `json:"authorityCertSerialNumber,omitzero"`
	// A CA certificate (basicConstraints)
	CA bool `json:"cA,omitzero"`
	// Longest chain below the CA (basicConstraints)
	PathLenConstraint *int `json:"pathLenConstraint,omitzero"`
	// Key purposes, OIDs (extendedKeyUsage)
	KeyPurposeID []string `json:"keyPurposeId,omitzero"`
	// Statements of a qualified certificate
	QCStatements []QCStatements `json:"qcStatements,omitzero"`
	// Alternative names (subjectAltName, issuerAltName)
	GeneralNames []GeneralNames `json:"generalNames,omitzero"`
	// Certificate policies
	CertificatePolicies []CertificatePolicy `json:"certificatePolicies,omitzero"`
	// Addresses of CRLs (cRLDistributionPoints, freshestCRL)
	DistributionPoints []string `json:"distributionPoints,omitzero"`
	// Addresses of services (authorityInfoAccess, subjectInfoAccess)
	AccessDescriptions []CAInfoAccessDescriptor `json:"accessDescriptions,omitzero"`
	// Attributes (subjectDirectoryAttributes)
	Attributes []Attribute `json:"attributes,omitzero"`
	// Taxpayer number of the person (subjectDirectoryAttributes)
	DRFO string `json:"DRFO,omitzero"`
	// Code of the organization (subjectDirectoryAttributes)
	EDRPOU string `json:"EDRPOU,omitzero"`
	// Number in the demographic register (subjectDirectoryAttributes)
	EDDR string `json:"EDDR,omitzero"`
}

// DecodedExtension: A decoded extension
type DecodedExtension struct {
	// Extension name
	ID string `json:"id"`
	// Extension value
	Value *DecodedExtensionValue `json:"value,omitzero"`
}

// Extension: An extension of a certificate
type Extension struct {
	// Extension identifier
	ExtnID string `json:"extnId"`
	// The extension is critical
	Critical bool `json:"critical,omitzero"`
	// Encoded extension value
	ExtnValue []byte `json:"extnValue"`
	// Decoded extension value
	Decoded *DecodedExtension `json:"decoded,omitzero"`
}

// KeyUsage: Key usage: the bits that are set
type KeyUsage struct {
	// The bit digitalSignature
	DigitalSignature bool `json:"digitalSignature,omitzero"`
	// The bit nonRepudiation (contentCommitment)
	ContentCommitment bool `json:"contentCommitment,omitzero"`
	// The bit keyEncipherment
	KeyEncipherment bool `json:"keyEncipherment,omitzero"`
	// The bit dataEncipherment
	DataEncipherment bool `json:"dataEncipherment,omitzero"`
	// The bit keyAgreement
	KeyAgreement bool `json:"keyAgreement,omitzero"`
	// The bit keyCertSign
	KeyCertSign bool `json:"keyCertSign,omitzero"`
	// The bit cRLSign
	CRLSign bool `json:"crlSign,omitzero"`
	// The bit encipherOnly
	EncipherOnly bool `json:"encipherOnly,omitzero"`
	// The bit decipherOnly
	DecipherOnly bool `json:"decipherOnly,omitzero"`
}

// CMProviderModule: A PKCS #11 module of the provider PKCS11
type CMProviderModule struct {
	// Name of the module from the configuration
	Name string `json:"name"`
	// The module is loaded
	Loaded bool `json:"loaded"`
	// Short description of the provider
	Description string `json:"description,omitzero"`
	// Name of the provider manufacturer
	Manufacturer string `json:"manufacturer,omitzero"`
	// Provider library version in the major.minor.build format
	LibVersion string `json:"libVersion,omitzero"`
	// Version of PKCS #11 of the module
	CryptokiVersion string `json:"cryptokiVersion,omitzero"`
}

// CMProvider: A storage provider
type CMProvider struct {
	// Provider identifier. A unique value, for example: "PKCS12", "TOKEN"
	ID string `json:"id"`
	// Provider API version in the major.minor.build format
	APIVersion string `json:"apiVersion"`
	// Provider library version in the major.minor.build format
	LibVersion string `json:"libVersion"`
	// Short description of the provider
	Description string `json:"description"`
	// Name of the provider manufacturer
	Manufacturer string `json:"manufacturer"`
	// Support of the "STORAGES" method
	SupportListStorages bool `json:"supportListStorages"`
	// Provider capability flags
	Flags *int `json:"flags,omitzero"`
	// The libraries the provider works through
	Modules []CMProviderModule `json:"modules,omitzero"`
}

// RevokedCertInfo: A certificate of a CRL
type RevokedCertInfo struct {
	// Serial number of the revoked certificate
	UserCertificate string `json:"userCertificate"`
	// Revocation time
	RevocationDate Time `json:"revocationDate"`
	// Revocation reason Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
	// "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
	// "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
	CRLReason string `json:"crlReason,omitzero"`
	// Invalidity time
	InvalidityDate Time `json:"invalidityDate,omitzero"`
}

// CRLInfo: A certificate revocation list
type CRLInfo struct {
	// CRL identifier, if it is asked by it or is in the cache
	CRLID string `json:"crlId,omitzero"`
	// Issuer description
	Issuer map[string]string `json:"issuer"`
	// Creation time of the current CRL
	ThisUpdate Time `json:"thisUpdate"`
	// Creation time of the next CRL
	NextUpdate Time `json:"nextUpdate"`
	// Number of revoked certificates
	CountRevokedCerts int `json:"countRevokedCerts"`
	// CA key identifier
	AuthorityKeyID string `json:"authorityKeyId"`
	// CRL issue sequence number
	CRLNumber string `json:"crlNumber,omitzero"`
	// Number of the full CRL issue
	DeltaCRLIndicator string `json:"deltaCrlIndicator,omitzero"`
	// Revoked certificates
	RevokedCerts []RevokedCertInfo `json:"revokedCerts,omitzero"`
	// The addresses of the full CRL
	DistributionPoints []string `json:"distributionPoints,omitzero"`
	// Delta CRL storage URLs
	FreshestCRL []string `json:"freshestCRL,omitzero"`
}

// AddedCRL: Result of adding a CRL
type AddedCRL struct {
	// CRL identifier
	CRLID string `json:"crlId"`
	// The CRL was not in the cache
	IsUnique bool `json:"isUnique"`
}

// CRLsList: A part of the list of the CRLs of the cache
type CRLsList struct {
	// CRL identifiers
	CRLIDs []string `json:"crlIds"`
	// Information about the CRLs, if it is asked for
	CRLInfos []CRLInfo `json:"crlInfos,omitzero"`
	// How many CRLs the cache has
	Count int `json:"count"`
	// Index of the first CRL
	Offset int `json:"offset"`
	// Maximum number of CRLs
	PageSize int `json:"pageSize"`
}

// MechanismInfo: A mechanism of a storage: the key algorithm with its parameters and signature algorithms
type MechanismInfo struct {
	// The key algorithm or, in a key wrap mechanism, the wrap algorithm (OID)
	ID KeyAlgo `json:"id"`
	// Name of the mechanism
	Name string `json:"name"`
	// The curves or the lengths of RSA keys
	KeyParam []KeyParameter `json:"keyParam,omitzero"`
	// Signature algorithms of such a key
	SignAlgo []SignAlgo `json:"signAlgo,omitzero"`
	// A key wrap mechanism: the algorithms of the keys it is used with
	KeyAlgo []KeyAlgo `json:"keyAlgo,omitzero"`
	// A key wrap mechanism: the key derivation functions it is used with (OID)
	DhKDF []string `json:"dhKdf,omitzero"`
}

// ExtensionRequest: Extensions requested for a certificate
type ExtensionRequest struct {
	// Key purposes (OID)
	ExtendedKeyUsage []string `json:"extendedKeyUsage,omitzero"`
	// Key identifier
	SubjectKeyIdentifier string `json:"subjectKeyIdentifier,omitzero"`
	// The attestation of the key (DER)
	PKABytes []byte `json:"pkaBytes,omitzero"`
	// Extensions
	Extensions []Extension `json:"extensions,omitzero"`
}

// VerifyCSRInfo: A certificate request and the result of its verification
type VerifyCSRInfo struct {
	// Certificate request version
	Version int `json:"version"`
	// Description of the key owner
	Subject map[string]string `json:"subject,omitzero"`
	// Attributes of the request
	Attributes []AttributeInfo `json:"attributes,omitzero"`
	// Key identifier, calculated on the public key value with the corresponding digest algorithm
	KeyID string `json:"keyId,omitzero"`
	// Key identifier keyId2 (based on Kupyna-256)
	KeyID2 string `json:"keyId2,omitzero"`
	// Electronic signature status: "VALID", "INVALID", "FAILED"
	StatusSignature VerifyStatus `json:"statusSignature,omitzero"`
	// Signature of the request
	SignatureInfo *SignatureInfo `json:"signatureInfo,omitzero"`
	// Public key parameters
	SubjectPublicKeyInfo *SubjectPublicKeyInfo `json:"subjectPublicKeyInfo,omitzero"`
	// Certificate request extensions
	ExtensionRequest *ExtensionRequest `json:"extensionRequest,omitzero"`
}

// DigestInfo: Result of hashing
type DigestInfo struct {
	// Hashing algorithm that was used
	HashAlgo HashAlgo `json:"hashAlgo"`
	// Signature algorithm from the request, if it signs a message representative
	SignAlgo SignAlgo `json:"signAlgo,omitzero"`
	// The hash or the message representative
	Bytes []byte `json:"bytes"`
	// bytes is the message representative, not a hash
	MessageRepresentative bool `json:"messageRepresentative"`
}

// EncryptResult: Encrypted data
type EncryptResult struct {
	// The encrypted data (CMS EnvelopedData), if they are not written to the output
	Bytes []byte `json:"bytes,omitzero"`
	// How many octets are written to the output
	Size int64 `json:"size,omitzero"`
}

// DecryptedContent: Decrypted data
type DecryptedContent struct {
	// The data, if they are decrypted and not written to the output
	Bytes []byte `json:"bytes,omitzero"`
	// How many octets are written to the output
	Size int64 `json:"size,omitzero"`
	// Data type identifier
	Type string `json:"type"`
}

// EncryptedContent: The encrypted data, their algorithm (OID) and its parameters
type EncryptedContent struct {
	// Encrypted data, with returnEncryptedContent
	Bytes []byte `json:"bytes,omitzero"`
	// Encryption algorithm identifier
	Algorithm string `json:"algorithm,omitzero"`
	// Encryption parameters
	Parameters []byte `json:"parameters,omitzero"`
	// Encryption key, with returnEncryptionKey
	DataEncryptionKey []byte `json:"dataEncryptionKey,omitzero"`
}

// RecipientKey: The key of a recipient: by the issuer and the serial number of the certificate or by the key identifier
type RecipientKey struct {
	// Description of the certificate issuer
	Issuer map[string]string `json:"issuer,omitzero"`
	// The name of the issuer (DER)
	IssuerBytes []byte `json:"issuerBytes,omitzero"`
	// Serial number of the recipient certificate
	SerialNumber string `json:"serialNumber,omitzero"`
	// Recipient key identifier
	KeyID string `json:"keyId,omitzero"`
	// The certificate of the recipient, if it is in the cache
	CertID string `json:"certId,omitzero"`
}

// DecryptedData: Result of the decryption
type DecryptedData struct {
	// Decrypted data
	Content DecryptedContent `json:"content"`
	// Encryption parameters and encrypted data
	EncryptedContent *EncryptedContent `json:"encryptedContent,omitzero"`
	// Recipients
	RecipientKeys []RecipientKey `json:"recipientKeys,omitzero"`
	// The key the data are decrypted by
	RecipientKeyID string `json:"recipientKeyId,omitzero"`
	// The certificates of the originator in the encrypted data
	OriginatorCertIDs []string `json:"originatorCertIds,omitzero"`
	// Certificate of the originator
	OriginatorCertID string `json:"originatorCertId,omitzero"`
	// Unprotected attributes
	UnprotectedAttrs []AttributeInfo `json:"unprotectedAttrs,omitzero"`
	// The certificates that are missing
	ExpectedCerts []ExpectedCertInfo `json:"expectedCerts,omitzero"`
}

// CertCacheInfo: State of the certificate cache
type CertCacheInfo struct {
	// Number of trusted certificates in the certificate cache
	CountTrustedCerts int `json:"countTrustedCerts"`
	// Total number of certificates in the certificate cache
	CountCerts int `json:"countCerts"`
}

// CRLCacheInfo: State of the CRL cache
type CRLCacheInfo struct {
	// Number of CRLs in the CRL cache
	CountCRLs int `json:"countCrls"`
	// Delta CRL is used
	UseDeltaCRL bool `json:"useDeltaCrl"`
}

// TrustListUpdateInfo: An address of a trusted list and the last request to it (INIT, LIST_TRUST_LISTS)
type TrustListUpdateInfo struct {
	// Address of the trusted list
	URL string `json:"url"`
	// Time of the last request to the address (UTC); absent until the address is asked
	CheckTime Time `json:"checkTime,omitzero"`
	// The last request: "UPDATED" - the list is downloaded and accepted, "NOT_MODIFIED" - the server has the list that
	// is accepted, "FAILED" - no answer or the list of the answer is not accepted; absent until the address is asked
	State string `json:"state,omitzero"`
	// Error code of "FAILED": CONNECTION_ERROR, HTTP_STATUS_NOT_OK or the error of ADD_TRUST_LIST
	ErrorCode *int `json:"errorCode,omitzero"`
	// Error name of "FAILED"
	Error string `json:"error,omitzero"`
	// Identifier of the trusted list accepted from this address; absent until a list is accepted
	ListID string `json:"listId,omitzero"`
}

// TrustListCacheInfo: State of the trusted lists
type TrustListCacheInfo struct {
	// Number of trusted lists applied from the directory; absent without the directory
	CountLists int `json:"countLists,omitzero"`
	// Number of trusted lists of the directory that are not accepted; absent without the directory
	CountRefusedLists int `json:"countRefusedLists,omitzero"`
	// The accepted lists whose next update time is passed; absent without the directory
	CountListsNextUpdatePassed int `json:"countListsNextUpdatePassed,omitzero"`
	// The addresses of the trusted lists (trustListCache.trustListUrls) and the last request to each of them; absent
	// without the addresses
	Updates []TrustListUpdateInfo `json:"updates,omitzero"`
}

// FailedCMProvider: A provider that is not loaded
type FailedCMProvider struct {
	// Provider library name
	Lib string `json:"lib"`
	// Load error code
	ErrorCode int `json:"errorCode"`
	// Error name
	Error string `json:"error"`
}

// CMProvidersInfo: Storage providers of the initialization
type CMProvidersInfo struct {
	// How many providers INIT asks for
	Requested int `json:"requested"`
	// Number of successfully loaded providers
	Loaded int `json:"loaded"`
	// Providers that are not loaded: it is not an error of INIT
	Failed []FailedCMProvider `json:"failed"`
}

// InitResponse: The result of INIT: the parameters the library works with
type InitResponse struct {
	// Number of loaded storage providers
	CountCMProviders *int `json:"countCmProviders,omitzero"`
	// Storage providers; absent for the shared memory
	CMProviders *CMProvidersInfo `json:"cmProviders,omitzero"`
	// Information about the certificate cache state
	CertCache CertCacheInfo `json:"certCache"`
	// Information about the CRL cache state
	CRLCache CRLCacheInfo `json:"crlCache"`
	// Trusted lists; present with their directory or their addresses
	TrustListCache *TrustListCacheInfo `json:"trustListCache,omitzero"`
	// OCSP parameters
	OCSP *OCSPParams `json:"ocsp,omitzero"`
	// TSP parameters
	TSP *TSPParams `json:"tsp,omitzero"`
	// Proxy server
	Proxy *ProxyParams `json:"proxy,omitzero"`
	// The network is not used
	Offline bool `json:"offline"`
	// VERIFY and AUGMENT_CMS use CRLs only
	ValidationByCRL bool `json:"validationByCrl"`
	// The accuracy (seconds) of a time-stamp token without the accuracy field
	TimeStampOrderTolerance int `json:"timeStampOrderTolerance"`
	// An OCSP responder of a trusted list is accepted for the CA
	TrustListOCSPResponders bool `json:"trustListOcspResponders"`
	// FULL-ETSI: the name of the policy of the validations that do not set one; "custom" - given by values
	ValidationPolicy string `json:"validationPolicy"`
}

// Key: A key of a storage
type Key struct {
	// Key identifier
	ID string `json:"id"`
	// Key identifier keyId2 (based on Kupyna-256)
	KeyID2 string `json:"keyId2,omitzero"`
	// Key algorithm (OID)
	MechanismID KeyAlgo `json:"mechanismId"`
	// Curve (OID) or length of an RSA key in bits
	ParameterID KeyParameter `json:"parameterId"`
	// Text label of the key
	Label string `json:"label,omitzero"`
	// Text label of the application
	Application string `json:"application,omitzero"`
	// Certificate identifier in the certificate cache
	CertID string `json:"certId,omitzero"`
	// The confirmation the key needs before each operation: "BUTTON" - the button of the storage has to be held;
	// "BUTTON_EACH" - a new press of the button for every operation; "CONFIRM" - a confirmation is needed, the storage
	// does not tell how
	Presence KeyPresence `json:"presence,omitzero"`
	// The PIV slot the key is in: "9A", "9C", "9D" or "9E"
	PIVSlot string `json:"pivSlot,omitzero"`
	// The algorithms the key signs with (OID)
	SignAlgo []SignAlgo `json:"signAlgo,omitzero"`
	// Public key; only when it is asked for
	PublicKey []byte `json:"publicKey,omitzero"`
	// Certificate of the key, if it is in the cache (SELECT_KEY)
	Certificate []byte `json:"certificate,omitzero"`
}

// KeyState: State of the selected key
type KeyState struct {
	// Confirmation the key needs
	Presence KeyPresence `json:"presence,omitzero"`
	// The button of the storage is pressed
	ButtonPressed *bool `json:"buttonPressed,omitzero"`
	// The key will perform the operation now: for "BUTTON" - the button is pressed; for "BUTTON_EACH" - the button is
	// pressed and this press is not yet used by an operation
	Ready bool `json:"ready"`
}

// ExportedKey: An exported key: PKCS #8 EncryptedPrivateKeyInfo and the algorithms (OID) it is encrypted with
type ExportedKey struct {
	// PrivateKeyInfo or, with a password, EncryptedPrivateKeyInfo
	Bytes []byte `json:"bytes"`
	// Encryption algorithm, with a password
	Cipher CipherAlgo `json:"cipher,omitzero"`
	// Function of PBKDF2 (OID), with a password
	KDF string `json:"kdf,omitzero"`
	// Number of iterations, with a password
	Iterations *int `json:"iterations,omitzero"`
}

// KeyStorage: A key storage: a file or a device
type KeyStorage struct {
	// Storage identifier
	ID string `json:"id"`
	// Storage manufacturer
	Manufacturer string `json:"manufacturer"`
	// Storage model
	Model string `json:"model"`
	// Storage description
	Description string `json:"description"`
	// Storage serial number
	Serial string `json:"serial"`
	// Storage text label
	Label string `json:"label"`
	// The previous password entry attempt was incorrect, the number of password entry attempts has been reduced
	PasswordCountLow bool `json:"passwordCountLow"`
	// Last password entry attempt
	PasswordFinalTry bool `json:"passwordFinalTry"`
	// Password is locked
	PasswordLocked bool `json:"passwordLocked"`
	// The password must be changed
	PasswordToBeChanged bool `json:"passwordToBeChanged"`
	// Number of attempts remaining before the password is locked. 255 - not limited or not known
	PasswordAttemptsLeft int `json:"passwordAttemptsLeft"`
	// Minimum password length
	PasswordMinLen int `json:"passwordMinLen"`
	// Maximum password length
	PasswordMaxLen int `json:"passwordMaxLen"`
	// The PKCS #11 module of the token
	Module string `json:"module,omitzero"`
	// The flags of the token (CK_TOKEN_INFO), hexadecimal
	Flags string `json:"flags,omitzero"`
	// Maximum number of sessions. Depends on the provider
	MaxSessionCount *int `json:"maxSessionCount,omitzero"`
	// Current number of sessions. Depends on the provider
	SessionCount *int `json:"sessionCount,omitzero"`
	// Maximum number of read-write sessions. Depends on the provider
	MaxRWSessionCount *int `json:"maxRwSessionCount,omitzero"`
	// Current number of read-write sessions. Depends on the provider
	RWSessionCount *int `json:"rwSessionCount,omitzero"`
	// Total amount of public memory. Depends on the provider
	TotalPublicMemory *int64 `json:"totalPublicMemory,omitzero"`
	// Free amount of public memory. Depends on the provider
	FreePublicMemory *int64 `json:"freePublicMemory,omitzero"`
	// Total amount of private memory. Depends on the provider
	TotalPrivateMemory *int64 `json:"totalPrivateMemory,omitzero"`
	// Free amount of private memory. Depends on the provider
	FreePrivateMemory *int64 `json:"freePrivateMemory,omitzero"`
	// Hardware version. Depends on the provider
	HardwareVersion string `json:"hardwareVersion,omitzero"`
	// Firmware version. Depends on the provider
	FirmwareVersion string `json:"firmwareVersion,omitzero"`
	// Clock of the device as it gives it (YYYYMMDDhhmmss00); empty - no clock
	UTCTime string `json:"utcTime,omitzero"`
}

// KeyStorageInfo: The result of OPEN
type KeyStorageInfo struct {
	// Storage identifier
	ID string `json:"id"`
	// Storage description
	Description string `json:"description"`
	// Storage manufacturer
	Manufacturer string `json:"manufacturer"`
	// Storage model
	Model string `json:"model"`
	// Storage serial number
	Serial string `json:"serial"`
	// User-defined text description of the storage
	Label string `json:"label"`
	// The PKCS #11 module of the token
	Module string `json:"module,omitzero"`
	// The mechanisms available for use
	Mechanisms []MechanismInfo `json:"mechanisms,omitzero"`
	// Number of certificates of the storage that are not read
	CertsNotRead *int `json:"certsNotRead,omitzero"`
	// The storage has PIV slots
	PIV bool `json:"piv"`
}

// ModifyCMSResult: Result of the change of signed data
type ModifyCMSResult struct {
	// SignedData version
	Version int `json:"version"`
	// Hash algorithm identifiers
	DigestAlgorithms []string `json:"digestAlgorithms"`
	// Content, with returnContent
	Content *SignContent `json:"content,omitzero"`
	// Basic information for each signature
	SignatureInfos []SignatureInfoEx `json:"signatureInfos"`
	// Certificates, with returnCerts
	Certificates [][]byte `json:"certificates,omitzero"`
	// CRLs, with returnCrls
	CRLs [][]byte `json:"crls,omitzero"`
	// Changed signed data
	Bytes []byte `json:"bytes,omitzero"`
}

// SignContent: Content of signed data
type SignContent struct {
	// Content type (OID)
	Type string `json:"type,omitzero"`
	// Content
	Bytes []byte `json:"bytes,omitzero"`
}

// SignatureInfoEx: A signature of signed data
type SignatureInfoEx struct {
	// SignerInfo version
	Version int `json:"version"`
	// Serial number of the certificate of the signer
	SerialNumber string `json:"serialNumber,omitzero"`
	// Issuer of the certificate of the signer (DER)
	IssuerBytes []byte `json:"issuerBytes,omitzero"`
	// Issuer of the certificate of the signer
	Issuer map[string]string `json:"issuer,omitzero"`
	// Key identifier of the signer
	KeyID string `json:"keyId,omitzero"`
	// Signature algorithm identifier
	SignAlgo SignAlgo `json:"signAlgo,omitzero"`
	// Hash algorithm identifier
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
	// Content type identifier
	ContentType string `json:"contentType,omitzero"`
	// Message (content) digest value
	MessageDigest []byte `json:"messageDigest,omitzero"`
	// DER-encoded SignerInfo structure
	Bytes []byte `json:"bytes,omitzero"`
}

// ErrorDetails: What the library tells of an error besides its code
type ErrorDetails struct {
	// The certificates that are missing
	ExpectedCerts []ExpectedCertInfo `json:"expectedCerts,omitzero"`
	// The CRLs that are missing
	ExpectedCRLs []ExpectedCRLInfo `json:"expectedCrls,omitzero"`
	// ADD_TRUST_LIST: why the list is not accepted
	Detail string `json:"detail,omitzero"`
	// ADD_TRUST_LIST: the error of parsing the XML
	XMLError string `json:"xmlError,omitzero"`
	// ADD_TRUST_LIST: at what octet it is found
	XMLErrorOffset *int `json:"xmlErrorOffset,omitzero"`
}

// SelfTestAlgorithm: State of the self-test of an algorithm
type SelfTestAlgorithm struct {
	// Name of the algorithm
	Name string `json:"name"`
	// "PASSED", "FAILED" or "NOT_RUN"
	State string `json:"state"`
}

// SelfTestResult: State of the self-tests
type SelfTestResult struct {
	// Self-tests
	Algorithms []SelfTestAlgorithm `json:"algorithms"`
	// The self-tests of all the algorithms are run and passed
	Passed bool `json:"passed"`
}

// SignedDocument: A signature
type SignedDocument struct {
	// SIGN: the identifier of the data in the request
	ID string `json:"id,omitzero"`
	// Signature data
	Bytes []byte `json:"bytes"`
	// Content type identifier
	ContentType string `json:"contentType,omitzero"`
	// Message digest value
	MessageDigest []byte `json:"messageDigest,omitzero"`
	// Remarks, e.g. the CRL of an OCSP responder not embedded (size limit)
	Warnings []string `json:"warnings,omitzero"`
	// Host time (untrusted)
	SigningTime Time `json:"signingTime,omitzero"`
	// Content timestamp value
	ContentTimeStamp Time `json:"contentTimeStamp,omitzero"`
	// Signature timestamp value
	SignatureTimeStamp Time `json:"signatureTimeStamp,omitzero"`
	// Archive timestamp value
	ArchiveTimeStamp Time `json:"archiveTimeStamp,omitzero"`
	// XAdES: value of the attribute Id of the signature
	SignatureID string `json:"signatureId,omitzero"`
}

// SignResult: Result of signing
type SignResult struct {
	// Identifier of the digest algorithm that was used
	DigestAlgo HashAlgo `json:"digestAlgo"`
	// Certificate of the signer; absent - signed without a certificate
	SignerCertID string `json:"signerCertId,omitzero"`
	// In the order of the data
	Signatures []SignedDocument `json:"signatures"`
}

// TrustServiceStatus: A status of a trust service in time
type TrustServiceStatus struct {
	// The last part of the status identifier: "granted", "withdrawn", "recognisedatnationallevel"
	Status string `json:"status"`
	// Time the status started (UTC)
	From Time `json:"from,omitzero"`
	// Absent for the current status
	To Time `json:"to,omitzero"`
}

// TrustService: A service of a trusted list a certificate is the certificate of
type TrustService struct {
	// Identifier of the trusted list
	ListID string `json:"listId"`
	// The part of the type identifier after "/Svctype/": "CA/QC", "TSA/QTST", "Certstatus/OCSP/QC"
	Type string `json:"type"`
	// Name of the trust service provider
	TSPName string `json:"tspName,omitzero"`
	// The registration identifier of the provider from TSPTradeName (ETSI TS 119 612, 5.4.2): "NTRUA-36865753"
	TSPID string `json:"tspId,omitzero"`
	// Name of the service
	ServiceName string `json:"serviceName,omitzero"`
	// The service is for electronic signatures
	ForESignatures bool `json:"forESignatures"`
	// The service is for electronic seals
	ForESeals bool `json:"forESeals"`
	// The first is the current status, then the previous ones
	Statuses []TrustServiceStatus `json:"statuses,omitzero"`
}

// TrustListInfo: The result of ADD_TRUST_LIST
type TrustListInfo struct {
	// Identifier of the trusted list: its first distribution point (DistributionPoints), or the territory and the type
	// of the list if there is none
	ListID string `json:"listId"`
	// Type of the trusted list: the last part of the TSLType identifier
	Type string `json:"type,omitzero"`
	// Scheme territory (SchemeTerritory)
	Territory string `json:"territory,omitzero"`
	// The name of the scheme: in English if the list has it, else the first one
	SchemeName string `json:"schemeName,omitzero"`
	// Name of the scheme operator
	SchemeOperatorName string `json:"schemeOperatorName,omitzero"`
	// Sequence number of the trusted list (TSLSequenceNumber)
	SequenceNumber int `json:"sequenceNumber"`
	// Issue time of the trusted list (UTC)
	ListIssueDateTime Time `json:"listIssueDateTime,omitzero"`
	// Time of the next update (UTC)
	NextUpdate Time `json:"nextUpdate,omitzero"`
	// Identifier of the certificate the trusted list is signed with
	SignerCertID string `json:"signerCertId,omitzero"`
	// Number of trust service providers
	CountProviders int `json:"countProviders"`
	// Number of services
	CountServices int `json:"countServices"`
	// Number of certificates of the services
	CountCerts int `json:"countCerts"`
	// Number of certificates that were not in the certificate cache
	CountAddedCerts int `json:"countAddedCerts"`
	// Number of certificates of the trusted list that are trusted at this time
	CountTrustedCerts int `json:"countTrustedCerts"`
	// Number of certificates the library did not parse (for example, x.509 version 1); their services are not taken
	// into account
	CountSkippedCerts int `json:"countSkippedCerts"`
	// The list is saved in the directory of trusted lists
	Stored bool `json:"stored"`
	// Remarks on the certificate that signs the list (ETSI TS 119 612, 5.7.1) and on the list itself
	Warnings []string `json:"warnings,omitzero"`
}

// AcceptedTrustList: An accepted trusted list (LIST_TRUST_LISTS)
type AcceptedTrustList struct {
	// Identifier of the list
	ListID string `json:"listId"`
	// Type of the list
	Type string `json:"type,omitzero"`
	// Scheme territory
	Territory string `json:"territory,omitzero"`
	// The name of the scheme: in English if the list has it, else the first one
	SchemeName string `json:"schemeName,omitzero"`
	// Name of the scheme operator
	SchemeOperatorName string `json:"schemeOperatorName,omitzero"`
	// Sequence number of the list
	SequenceNumber int `json:"sequenceNumber"`
	// Issue time of the list
	ListIssueDateTime Time `json:"listIssueDateTime,omitzero"`
	// Next update time
	NextUpdate Time `json:"nextUpdate,omitzero"`
	// The next update time of the list is passed: the list is to be obtained again
	NextUpdatePassed bool `json:"nextUpdatePassed"`
	// Identifier of the certificate that signs the list
	SignerCertID string `json:"signerCertId,omitzero"`
	// Number of the certificates of the services of the list
	CountCerts int `json:"countCerts"`
	// Number of the certificates trusted by the list when it was accepted
	CountTrustedCerts int `json:"countTrustedCerts"`
	// The list is kept in the directory of trusted lists
	Stored bool `json:"stored"`
}

// SignaturePolicy: Signature policy
type SignaturePolicy struct {
	// Signature policy identifier
	SigPolicyID string `json:"sigPolicyId"`
}

// TimeStampInfo: A time-stamp
type TimeStampInfo struct {
	// Timestamp value
	GenTime Time `json:"genTime"`
	// TSP policy identifier
	PolicyID string `json:"policyId"`
	// Hash algorithm identifier
	HashAlgo HashAlgo `json:"hashAlgo"`
	// Hash from the time-stamp
	HashedMessage []byte `json:"hashedMessage"`
	// Timestamp value status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
	StatusDigest VerifyStatus `json:"statusDigest"`
	// Timestamp signature verification status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID",
	// "VALID"
	StatusSignature VerifyStatus `json:"statusSignature"`
	// Status of the TSA certificate at the time of the time-stamp: "VALID" - the time-stamp is used, "INVALID",
	// "INDETERMINATE" - it is not used. Absent for the validation type STRUCT and for a time-stamp that is not valid
	// itself
	StatusCertificate VerifyStatus `json:"statusCertificate,omitzero"`
	// Identifier of the timestamp signer's certificate
	SignerCertID string `json:"signerCertId"`
}

// HashInfo: A hash value with its algorithm
type HashInfo struct {
	// Hash algorithm identifier
	HashAlgo HashAlgo `json:"hashAlgo,omitzero"`
	// Parameters of the hash algorithm (DER)
	HashAlgoParams []byte `json:"hashAlgoParams,omitzero"`
	// Hash value
	HashValue []byte `json:"hashValue,omitzero"`
}

// CertRefInfo: A reference to a certificate
type CertRefInfo struct {
	// Information about the certificate hash
	CertHash *HashInfo `json:"certHash,omitzero"`
	// Issuer of the certificate
	Issuer map[string]string `json:"issuer,omitzero"`
	// Certificate serial number
	SerialNumber string `json:"serialNumber,omitzero"`
	// Status of the match between the certificate hash and the certificate
	Status VerifyStatus `json:"status,omitzero"`
}

// CRLIdentifier: Identifier of a CRL
type CRLIdentifier struct {
	// Issuer of the CRL
	CRLIssuer map[string]string `json:"crlIssuer,omitzero"`
	// CRL issue time
	CRLIssuedTime Time `json:"crlIssuedTime"`
	// CRL number
	CRLNumber string `json:"crlNumber,omitzero"`
}

// CRLID: A reference to a CRL
type CRLID struct {
	// Information about the CRL hash
	CRLHash *HashInfo `json:"crlHash,omitzero"`
	// CRL identifier
	CRLIdentifier *CRLIdentifier `json:"crlIdentifier,omitzero"`
}

// OCSPIdentifier: Identifier of an OCSP response
type OCSPIdentifier struct {
	// Responder: the SHA-1 hash of its key or its name
	ResponderID Responder `json:"responderId"`
	// OCSP response creation time
	ProducedAt Time `json:"producedAt"`
}

// OCSPID: A reference to an OCSP response
type OCSPID struct {
	// OCSP response identifier
	OCSPIdentifier OCSPIdentifier `json:"ocspIdentifier"`
	// Information about the OCSP response hash
	OCSPHash *HashInfo `json:"ocspHash,omitzero"`
}

// RevocationRefInfo: References to revocation data
type RevocationRefInfo struct {
	// CRL references
	CRLIDs []CRLID `json:"crlIds,omitzero"`
	// References to OCSP responses
	OCSPIDs []OCSPID `json:"ocspIds,omitzero"`
	// References of another kind
	OtherRev *AttributeInfo `json:"otherRev,omitzero"`
}

// ChainCRLInfo: The CRL that tells the status of a certificate of the chain
type ChainCRLInfo struct {
	// CRL identifier in the CRL cache
	CRLID string `json:"crlId"`
	// The name of the issuer of the CRL
	CN string `json:"CN"`
	// Identifier of the issuer certificate
	IssuerCertID string `json:"issuerCertId,omitzero"`
	// CRL electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE",
	// "VALID"
	StatusSignature VerifyStatus `json:"statusSignature"`
	// "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
	Status CertStatus `json:"status"`
	// Revocation reason. The following values are possible: "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
	// "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
	// "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
	RevocationReason string `json:"revocationReason,omitzero"`
	// Creation time of the current CRL
	ThisUpdate Time `json:"thisUpdate"`
	// Creation time of the next CRL
	NextUpdate Time `json:"nextUpdate"`
	// Revocation time
	RevocationTime Time `json:"revocationTime,omitzero"`
	// Sequence number of the CRL issue
	CRLNumber string `json:"crlNumber,omitzero"`
	// Number of the full CRL issue
	DeltaCRLIndicator string `json:"deltaCrlIndicator,omitzero"`
}

// ChainOCSPInfo: The OCSP response that tells the status of a certificate of the chain
type ChainOCSPInfo struct {
	// Where the response is from: "SIGNATURE", "CACHE"
	Source string `json:"source"`
	// OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST", "INTERNAL_ERROR", "TRY_LATER",
	// "SIG_REQUIRED", "UNAUTHORIZED"
	ResponseStatus string `json:"responseStatus"`
	// OCSP response electronic signature status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID",
	// "VALID"
	StatusSignature VerifyStatus `json:"statusSignature"`
	// The certificate that signs the response
	SignerCertID string `json:"signerCertId,omitzero"`
	// The responder is recognized by a trusted list, not by the key of the CA
	ResponderByTrustList bool `json:"responderByTrustList"`
	// The responder is not authorized for the CA of the certificate
	ResponderNotAuthorized bool `json:"responderNotAuthorized"`
	// "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"
	Status CertStatus `json:"status"`
	// Revocation reason. The following values are possible: "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
	// "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
	// "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
	RevocationReason string `json:"revocationReason,omitzero"`
	// OCSP response creation time
	ProducedAt Time `json:"producedAt"`
	// Creation time of the current OCSP record
	ThisUpdate Time `json:"thisUpdate"`
	// Creation time of the next OCSP record
	NextUpdate Time `json:"nextUpdate,omitzero"`
	// Revocation time
	RevocationTime Time `json:"revocationTime,omitzero"`
}

// CertChainInfo: A certificate of the chain and the result of its validation
type CertChainInfo struct {
	// Certificate identifier
	SubjectCertID string `json:"subjectCertId"`
	// Name of the certificate owner (commonName)
	CN string `json:"CN"`
	// Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT"
	Entity string `json:"entity"`
	// Source: "UNDEFINED", "SIGNATURE", "STORE"
	Source string `json:"source"`
	// Certificate validity period
	Validity Validity `json:"validity"`
	// The certificate has expired
	Expired bool `json:"expired"`
	// The certificate is self-signed
	SelfSigned bool `json:"selfSigned"`
	// The certificate is trusted
	Trusted bool `json:"trusted"`
	// Identifier of the issuer certificate
	IssuerCertID string `json:"issuerCertId"`
	// Certificate electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT
	// KEYUSAGE", "VALID"
	StatusSignature VerifyStatus `json:"statusSignature"`
	// Certificate validation status: "UNDEFINED", "NONE", "VALID", "INVALID", "EXPIRED"
	StatusValidation string `json:"statusValidation"`
	// Status by CRL, if it was used
	ValidateByCRL *ChainCRLInfo `json:"validateByCRL,omitzero"`
	// Status by OCSP, if it was used
	ValidateByOCSP *ChainOCSPInfo `json:"validateByOCSP,omitzero"`
}

// ExpectedCertInfo: A certificate that is needed and is not in the cache
type ExpectedCertInfo struct {
	// Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT"
	Entity string `json:"entity"`
	// Issuer of the certificate
	Issuer map[string]string `json:"issuer,omitzero"`
	// Certificate serial number
	SerialNumber string `json:"serialNumber,omitzero"`
	// The name of the issuer (DER)
	IssuerBytes []byte `json:"issuerBytes,omitzero"`
	// Key identifier
	KeyID string `json:"keyId,omitzero"`
	// The certificate of an OCSP responder: the name or the key identifier of the responder
	ResponderID *Responder `json:"responderId,omitzero"`
}

// CRLFullInfo: The full CRL a delta CRL is needed for
type CRLFullInfo struct {
	// Sequence number of the CRL issue
	CRLNumber string `json:"crlNumber"`
	// Creation time of the current CRL
	ThisUpdate Time `json:"thisUpdate"`
	// Creation time of the next CRL
	NextUpdate Time `json:"nextUpdate"`
}

// ExpectedCRLInfo: A CRL that is needed and is not in the cache
type ExpectedCRLInfo struct {
	// Issuer key identifier
	AuthorityKeyID string `json:"authorityKeyId"`
	// Issuer of the CRL
	Issuer map[string]string `json:"issuer,omitzero"`
	// CRL storage URL
	URL string `json:"url,omitzero"`
	// Information about the full CRL
	Full *CRLFullInfo `json:"full,omitzero"`
}

// SignatureData: A signature and the result of its validation
type SignatureData struct {
	// Identifier of the signer's certificate
	SignerCertID string `json:"signerCertId"`
	// Signature format
	SignatureFormat SignatureFormat `json:"signatureFormat"`
	// Signed data status: "UNDEFINED", "INDETERMINATE", "TOTAL-FAILED", "TOTAL-VALID"
	Status SignatureStatus `json:"status"`
	// All cryptographic signatures related to the signature format structure are valid
	ValidSignatures bool `json:"validSignatures"`
	// All hashes related to the signature format structure are valid
	ValidDigests bool `json:"validDigests"`
	// Best signature time
	BestSignatureTime Time `json:"bestSignatureTime"`
	// Signature algorithm identifier
	SignAlgo SignAlgo `json:"signAlgo"`
	// Data hash algorithm identifier
	DigestAlgo HashAlgo `json:"digestAlgo"`
	// Electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE", "VALID"
	StatusSignature VerifyStatus `json:"statusSignature"`
	// Data digest status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID"
	StatusMessageDigest VerifyStatus `json:"statusMessageDigest"`
	// Local signing time
	SigningTime Time `json:"signingTime,omitzero"`
	// Signature policy
	SignaturePolicy *SignaturePolicy `json:"signaturePolicy,omitzero"`
	// Status of the signer certificate identification (optional): "UNDEFINED", "NOT PRESENT", "INDETERMINATE",
	// "FAILED", "INVALID", "VALID"
	StatusEssCert VerifyStatus `json:"statusEssCert"`
	// Content timestamp (of several valid ones - the latest)
	ContentTS *TimeStampInfo `json:"contentTS,omitzero"`
	// All the content time-stamps, if there is more than one
	ContentTimeStamps []TimeStampInfo `json:"contentTimeStamps,omitzero"`
	// Signature timestamp (of several valid ones - the earliest)
	SignatureTS *TimeStampInfo `json:"signatureTS,omitzero"`
	// All the signature time-stamps, if there is more than one
	SignatureTimeStamps []TimeStampInfo `json:"signatureTimeStamps,omitzero"`
	// Archive timestamp (the first)
	ArchiveTS *TimeStampInfo `json:"archiveTS,omitzero"`
	// All the archive time-stamps, if there is more than one; archiveTS is the first
	ArchiveTimeStamps []TimeStampInfo `json:"archiveTimeStamps,omitzero"`
	// Status of the references to all certificates in the certificateRefs attribute (present in the signature formats
	// "CAdES-C", "CAdES-XL" and "CAdES-A"): "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
	StatusCertificateRefs VerifyStatus `json:"statusCertificateRefs,omitzero"`
	// References to all certificates in the certificateRefs attribute
	CertificateRefs []CertRefInfo `json:"certificateRefs,omitzero"`
	// Identifiers of certificates present in the certValues attribute (present in the signature formats "CAdES-XL" and
	// "CAdES-A")
	CertValues []string `json:"certValues,omitzero"`
	// References to all revocation elements in the revocationRefs attribute (present in the signature formats
	// "CAdES-C", "CAdES-XL" and "CAdES-A")
	RevocationRefs []RevocationRefInfo `json:"revocationRefs,omitzero"`
	// Attributes stored in the signedAttributes field
	SignedAttributes []AttributeInfo `json:"signedAttributes,omitzero"`
	// Attributes stored in the unsignedAttributes field
	UnsignedAttributes []AttributeInfo `json:"unsignedAttributes,omitzero"`
	// XAdES: what is signed
	References []XAdESReference `json:"references,omitzero"`
	// Certificate chain validation results
	CertificateChain []CertChainInfo `json:"certificateChain,omitzero"`
	// Information about a certificate required for signature validation
	ExpectedCerts []ExpectedCertInfo `json:"expectedCerts,omitzero"`
	// Information about a CRL file required for signature validation
	ExpectedCRLs []ExpectedCRLInfo `json:"expectedCrls,omitzero"`
	// Warnings about the verification result
	Warnings []string `json:"warnings,omitzero"`
	// The report on this signature is not complete: the error
	ReportError string `json:"reportError,omitzero"`
}

// XAdESReference: What an XAdES signature signs (VERIFY): the document, an element of it or external data
type XAdESReference struct {
	// URI of the reference
	URI string `json:"uri,omitzero"`
	// What the reference names: "DOCUMENT", "ELEMENT" or "EXTERNAL"; "NONE" - the transforms leave nothing of the
	// document, it is not signed
	Scope string `json:"scope"`
	// The name of the signed element (ELEMENT)
	Element string `json:"element,omitzero"`
	// Type of the reference (URI)
	Type string `json:"type,omitzero"`
	// MIME type (DataObjectFormat)
	MimeType string `json:"mimeType,omitzero"`
	// Description (DataObjectFormat)
	Description string `json:"description,omitzero"`
	// Hash algorithm
	DigestAlgo HashAlgo `json:"digestAlgo"`
	// Hash from the signature
	DigestValue []byte `json:"digestValue,omitzero"`
	// Status of the hash of the data
	Status VerifyStatus `json:"status"`
	// The data are named by a signed ds:Manifest, not by the signature itself
	InManifest bool `json:"inManifest,omitzero"`
	// The signed octets, after the transforms (not for external data)
	Bytes []byte `json:"bytes,omitzero"`
	// Instead of bytes: the index of the item of references (the first one is 0) that has the same data
	SameDataAs *int `json:"sameDataAs,omitzero"`
}

// ContentInfo: Signed content
type ContentInfo struct {
	// Content type (OID)
	Type string `json:"type"`
	// Content; absent if the signature has none or it is not asked for
	Bytes []byte `json:"bytes,omitzero"`
}

// ValidationResult: Result of the validation. STRUCT, CHAIN and FULL: signatureInfos; FULL-ETSI:
// signatureValidationReports and signatureValidationObjects; a RAW signature: statusSignature
type ValidationResult struct {
	// Signed content, if it is in the signature
	Content *ContentInfo `json:"content,omitzero"`
	// Identifiers of certificates present in the signed data
	CertIDs []string `json:"certIds,omitzero"`
	// Information for each signature
	SignatureInfos []SignatureData `json:"signatureInfos,omitzero"`
	// FULL-ETSI: a report on each signature
	SignatureValidationReports []SignatureValidationReport `json:"signatureValidationReports,omitzero"`
	// FULL-ETSI: certificates, revocation data and time-stamps the reports refer to
	SignatureValidationObjects []ValidationObject `json:"signatureValidationObjects,omitzero"`
	// A RAW signature: its status
	StatusSignature VerifyStatus `json:"statusSignature,omitzero"`
}

// DigestAlgAndValue: A digest
type DigestAlgAndValue struct {
	// Hash algorithm identifier
	DigestMethod string `json:"digestMethod"`
	// Hash value
	DigestValue []byte `json:"digestValue,omitzero"`
}

// SignatureIdentifier: Identifier of a signature (ETSI TS 119 102-2)
type SignatureIdentifier struct {
	// The hash of the signed attributes
	DigestAlgAndValue *DigestAlgAndValue `json:"digestAlgAndValue,omitzero"`
	// The signature value
	SignatureValue []byte `json:"signatureValue,omitzero"`
	// Only the hash of the data to be signed was processed (always false)
	HashOnly bool `json:"hashOnly"`
	// The hash of the signed data was given instead of the data
	DocHashOnly bool `json:"docHashOnly"`
}

// CertificateChainRefs: Certificate chain: identifiers of the validation objects
type CertificateChainRefs struct {
	// The certificate of the signer
	SigningCertificate string `json:"signingCertificate"`
	// The certificates of the CAs
	IntermediateCertificates []string `json:"intermediateCertificates,omitzero"`
	// The trust anchor
	TrustAnchor string `json:"trustAnchor,omitzero"`
}

// RevocationStatusInformation: Revocation of a certificate
type RevocationStatusInformation struct {
	// The revoked certificate
	ValidationObjectID string `json:"validationObjectId"`
	// Revocation time
	RevocationTime Time `json:"revocationTime"`
	// Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
	// "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
	// "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
	RevocationReason string `json:"revocationReason,omitzero"`
}

// CryptoInformation: A cryptographic algorithm that is not reliable any more (ETSI TS 119 102-2, 4.3.12.7)
type CryptoInformation struct {
	// The certificate the algorithm is of; absent - the signature itself
	ValidationObjectID string `json:"validationObjectId,omitzero"`
	// URI of the algorithm (ETSI TS 119 312)
	Algorithm string `json:"algorithm"`
	// Size of the key, bits
	KeySize *int `json:"keySize,omitzero"`
	// The algorithm is reliable: false
	SecureAlgorithm bool `json:"secureAlgorithm"`
	// The algorithm was considered reliable up to this time
	NotAfter Time `json:"notAfter"`
}

// TypedData: A value with its type
type TypedData struct {
	// Type
	Type string `json:"type"`
	// Value
	Value string `json:"value"`
}

// AdditionalValidationReportData: Additional data of the report
type AdditionalValidationReportData struct {
	// The values
	ReportData []TypedData `json:"reportData,omitzero"`
}

// ValidationReportData: Either the certificate chain (TrustAnchor, CertificateChain) or the data of one reason of the
// status
type ValidationReportData struct {
	// Identifier of the trusted root certificate
	TrustAnchor string `json:"trustAnchor,omitzero"`
	// Chain of the signing certificate
	CertificateChain *CertificateChainRefs `json:"certificateChain,omitzero"`
	// Identifier of the certificate the reason is about
	RelatedValidationObject string `json:"relatedValidationObject,omitzero"`
	// The revocation that is the reason
	RevocationStatusInformation *RevocationStatusInformation `json:"revocationStatusInformation,omitzero"`
	// The algorithm that is the reason
	CryptoInformation *CryptoInformation `json:"cryptoInformation,omitzero"`
	// Other values: "mainIndication", "subIndication", "info"
	AdditionalValidationReportData *AdditionalValidationReportData `json:"additionalValidationReportData,omitzero"`
}

// ValidationStatus: Indication and sub-indications (ETSI EN 319 102-1, 5.1.3)
type ValidationStatus struct {
	// A signature: "TOTAL-PASSED", "TOTAL-FAILED", "INDETERMINATE"; a constraint or a validation object: "PASSED",
	// "FAILED", "INDETERMINATE"
	MainIndication string `json:"mainIndication"`
	// The reasons of a status that is not a success (ETSI EN 319 102-1, table 6): "FORMAT_FAILURE", "HASH_FAILURE",
	// "SIG_CRYPTO_FAILURE", "REVOKED", "EXPIRED", "NOT_YET_VALID", "CHAIN_CONSTRAINTS_FAILURE",
	// "CERTIFICATE_CHAIN_GENERAL_FAILURE", "NO_SIGNING_CERTIFICATE_FOUND", "NO_CERTIFICATE_CHAIN_FOUND",
	// "NO_CERTIFICATE_CHAIN_FOUND_NO_POE", "REVOKED_NO_POE", "REVOKED_CA_NO_POE", "OUT_OF_BOUNDS_NO_POE",
	// "REVOCATION_OUT_OF_BOUNDS_NO_POE", "TRY_LATER", "TIMESTAMP_ORDER_FAILURE", "SIG_CONSTRAINTS_FAILURE",
	// "CRYPTO_CONSTRAINTS_FAILURE", "CRYPTO_CONSTRAINTS_FAILURE_NO_POE", "SIGNED_DATA_NOT_FOUND", "CUSTOM"
	SubIndications []string `json:"subIndications,omitzero"`
	// The data of the status
	AssociatedValidationReportData []ValidationReportData `json:"associatedValidationReportData,omitzero"`
}

// SignatureValidationProcess: The validation process
type SignatureValidationProcess struct {
	// "Basic", "LTVM" or "LTA" (ETSI EN 319 102-1, 5.3, 5.5, 5.6)
	SignatureValidationProcessID string `json:"signatureValidationProcessId"`
}

// ProofOfExistence: A proof of existence
type ProofOfExistence struct {
	// The object existed at this time
	POETime Time `json:"poeTime"`
	// How it is proven (URI of ETSI TS 119 102-2)
	TypeOfProof string `json:"typeOfProof,omitzero"`
	// The identifier of the time-stamp that proves the time
	POEObject string `json:"poeObject,omitzero"`
}

// ValidationTimeInfo: Validation time and best signature time
type ValidationTimeInfo struct {
	// The validation time
	ValidationTime Time `json:"validationTime"`
	// Best signature time
	BestSignatureTime *ProofOfExistence `json:"bestSignatureTime,omitzero"`
}

// SignersDocument: The signed document
type SignersDocument struct {
	// Hash of the signed attributes
	DigestAlgAndValue *DigestAlgAndValue `json:"digestAlgAndValue,omitzero"`
}

// SignerInformation: The signer
type SignerInformation struct {
	// The certificate of the signer
	SignerCertificate string `json:"signerCertificate"`
	// Name of the signer
	Signer string `json:"signer,omitzero"`
	// true: the subject name of the certificate has the pseudonym attribute
	Pseudonym bool `json:"pseudonym,omitzero"`
}

// SignatureQuality: The quality of a signature that passed, by a trusted list; without a list (Basis "certificate") the
// statements of the signing certificate are not confirmed
type SignatureQuality struct {
	// "QESig", "AdESig-QC", "AdESig-QC-old", "AdESig" or the same with "Seal"
	SignatureQualityInformation []string `json:"signatureQualityInformation,omitzero"`
	// "trustedList" or "certificate"
	Basis string `json:"basis,omitzero"`
	// For the basis "trustedList": the list confirms what the certificate states
	ConfirmedByTrustedList *bool `json:"confirmedByTrustedList,omitzero"`
	// Why the list does not confirm it: "NO_QUALIFIED_SERVICE", "SERVICE_WITHDRAWN", "LIST_OF_ANOTHER_COUNTRY",
	// "ANOTHER_PROVIDER", "SEVERAL_PROVIDERS", "LEGISLATION_OF_ANOTHER_COUNTRY", "SERVICE_NOT_UNDERSTOOD",
	// "CERTIFICATE_NOT_QUALIFIED", "QUALIFICATION_NOT_DETERMINED"
	NotConfirmedReason string `json:"notConfirmedReason,omitzero"`
	// The time the reason is about: the best signature time or the time the certificate was issued at
	NotConfirmedTime Time `json:"notConfirmedTime,omitzero"`
	// Remarks on the trusted lists of the CAs of the chain: "LIST_NEXT_UPDATE_PASSED", "LIST_VERSION_NOT_KNOWN"
	Warnings []string `json:"warnings,omitzero"`
	// The service of the trusted list (listId, type, tspName, serviceName)
	TrustService *TrustService `json:"trustService,omitzero"`
	// What the trusted list says about this certificate (ETSI TS 119 612, 5.5.9.2.3): "NotQualified", "QCWithQSCD",
	// "QCNoQSCD"...
	Qualifiers []string `json:"qualifiers,omitzero"`
	// Identifiers of the statements of the qcStatements extension of the signing certificate
	QCStatements []string `json:"qcStatements,omitzero"`
}

// SignatureValidationPolicy: The policy the signature is validated by
type SignatureValidationPolicy struct {
	// Name of the policy
	PolicyName string `json:"policyName"`
	// The policy of the library it is based on
	BasedOn string `json:"basedOn,omitzero"`
}

// ConstraintStatus: Whether a constraint is applied
type ConstraintStatus struct {
	// "applied" or "disabled"
	Status string `json:"status"`
}

// ValidationConstraint: A constraint of the policy and the result of its check
type ValidationConstraint struct {
	// Identifier of the constraint (see the table below)
	ValidationConstraintIdentifier string `json:"validationConstraintIdentifier"`
	// The value the policy gives to the constraint: "type" ("value"), "value" (String)
	ValidationConstraintParameter *TypedData `json:"validationConstraintParameter,omitzero"`
	// The "status" field: "applied" or "disabled" (not applied)
	ConstraintStatus *ConstraintStatus `json:"constraintStatus,omitzero"`
	// "fail" - the result defines the status of the signature; "warning" - the result is a remark
	Level string `json:"level,omitzero"`
	// The result of the constraint
	ValidationStatus *ValidationStatus `json:"validationStatus,omitzero"`
}

// ValidationConstraintsEvaluationReport: The policy and its constraints
type ValidationConstraintsEvaluationReport struct {
	// The validation policy: "policyName" (String) - "UkraineDefault", "EtsiStrict" or "custom"; "basedOn" (String) -
	// for "custom"
	SignatureValidationPolicy *SignatureValidationPolicy `json:"signatureValidationPolicy,omitzero"`
	// The result of every constraint
	ValidationConstraints []ValidationConstraint `json:"validationConstraints,omitzero"`
}

// PastValidationItem: The past validation of a signature or a time-stamp (ETSI EN 319 102-1, 5.6.2.4)
type PastValidationItem struct {
	// Identifier of the time-stamp; absent for the signature
	ID string `json:"id,omitzero"`
	// "PASSED" or "NO_POE"
	Status string `json:"status"`
	// Why it did not pass
	Reason string `json:"reason,omitzero"`
	// Why the control time is not the current time
	ControlTimeReason string `json:"controlTimeReason,omitzero"`
	// Control time
	ControlTime Time `json:"controlTime,omitzero"`
	// Proof of existence of the object
	POE *ProofOfExistence `json:"poe,omitzero"`
}

// PastValidation: Past validation (ETSI EN 319 102-1, 5.6)
type PastValidation struct {
	// The signature
	Signature PastValidationItem `json:"signature"`
	// Time-stamps
	TimeStamps []PastValidationItem `json:"timeStamps,omitzero"`
}

// SignatureValidationReport: Report on one signature (ETSI TS 119 102-2)
type SignatureValidationReport struct {
	// Index of the signer (the first one is 0)
	SignerInfoIndex int `json:"signerInfoIndex"`
	// The report on this signature is not complete: the error
	ReportError string `json:"reportError,omitzero"`
	// Identification of the signature
	SignatureIdentifier *SignatureIdentifier `json:"signatureIdentifier,omitzero"`
	// Indication for the signature
	SignatureValidationStatus ValidationStatus `json:"signatureValidationStatus"`
	// Validation process
	SignatureValidationProcess *SignatureValidationProcess `json:"signatureValidationProcess,omitzero"`
	// The validation time and the best signature time
	ValidationTimeInfo *ValidationTimeInfo `json:"validationTimeInfo,omitzero"`
	// Past validation, if it was needed
	PastValidation *PastValidation `json:"pastValidation,omitzero"`
	// Hash of the signed document
	SignersDocument *SignersDocument `json:"signersDocument,omitzero"`
	// The signer
	SignerInformation *SignerInformation `json:"signerInformation,omitzero"`
	// Quality of the signature
	SignatureQuality *SignatureQuality `json:"signatureQuality,omitzero"`
	// The validation policy and the result of every constraint
	ValidationConstraintsEvaluationReport *ValidationConstraintsEvaluationReport `json:"validationConstraintsEvaluationReport,omitzero"`
	// Signature format
	SignatureFormat SignatureFormat `json:"signatureFormat"`
	// Signature algorithm identifier
	SignAlgo SignAlgo `json:"signAlgo"`
	// Local signing time
	SigningTime Time `json:"signingTime,omitzero"`
	// Time-stamps of the signature: identifiers in signatureValidationObjects
	TimeStamps []string `json:"timeStamps,omitzero"`
	// The certificates used, with the data on their status
	Certificates []CertChainInfo `json:"certificates,omitzero"`
	// The certificates missing for the validation
	ExpectedCerts []ExpectedCertInfo `json:"expectedCerts,omitzero"`
	// The CRLs missing for the validation
	ExpectedCRLs []ExpectedCRLInfo `json:"expectedCrls,omitzero"`
	// XAdES: what is signed
	References []XAdESReference `json:"references,omitzero"`
	// Warnings about the verification result, the same as of the other validation types
	Warnings []string `json:"warnings,omitzero"`
	// Signed attributes
	SignedAttributes []AttributeInfo `json:"signedAttributes,omitzero"`
	// Unsigned attributes
	UnsignedAttributes []AttributeInfo `json:"unsignedAttributes,omitzero"`
}

// ValidationObject: An object used in the validation: a certificate or a time-stamp (with the report of its own
// validation)
type ValidationObject struct {
	// Identifier of the object in the report: for a certificate - its identifier in the cache (Base64), for a
	// time-stamp - "TS-&lt;signer index&gt;-&lt;type&gt;[-&lt;number&gt;]"
	ID string `json:"id"`
	// "certificate" or "timestamp"
	ObjectType string `json:"objectType"`
	// Name of the certificate owner (commonName)
	CN string `json:"CN,omitzero"`
	// Certificate validity period
	Validity *Validity `json:"validity,omitzero"`
	// The certificate is self-signed
	SelfSigned bool `json:"selfSigned,omitzero"`
	// The certificate is trusted
	Trusted bool `json:"trusted,omitzero"`
	// Identifier of the issuer certificate
	IssuerCertID string `json:"issuerCertId,omitzero"`
	// Why the status of the signer of revocation data was not looked for: "ocspNoCheck", "noRevocationAvailable" or
	// "trustedList"; null - it was
	RevocationNotChecked string `json:"revocationNotChecked,omitzero"`
	// "CONTENT", "SIGNATURE", "ARCHIVE" or "ARCHIVE-V2"
	TimeStampType string `json:"timeStampType,omitzero"`
	// For a time-stamp whose service a trusted list names by the certificate of the service or of a CA of its chain:
	// "QTSA" or "TSA"
	TimeStampQualification string `json:"timeStampQualification,omitzero"`
	// For a time-stamp: "poeTime" (Time) - the time of the time-stamp
	POEProvisioning *ProofOfExistence `json:"poeProvisioning,omitzero"`
	// A time-stamp: its indication
	ValidationReport *ValidationObjectReport `json:"validationReport,omitzero"`
	// Timestamp value
	GenTime Time `json:"genTime,omitzero"`
	// TSP policy identifier
	PolicyID string `json:"policyId,omitzero"`
	// Hash algorithm identifier
	HashAlgo HashAlgo `json:"hashAlgo,omitzero"`
	// The hash of the data that is time-stamped
	HashedMessage []byte `json:"hashedMessage,omitzero"`
	// Timestamp value status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
	StatusDigest VerifyStatus `json:"statusDigest,omitzero"`
	// Timestamp signature verification status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID",
	// "VALID"
	StatusSignature VerifyStatus `json:"statusSignature,omitzero"`
	// Status of the TSA certificate at the time of the time-stamp: "VALID" - the time-stamp is used, "INVALID",
	// "INDETERMINATE" - it is not used. Absent for the validation type STRUCT and for a time-stamp that is not valid
	// itself
	StatusCertificate VerifyStatus `json:"statusCertificate,omitzero"`
	// Identifier of the timestamp signer's certificate
	SignerCertID string `json:"signerCertId,omitzero"`
}

// ValidationObjectReport: Report on a validation object
type ValidationObjectReport struct {
	// Indication for the object
	SignatureValidationStatus *ValidationStatus `json:"signatureValidationStatus,omitzero"`
}

// VersionInfo: Version of the library
type VersionInfo struct {
	// Library name
	Name string `json:"name"`
	// Library version number
	Version string `json:"version"`
	// The version of the cryptographic part of the library
	UapkicVersion string `json:"uapkicVersion"`
	// Version number of the uapkif part
	UapkifVersion string `json:"uapkifVersion"`
}

// Validity: Validity period of a certificate
type Validity struct {
	// Date from which the certificate becomes valid
	NotBefore Time `json:"notBefore"`
	// Date from which the certificate ceases to be valid
	NotAfter Time `json:"notAfter"`
}

// SubjectPublicKeyInfo: Public key
type SubjectPublicKeyInfo struct {
	// DER-encoded subjectPublicKeyInfo field
	Bytes []byte `json:"bytes"`
	// Public key algorithm identifier
	Algorithm string `json:"algorithm"`
	// Public key algorithm parameters
	Parameters []byte `json:"parameters,omitzero"`
	// Public key value
	PublicKey []byte `json:"publicKey"`
}

// SignatureInfo: A signature with its algorithm
type SignatureInfo struct {
	// Signature algorithm identifier
	Algorithm string `json:"algorithm"`
	// Signature algorithm parameters
	Parameters []byte `json:"parameters,omitzero"`
	// Signature value
	Signature []byte `json:"signature"`
}

// AugmentResult: The result of AUGMENT_CMS and AUGMENT_XADES: the augmented signature (null if not augmented) and the
// result of the validation of the augmented signatures (for the formats B-LT and B-LTA)
type AugmentResult struct {
	// The augmented signature
	Bytes []byte `json:"bytes,omitzero"`
	// Validation of the augmented signatures
	SignatureInfos []SignatureData `json:"signatureInfos,omitzero"`
	// Signature timestamp value
	SignatureTimeStamp Time `json:"signatureTimeStamp,omitzero"`
	// Archive timestamp value
	ArchiveTimeStamp Time `json:"archiveTimeStamp,omitzero"`
	// Remarks, e.g. the CRL of an OCSP responder not embedded (size limit)
	Warnings []string `json:"warnings,omitzero"`
	// 0, or the error when the signature is not augmented and signatureInfos tell why
	ErrorCode *int `json:"errorCode,omitzero"`
}

// OCSPParams: OCSP parameters
type OCSPParams struct {
	// Length of the nonce: 0 (no nonce) or 8..64
	NonceLen *int `json:"nonceLen,omitzero"`
	// Seconds a response without nextUpdate is taken from the cache (default 1800)
	CacheTime *int `json:"cacheTime,omitzero"`
	// Maximum freshness (seconds) of a response without nextUpdate for VERIFY (default 7200)
	MaxFreshness *int `json:"maxFreshness,omitzero"`
	// The largest CRL (bytes) of an OCSP responder embedded into CAdES-B-LT/B-LTA (default 10240)
	ResponderCRLEmbedMaxSize *int `json:"responderCrlEmbedMaxSize,omitzero"`
}

// TSPParams: TSP parameters
type TSPParams struct {
	// Addresses of the time-stamping services
	URL StringList `json:"url,omitzero"`
	// Ask for the certificate of the service in the time-stamp; false by default
	CertReq bool `json:"certReq,omitzero"`
	// Use these addresses, not the address from the certificate of the signer
	Forced bool `json:"forced,omitzero"`
	// Length of the nonce: 0 (no nonce) or 4..32
	NonceLen *int `json:"nonceLen,omitzero"`
	// Policy of the time-stamping service (OID)
	PolicyID string `json:"policyId,omitzero"`
}

// ProxyParams: Proxy server
type ProxyParams struct {
	// URL of the PROXY service. If the value is absent or is an empty string, the PROXY service is not used
	URL string `json:"url,omitzero"`
	// Authentication parameters for the PROXY service
	Credentials string `json:"credentials,omitzero"`
}

// CertCacheParams: Certificate cache
type CertCacheParams struct {
	// Directory of the cache; without it the cache is only in memory
	Path string `json:"path,omitzero"`
	// Trusted certificates
	TrustedCerts [][]byte `json:"trustedCerts,omitzero"`
}

// CRLCacheParams: CRL cache
type CRLCacheParams struct {
	// Directory of the cache; without it the cache is only in memory
	Path string `json:"path,omitzero"`
	// Use delta CRLs; true by default
	UseDeltaCRL *bool `json:"useDeltaCrl,omitzero"`
}

// TrustListCacheParams: Trusted lists
type TrustListCacheParams struct {
	// Directory of the accepted trusted lists
	Path string `json:"path,omitzero"`
	// Certificates that sign trusted lists: a list is accepted only if it is signed by one of them
	TrustListSignerCerts [][]byte `json:"trustListSignerCerts,omitzero"`
	// Addresses (http:// or https://) the library itself downloads trusted lists from and keeps them up to date; they
	// need trustListSignerCerts
	TrustListURLs []string `json:"trustListUrls,omitzero"`
}

// PFXParams: How a new PKCS #12 file is encrypted: all the fields or none
type PFXParams struct {
	// Encryption of the keys; AES256_CBC by default
	BagCipher CipherAlgo `json:"bagCipher"`
	// Function of PBKDF2 (OID); HMAC-SHA-512 by default
	BagKDF string `json:"bagKdf"`
	// Hash of the MAC; SHA512 by default
	MACAlgo HashAlgo `json:"macAlgo"`
	// Number of iterations; 10000 by default
	Iterations int `json:"iterations"`
}

// PKCS11Module: A PKCS #11 library
type PKCS11Module struct {
	// File name of the library or the full path
	Name string `json:"name"`
	// Certificate requests have the key purpose of a key in a device
	EKUDevice bool `json:"ekuDevice,omitzero"`
	// Certificate requests have the attestation of the key
	PKA bool `json:"pka,omitzero"`
}

// CMProviderConfig: Parameters of a storage provider
type CMProviderConfig struct {
	// PKCS12: how new files are encrypted
	CreatePFX *PFXParams `json:"createPfx,omitzero"`
	// PKCS11: the libraries
	Modules []PKCS11Module `json:"modules,omitzero"`
	// PKCS11: add the extension subjectKeyIdentifier to the certificate requests of a token
	SubjectKeyID bool `json:"subjectKeyId,omitzero"`
}

// CMProviderParams: A storage provider
type CMProviderParams struct {
	// "cm-pkcs12" (files) or "cm-pkcs11" (devices), both built in, or the name of a library of a provider
	Lib string `json:"lib"`
	// Parameters of the provider
	Config *CMProviderConfig `json:"config,omitzero"`
}

// CMProvidersParams: Storage providers
type CMProvidersParams struct {
	// Directory of the libraries of providers that are not built in
	Dir string `json:"dir,omitzero"`
	// The providers
	AllowedProviders []CMProviderParams `json:"allowedProviders,omitzero"`
}

// OpenParams: Additional parameters of a storage
type OpenParams struct {
	// PKCS12, mode CREATE: how the file is encrypted
	CreatePFX *PFXParams `json:"createPfx,omitzero"`
	// PKCS12: content of the file for the storage "file://memory" (mode RO)
	Bytes []byte `json:"bytes,omitzero"`
	// Type of the device; depends on the provider
	DeviceType string `json:"deviceType,omitzero"`
}

// KeyFlags: Purpose of a key
type KeyFlags struct {
	// The key is for key agreement and decryption; false by default
	KeyAgreement bool `json:"keyAgreement,omitzero"`
}

// CSRPublicKey: Public key: bytes or algorithm, parameters and publicKey
type CSRPublicKey struct {
	// SubjectPublicKeyInfo (DER)
	Bytes []byte `json:"bytes,omitzero"`
	// Algorithm (OID)
	Algorithm string `json:"algorithm,omitzero"`
	// Parameters (DER)
	Parameters []byte `json:"parameters,omitzero"`
	// The key
	PublicKey []byte `json:"publicKey,omitzero"`
}

// TwoPassTBS: What a key signs
type TwoPassTBS struct {
	// Data to be signed: signed attributes or CertificationRequestInfo
	Bytes []byte `json:"bytes"`
	// Their hash
	DigestBytes []byte `json:"digestBytes,omitzero"`
	// CMS: content type (OID)
	ContentType string `json:"contentType,omitzero"`
	// CMS: signing time
	SigningTime Time `json:"signingTime,omitzero"`
}

// XAdESTBS: What a key signs in XAdES
type XAdESTBS struct {
	// The document with the signature that has no value yet
	Bytes []byte `json:"bytes"`
	// Value of the attribute Id of the signature
	SignatureID string `json:"signatureId"`
	// Data to be signed: canonical ds:SignedInfo
	SignedInfo []byte `json:"signedInfo"`
	// Their hash
	DigestBytes []byte `json:"digestBytes"`
	// Algorithm of this hash
	DigestAlgo HashAlgo `json:"digestAlgo"`
	// Signing time
	SigningTime Time `json:"signingTime"`
	// Content time-stamp
	ContentTimeStamp Time `json:"contentTimeStamp,omitzero"`
}

// XAdESData: A document of an XAdES signature
type XAdESData struct {
	// The data
	Bytes []byte `json:"bytes,omitzero"`
	// The data: a file
	File string `json:"file,omitzero"`
	// The data: an address in the memory of the process, with size
	Ptr Address `json:"ptr,omitzero"`
	// The data: number of bytes at ptr
	Size int64 `json:"size,omitzero"`
	// URI of the document in the signature
	URI string `json:"uri,omitzero"`
	// MIME type
	MimeType string `json:"mimeType,omitzero"`
	// bytes is the hash of the document; false by default
	IsDigest bool `json:"isDigest,omitzero"`
	// Verification: hash algorithm of bytes with isDigest; by default it is told by the length of the hash
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
}

// SignaturePolicyParams: Signature policy
type SignaturePolicyParams struct {
	// Identifier of the policy (OID)
	SigPolicyID string `json:"sigPolicyId"`
	// XAdES: hash algorithm of the policy document
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
	// XAdES: hash of the policy document
	DigestValue []byte `json:"digestValue,omitzero"`
}

// SignParams: Parameters of signing
type SignParams struct {
	// Format
	SignatureFormat SignatureFormat `json:"signatureFormat"`
	// Signature algorithm; by the key by default
	SignAlgo SignAlgo `json:"signAlgo,omitzero"`
	// Hash algorithm of the content; by the signature algorithm by default
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
	// CMS, CAdES: the content is not in the signature; true by default
	DetachedData *bool `json:"detachedData,omitzero"`
	// CMS, CAdES: add the certificate of the signer; false by default
	IncludeCert bool `json:"includeCert,omitzero"`
	// CMS, CAdES: add the time of the computer; false by default
	IncludeTime bool `json:"includeTime,omitzero"`
	// Add a content time-stamp; false by default
	IncludeContentTS bool `json:"includeContentTS,omitzero"`
	// Signature policy
	SignaturePolicy *SignaturePolicyParams `json:"signaturePolicy,omitzero"`
	// XAdES: place of the signature; ENVELOPED by default
	Packaging XAdESPackaging `json:"packaging,omitzero"`
	// XAdES, ENVELOPED: exclude the signature by the enveloped-signature transform, not by XPath Filter 2.0; false by
	// default
	EnvelopedSignatureTransform bool `json:"envelopedSignatureTransform,omitzero"`
}

// DataToSign: Data to be signed
type DataToSign struct {
	// Identifier of the data, returned with the signature
	ID string `json:"id,omitzero"`
	// The data
	Bytes []byte `json:"bytes,omitzero"`
	// The data: a file
	File string `json:"file,omitzero"`
	// The data: an address in the memory of the process, with size
	Ptr Address `json:"ptr,omitzero"`
	// The data: number of bytes at ptr
	Size int64 `json:"size,omitzero"`
	// CMS, CAdES: content type (OID); data by default
	Type string `json:"type,omitzero"`
	// bytes is the hash of the data; false by default
	IsDigest bool `json:"isDigest,omitzero"`
	// CMS, CAdES: signed attributes
	SignedAttributes []AttributeInfo `json:"signedAttributes,omitzero"`
	// CMS, CAdES: unsigned attributes
	UnsignedAttributes []AttributeInfo `json:"unsignedAttributes,omitzero"`
	// XAdES: URI of the data in the signature
	URI string `json:"uri,omitzero"`
	// XAdES: MIME type of the data
	MimeType string `json:"mimeType,omitzero"`
	// XAdES: several documents under one signature, in place of the data above
	References []XAdESData `json:"references,omitzero"`
}

// SignOptions: Options of signing
type SignOptions struct {
	// Do not check the certificate of the signer; false by default
	IgnoreCertStatus bool `json:"ignoreCertStatus,omitzero"`
	// The chain of the signer has to end with a trusted certificate; false by default
	CheckTrustedRoot bool `json:"checkTrustedRoot,omitzero"`
	// Freshness of the data on the status of the certificates for the time of the signature time-stamp obtained in the
	// call, seconds, 0-86400 (SIGN and the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS); not checked by
	// default
	RevocationFreshness *int `json:"revocationFreshness,omitzero"`
}

// ModifyCMSAdd: What is added
type ModifyCMSAdd struct {
	// CMS signature or SignerInfo
	Bytes []byte `json:"bytes,omitzero"`
	// Bytes is SignerInfo
	IsSignerInfo bool `json:"isSignerInfo,omitzero"`
	// Place of the signature
	SignIndex *int `json:"signIndex,omitzero"`
	// Content
	Content []byte `json:"content,omitzero"`
	// Certificates
	Certificates [][]byte `json:"certificates,omitzero"`
	// CRLs
	CRLs [][]byte `json:"crls,omitzero"`
}

// ModifyCMSRemove: What is removed
type ModifyCMSRemove struct {
	// Content
	Content bool `json:"content,omitzero"`
	// Signature with this index
	SignIndex *int `json:"signIndex,omitzero"`
	// All certificates
	Certificates bool `json:"certificates,omitzero"`
	// All CRLs
	CRLs bool `json:"crls,omitzero"`
}

// ModifyCMSOptions: What is returned
type ModifyCMSOptions struct {
	// Content
	ReturnContent bool `json:"returnContent,omitzero"`
	// Certificates
	ReturnCerts bool `json:"returnCerts,omitzero"`
	// CRLs
	ReturnCRLs bool `json:"returnCrls,omitzero"`
	// SignerInfo of each signature
	ReturnEncodedSignerInfo bool `json:"returnEncodedSignerInfo,omitzero"`
}

// SignedData: A signature and, if it is detached, the data
type SignedData struct {
	// The signature: CMS, an XML document or a RAW signature
	Bytes []byte `json:"bytes"`
	// The data
	Content []byte `json:"content,omitzero"`
	// The data: a file
	File string `json:"file,omitzero"`
	// The data: an address in the memory of the process, with size
	Ptr Address `json:"ptr,omitzero"`
	// The data: number of bytes at ptr
	Size int64 `json:"size,omitzero"`
	// content is the hash of the data; false by default
	IsDigest bool `json:"isDigest,omitzero"`
	// Hash algorithm of the content with isDigest; by default it is told by the length of the hash
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
	// XAdES: the documents
	References []XAdESData `json:"references,omitzero"`
}

// RawSignParams: A RAW signature
type RawSignParams struct {
	// RAW
	SignatureFormat SignatureFormat `json:"signatureFormat,omitzero"`
	// Signature algorithm
	SignAlgo SignAlgo `json:"signAlgo"`
	// RSASSA-PSS: hash algorithm
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
}

// SignerPublicKey: Public key of the signer: one of the fields
type SignerPublicKey struct {
	// Certificate
	Certificate []byte `json:"certificate,omitzero"`
	// Certificate in the cache
	CertID string `json:"certId,omitzero"`
	// SubjectPublicKeyInfo (DER)
	SPKI []byte `json:"spki,omitzero"`
}

// VerifyOptions: Options of the validation
type VerifyOptions struct {
	// STRUCT by default
	ValidationType ValidationType `json:"validationType,omitzero"`
	// FULL-ETSI: the policy
	ValidationPolicy *ValidationPolicy `json:"validationPolicy,omitzero"`
	// Validate only the signature with this index; all by default
	VerifySignerInfoIndex *int `json:"verifySignerInfoIndex,omitzero"`
	// FULL-ETSI: the application attests that the signature with all its objects existed at this time
	ProofOfExistenceTime Time `json:"proofOfExistenceTime,omitzero"`
	// Use only CRLs
	OnlyCRL bool `json:"onlyCrl,omitzero"`
	// A certificate with an unknown critical extension is unusable; false by default
	CheckCriticalExtensions bool `json:"checkCriticalExtensions,omitzero"`
	// The CAs remove expired certificates from the revocation data; false by default
	CARemovesExpiredCerts bool `json:"caRemovesExpiredCerts,omitzero"`
}

// ValidationPolicy: Validation policy of FULL-ETSI: a policy of the library with changes
type ValidationPolicy struct {
	// "UkraineDefault" (default) or "EtsiStrict"
	BasedOn ValidationPolicyName `json:"basedOn,omitzero"`
	// Freshness of the data on the status of a certificate, seconds, 0-86400
	RevocationFreshness *int `json:"revocationFreshness,omitzero"`
	// "allowAdditional" or "strict": key purposes of a time-stamping certificate besides id-kp-timeStamping
	TSAExtendedKeyUsage string `json:"tsaExtendedKeyUsage,omitzero"`
	// "timeStampTime" (RFC 3161, section 4) or "proofOfExistence" (ETSI EN 319 102-1): the time a TSA must be trusted
	// at
	TSATrust string `json:"tsaTrust,omitzero"`
	// "bestSignatureTime" or "proofOfExistence": the past validation of ETSI EN 319 102-1, 5.6
	PastValidation string `json:"pastValidation,omitzero"`
	// "shell" or "chain": the model of the certification path in the past validation
	CertificatePathModel string `json:"certificatePathModel,omitzero"`
	// Time-stamp delay, minutes: the claimed signing time plus the delay must be after the time of the signature
	// time-stamp; 0 - not specified
	TimeStampDelay *int `json:"timeStampDelay,omitzero"`
	// "off", "warning" or "fail": the constraints on cryptographic algorithms
	CryptographicConstraints string `json:"cryptographicConstraints,omitzero"`
	// Changes to the constraints of the library
	CryptographicAlgorithms []CryptoAlgorithm `json:"cryptographicAlgorithms,omitzero"`
	// "digitalSignatureOrNonRepudiation" or "nonRepudiation"
	SignerKeyUsage string `json:"signerKeyUsage,omitzero"`
	// The CAs remove the expired certificates from the revocation data
	CARemovesExpiredCerts *bool `json:"caRemovesExpiredCerts,omitzero"`
	// A certificate with an unknown critical extension is unusable; false - a remark
	CheckCriticalExtensions *bool `json:"checkCriticalExtensions,omitzero"`
}

// CryptoAlgorithm: A cryptographic constraint
type CryptoAlgorithm struct {
	// Name of a hash or key algorithm, e.g. "SHA1", "RSA"
	Algorithm string `json:"algorithm"`
	// The constraint is for shorter keys (bits); absent for a key algorithm - for all its keys
	KeySizeBelow *int `json:"keySizeBelow,omitzero"`
	// Date YYYY-MM-DD; an empty string - no limit
	ReliableUntil string `json:"reliableUntil"`
}

// AugmentOptions: Options of the augmentation
type AugmentOptions struct {
	// Freshness of the revocation data, seconds, 0-86400; by default the data of the caches is used as it is
	RevocationFreshness *int `json:"revocationFreshness,omitzero"`
	// Use only CRLs
	OnlyCRL bool `json:"onlyCrl,omitzero"`
	// As in VERIFY
	CheckCriticalExtensions bool `json:"checkCriticalExtensions,omitzero"`
	// As in VERIFY
	CARemovesExpiredCerts bool `json:"caRemovesExpiredCerts,omitzero"`
}

// ContentToEncrypt: Data to be encrypted
type ContentToEncrypt struct {
	// The data
	Bytes []byte `json:"bytes,omitzero"`
	// The data: a file
	File string `json:"file,omitzero"`
	// The data: an address in the memory of the process, with size
	Ptr Address `json:"ptr,omitzero"`
	// The data: number of bytes at ptr
	Size int64 `json:"size,omitzero"`
	// Content type (OID); data by default
	Type string `json:"type,omitzero"`
	// Encryption algorithm; by the key of the first recipient by default
	EncryptionAlgo CipherAlgo `json:"encryptionAlgo,omitzero"`
	// Its parameters (DER); random by default
	EncryptionAlgoParams []byte `json:"encryptionAlgoParams,omitzero"`
	// Encryption key; random by default
	DataEncryptionKey []byte `json:"dataEncryptionKey,omitzero"`
}

// EncryptRecipient: A recipient
type EncryptRecipient struct {
	// Certificate of the recipient in the cache
	CertID string `json:"certId"`
	// Key derivation function (OID)
	KDFAlgo string `json:"kdfAlgo,omitzero"`
	// Key wrap algorithm (OID)
	KeyWrapAlgo string `json:"keyWrapAlgo,omitzero"`
	// RSA: "1.2.840.113549.1.1.7" (OAEP, by default) or "1.2.840.113549.1.1.1" (PKCS #1 v1.5)
	KeyEncryptionAlgo string `json:"keyEncryptionAlgo,omitzero"`
	// RSA OAEP: hash algorithm; SHA256 by default
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
}

// DataOutput: Where the result is written: a file or memory
type DataOutput struct {
	// File; an existing one is replaced
	File string `json:"file,omitzero"`
	// Address in the memory of the process
	Ptr Address `json:"ptr,omitzero"`
	// Size of this memory
	Size int64 `json:"size,omitzero"`
}

// DecryptOptions: Options of the decryption
type DecryptOptions struct {
	// Only the information about the recipients
	NoDecrypt bool `json:"noDecrypt,omitzero"`
	// Return the encrypted data
	ReturnEncryptedContent bool `json:"returnEncryptedContent,omitzero"`
	// Return the encryption key
	ReturnEncryptionKey bool `json:"returnEncryptionKey,omitzero"`
}

// ASN1Item: A value for ASN1_ENCODE: tag and value or integer
type ASN1Item struct {
	// Identifier of the value, returned with the result
	ID string `json:"id,omitzero"`
	// Type: "BOOLEAN", "INTEGER", "BIT_STRING", "OCTET_STRING", "NULL", "OID", "ENUMERATED", "UTF8_STRING",
	// "PRINTABLE_STRING", "IA5_STRING", "BMP_STRING", "UTC_TIME", "GENERALIZED_TIME", "SEQUENCE", "SET"
	Tag string `json:"tag"`
	// Value: a string, a boolean
	Value any `json:"value,omitzero"`
	// Value of a small integer
	Integer *int64 `json:"integer,omitzero"`
}

// ASN1Data: DER for ASN1_DECODE
type ASN1Data struct {
	// Identifier, returned with the result
	ID string `json:"id,omitzero"`
	// DER
	Bytes []byte `json:"bytes"`
}

// ASN1DecodedItem: A decoded value
type ASN1DecodedItem struct {
	// Identifier from the request
	ID string `json:"id,omitzero"`
	// Type: a name or, for a type without a name, a number
	Tag any `json:"tag,omitzero"`
	// Value: a string, a boolean; Base64 for binary data
	Value any `json:"value,omitzero"`
	// Value of a small integer
	Integer *int64 `json:"integer,omitzero"`
	// Value of a binary type
	Bytes []byte `json:"bytes,omitzero"`
	// The data are not decoded
	Error bool `json:"error,omitzero"`
}

// ASN1EncodedItem: An encoded value
type ASN1EncodedItem struct {
	// Identifier from the request
	ID string `json:"id,omitzero"`
	// DER
	Bytes []byte `json:"bytes,omitzero"`
	// The value is not encoded
	Error bool `json:"error,omitzero"`
}

// InitRequest: the parameters of Init
type InitRequest struct {
	// File with all the other parameters
	ConfigFile string `json:"configFile,omitzero"`
	// Storage providers
	CMProviders *CMProvidersParams `json:"cmProviders,omitzero"`
	// Certificate cache
	CertCache *CertCacheParams `json:"certCache,omitzero"`
	// CRL cache
	CRLCache *CRLCacheParams `json:"crlCache,omitzero"`
	// Trusted lists
	TrustListCache *TrustListCacheParams `json:"trustListCache,omitzero"`
	// OCSP parameters
	OCSP *OCSPParams `json:"ocsp,omitzero"`
	// TSP parameters
	TSP *TSPParams `json:"tsp,omitzero"`
	// Proxy server
	Proxy *ProxyParams `json:"proxy,omitzero"`
	// Do not use the network; false by default
	Offline bool `json:"offline,omitzero"`
	// VERIFY and AUGMENT_CMS use CRLs only; false by default
	ValidationByCRL bool `json:"validationByCrl,omitzero"`
	// Do not run the self-tests: an algorithm is tested before its first use; false by default
	SkipSelfTest bool `json:"skipSelfTest,omitzero"`
	// Accuracy (seconds) of a time-stamp that does not give it; 0 by default
	TimeStampOrderTolerance *int `json:"timeStampOrderTolerance,omitzero"`
	// Accept an OCSP responder that a trusted list has for the CA
	TrustListOCSPResponders bool `json:"trustListOcspResponders,omitzero"`
	// FULL-ETSI: the policy of the validations that do not set one
	ValidationPolicy *ValidationPolicy `json:"validationPolicy,omitzero"`
}

// StorageInfoRequest: the parameters of StorageInfo
type StorageInfoRequest struct {
	// Identifier of the provider
	Provider string `json:"provider"`
	// Identifier of the storage
	Storage string `json:"storage"`
}

// OpenStorageRequest: the parameters of OpenStorage
type OpenStorageRequest struct {
	// "PKCS12" (files) or "PKCS11" (devices)
	Provider string `json:"provider"`
	// File name, "file://memory" or serial number of the device
	Storage string `json:"storage"`
	// Password
	Password string `json:"password,omitzero"`
	// RW by default
	Mode StorageMode `json:"mode,omitzero"`
	// User; depends on the provider
	Username string `json:"username,omitzero"`
	// Additional parameters
	OpenParams *OpenParams `json:"openParams,omitzero"`
}

// SelectKeyRequest: the parameters of SelectKey
type SelectKeyRequest struct {
	// Key identifier
	ID string `json:"id,omitzero"`
	// Certificate in the cache
	CertID string `json:"certId,omitzero"`
}

// CreateKeyRequest: the parameters of CreateKey
type CreateKeyRequest struct {
	// Key algorithm
	MechanismID KeyAlgo `json:"mechanismId"`
	// Curve or length of an RSA key
	ParameterID KeyParameter `json:"parameterId,omitzero"`
	// Label
	Label string `json:"label,omitzero"`
	// Label of the application
	Application string `json:"application,omitzero"`
	// PIV slot: "9A", "9C", "9D" or "9E"
	PIVSlot string `json:"pivSlot,omitzero"`
	// Purpose of the key
	Flags *KeyFlags `json:"flags,omitzero"`
}

// ExportKeyRequest: the parameters of ExportKey
type ExportKeyRequest struct {
	// Password
	Password string `json:"password,omitzero"`
	// Encryption algorithm
	Cipher CipherAlgo `json:"cipher,omitzero"`
	// Function of PBKDF2 (OID)
	KDF string `json:"kdf,omitzero"`
	// Number of iterations; 10000 by default, at least 1000
	Iterations *int `json:"iterations,omitzero"`
}

// ImportKeyRequest: the parameters of ImportKey
type ImportKeyRequest struct {
	// PrivateKeyInfo or EncryptedPrivateKeyInfo
	Bytes []byte `json:"bytes"`
	// Password of an encrypted key
	Password string `json:"password,omitzero"`
	// Label
	Label string `json:"label,omitzero"`
	// Purpose of the key
	Flags *KeyFlags `json:"flags,omitzero"`
}

// GetCSRRequest: the parameters of GetCSR
type GetCSRRequest struct {
	// Signature algorithm; by the key by default
	SignAlgo SignAlgo `json:"signAlgo,omitzero"`
	// Its parameters (DER)
	SignAlgoParams []byte `json:"signAlgoParams,omitzero"`
	// Subject (DER of Name)
	Subject []byte `json:"subject,omitzero"`
	// Requested extensions (DER of Extensions)
	Attributes []byte `json:"attributes,omitzero"`
	// Do not use the function of the storage provider
	IgnoreProviderGetCSR bool `json:"ignoreProviderGetCsr,omitzero"`
}

// BuildCSRStep1Request: the parameters of BuildCSRStep1
type BuildCSRStep1Request struct {
	// Subject (DER of Name)
	Subject []byte `json:"subject,omitzero"`
	// Public key
	SubjectPublicKeyInfo CSRPublicKey `json:"subjectPublicKeyInfo"`
	// Requested extensions
	ExtensionRequest *ExtensionRequest `json:"extensionRequest,omitzero"`
	// Hash algorithm of digestBytes of the result
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
}

// BuildCSRStep2Request: the parameters of BuildCSRStep2
type BuildCSRStep2Request struct {
	// What was signed: bytes of the first pass
	Bytes []byte `json:"bytes"`
	// Signature algorithm
	SignAlgo SignAlgo `json:"signAlgo"`
	// Its parameters (DER)
	SignAlgoParams []byte `json:"signAlgoParams,omitzero"`
	// Signature
	SignBytes []byte `json:"signBytes"`
}

// SignRequest: the parameters of Sign
type SignRequest struct {
	// Parameters of the signatures
	SignParams SignParams `json:"signParams"`
	// Data: a signature is made for each element
	DataTBS []DataToSign `json:"dataTbs"`
	// Options
	Options *SignOptions `json:"options,omitzero"`
}

// BuildCMSStep1Request: the parameters of BuildCMSStep1
type BuildCMSStep1Request struct {
	// Hash algorithm
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
	// Its parameters (DER)
	DigestAlgoParams []byte `json:"digestAlgoParams,omitzero"`
	// Content type (OID); data by default
	ContentType string `json:"contentType,omitzero"`
	// Hash of the content
	MessageDigest []byte `json:"messageDigest"`
	// Add the time of the computer; false by default
	IncludeTime bool `json:"includeTime,omitzero"`
	// Add this signing time
	SigningTime Time `json:"signingTime,omitzero"`
	// Certificate of the signer in the cache
	CertID string `json:"certId,omitzero"`
	// Add signing-certificate-v2, mandatory for CAdES; false by default
	IncludeSigningCert bool `json:"includeSigningCert,omitzero"`
	// Add a content time-stamp; false by default
	IncludeContentTS bool `json:"includeContentTS,omitzero"`
	// Other signed attributes
	SignedAttributes []AttributeInfo `json:"signedAttributes,omitzero"`
}

// BuildCMSStep2Request: the parameters of BuildCMSStep2
type BuildCMSStep2Request struct {
	// Signed attributes: bytes of the first pass
	Bytes []byte `json:"bytes"`
	// Format of the result
	SignatureFormat SignatureFormat `json:"signatureFormat"`
	// Signature algorithm
	SignAlgo SignAlgo `json:"signAlgo"`
	// Its parameters (DER)
	SignAlgoParams []byte `json:"signAlgoParams,omitzero"`
	// Signature
	SignBytes []byte `json:"signBytes"`
	// Hash algorithm
	DigestAlgo HashAlgo `json:"digestAlgo"`
	// Its parameters (DER)
	DigestAlgoParams []byte `json:"digestAlgoParams,omitzero"`
	// Certificate of the signer in the cache; mandatory for CAdES
	CertID string `json:"certId,omitzero"`
	// CMS: key identifier
	KeyID string `json:"keyId,omitzero"`
	// Content, if it goes into the signature
	ContentBytes []byte `json:"contentBytes,omitzero"`
	// Add the certificate of the signer; false by default
	IncludeCert bool `json:"includeCert,omitzero"`
	// Unsigned attributes
	UnsignedAttributes []AttributeInfo `json:"unsignedAttributes,omitzero"`
	// Options
	Options *SignOptions `json:"options,omitzero"`
}

// BuildXAdESStep1Request: the parameters of BuildXAdESStep1
type BuildXAdESStep1Request struct {
	// Certificate of the signer in the cache
	CertID string `json:"certId"`
	// Signature algorithm
	SignAlgo SignAlgo `json:"signAlgo"`
	// Place of the signature; ENVELOPED by default
	Packaging XAdESPackaging `json:"packaging,omitzero"`
	// Hash algorithm of the references
	DigestAlgo HashAlgo `json:"digestAlgo,omitzero"`
	// Signing time; the time of the computer by default
	SigningTime Time `json:"signingTime,omitzero"`
	// ENVELOPED: exclude the signature by the enveloped-signature transform, not by XPath Filter 2.0; false by default
	EnvelopedSignatureTransform bool `json:"envelopedSignatureTransform,omitzero"`
	// Add a content time-stamp; false by default
	IncludeContentTS bool `json:"includeContentTS,omitzero"`
	// Signature policy
	SignaturePolicy *SignaturePolicyParams `json:"signaturePolicy,omitzero"`
	// The data
	Bytes []byte `json:"bytes,omitzero"`
	// The data: a file
	File string `json:"file,omitzero"`
	// The data: an address in the memory of the process, with size
	Ptr Address `json:"ptr,omitzero"`
	// The data: number of bytes at ptr
	Size int64 `json:"size,omitzero"`
	// URI of the data in the signature
	URI string `json:"uri,omitzero"`
	// MIME type of the data
	MimeType string `json:"mimeType,omitzero"`
	// bytes is the hash of the data; false by default
	IsDigest bool `json:"isDigest,omitzero"`
	// Several documents under one signature, in place of the data above
	References []XAdESData `json:"references,omitzero"`
}

// BuildXAdESStep2Request: the parameters of BuildXAdESStep2
type BuildXAdESStep2Request struct {
	// Format of the result; XAdES-B-B by default
	SignatureFormat SignatureFormat `json:"signatureFormat,omitzero"`
	// Document of the first pass
	Bytes []byte `json:"bytes"`
	// signatureId of the first pass
	SignatureID string `json:"signatureId"`
	// Signature
	SignBytes []byte `json:"signBytes"`
	// DETACHED: the data
	Content []byte `json:"content,omitzero"`
	// DETACHED: the data, a file
	File string `json:"file,omitzero"`
	// DETACHED: the documents
	References []XAdESData `json:"references,omitzero"`
	// Options
	Options *SignOptions `json:"options,omitzero"`
}

// AugmentCMSRequest: the parameters of AugmentCMS
type AugmentCMSRequest struct {
	// The signature
	Signature SignedData `json:"signature"`
	// CAdES-T, CAdES-B-LT, CAdES-B-LTA or CAdES-A
	SignatureFormat SignatureFormat `json:"signatureFormat"`
	// Augment only the signature with this index; all by default
	SignerInfoIndex *int `json:"signerInfoIndex,omitzero"`
	// Options
	Options *AugmentOptions `json:"options,omitzero"`
}

// AugmentXAdESRequest: the parameters of AugmentXAdES
type AugmentXAdESRequest struct {
	// The document with the signature
	Signature SignedData `json:"signature"`
	// XAdES-B-T, XAdES-B-LT or XAdES-B-LTA
	SignatureFormat SignatureFormat `json:"signatureFormat"`
	// Augment only the signature with this index; all by default
	SignerInfoIndex *int `json:"signerInfoIndex,omitzero"`
	// Options
	Options *AugmentOptions `json:"options,omitzero"`
}

// ModifyCMSRequest: the parameters of ModifyCMS
type ModifyCMSRequest struct {
	// CMS signed data
	Bytes []byte `json:"bytes"`
	// What to add
	Add *ModifyCMSAdd `json:"add,omitzero"`
	// What to return
	Options *ModifyCMSOptions `json:"options,omitzero"`
	// What to remove
	Remove *ModifyCMSRemove `json:"remove,omitzero"`
}

// VerifyRequest: the parameters of Verify
type VerifyRequest struct {
	// The signature
	Signature SignedData `json:"signature"`
	// Options
	Options *VerifyOptions `json:"options,omitzero"`
	// A RAW signature: its algorithm
	SignParams *RawSignParams `json:"signParams,omitzero"`
	// A RAW signature: public key of the signer
	SignerPubkey *SignerPublicKey `json:"signerPubkey,omitzero"`
	// Return the content of the signature; true by default
	ReturnContent *bool `json:"returnContent,omitzero"`
}

// EncryptRequest: the parameters of Encrypt
type EncryptRequest struct {
	// Data
	Content ContentToEncrypt `json:"content"`
	// Recipients
	RecipientInfos []EncryptRecipient `json:"recipientInfos"`
	// Certificates of the sender in the cache
	OriginatorCertIDs []string `json:"originatorCertIds,omitzero"`
	// Unprotected attributes
	UnprotectedAttrs []AttributeInfo `json:"unprotectedAttrs,omitzero"`
	// Where to write the result; in bytes of the result by default
	Output *DataOutput `json:"output,omitzero"`
}

// DecryptRequest: the parameters of Decrypt
type DecryptRequest struct {
	// The data
	Bytes []byte `json:"bytes,omitzero"`
	// The data: a file
	File string `json:"file,omitzero"`
	// The data: an address in the memory of the process, with size
	Ptr Address `json:"ptr,omitzero"`
	// The data: number of bytes at ptr
	Size int64 `json:"size,omitzero"`
	// Where to write the data; in content of the result by default
	Output *DataOutput `json:"output,omitzero"`
	// Options
	Options *DecryptOptions `json:"options,omitzero"`
}

// AddCertRequest: the parameters of AddCert
type AddCertRequest struct {
	// Certificates
	Certificates [][]byte `json:"certificates,omitzero"`
	// A bundle of certificates (CMS)
	Bundle []byte `json:"bundle,omitzero"`
	// Write to the directory of the cache; false by default
	Permanent bool `json:"permanent,omitzero"`
	// Add to the opened storage; false by default
	Storage bool `json:"storage,omitzero"`
}

// SearchCertsRequest: the parameters of SearchCerts
type SearchCertsRequest struct {
	// Addresses of the CMP servers
	URLs []string `json:"urls"`
	// Identifiers of one key, from 1 to 4 (id and keyId2 of a key)
	KeyIDs []string `json:"keyIds"`
	// Write to the directory of the cache; false by default
	Permanent bool `json:"permanent,omitzero"`
}

// CertInfoRequest: the parameters of CertInfo
type CertInfoRequest struct {
	// Certificate
	Bytes []byte `json:"bytes,omitzero"`
	// Certificate in the cache
	CertID string `json:"certId,omitzero"`
}

// ListCertsRequest: the parameters of ListCerts
type ListCertsRequest struct {
	// Return information about each certificate; false by default
	ShowCertInfos bool `json:"showCertInfos,omitzero"`
	// Certificates of the opened storage; false by default
	Storage bool `json:"storage,omitzero"`
	// Only certificates of these keys
	SubjectKeyIdentifiers []string `json:"subjectKeyIdentifiers,omitzero"`
	// Only certificates of this public key
	PublicKeyBytes []byte `json:"publicKeyBytes,omitzero"`
	// Index of the first certificate; 0 by default
	Offset *int `json:"offset,omitzero"`
	// Greatest number of certificates; all by default
	PageSize *int `json:"pageSize,omitzero"`
}

// RemoveCertRequest: the parameters of RemoveCert
type RemoveCertRequest struct {
	// Certificate
	Bytes []byte `json:"bytes,omitzero"`
	// Certificate in the cache
	CertID string `json:"certId,omitzero"`
	// Also from the directory of the cache; false by default
	Permanent bool `json:"permanent,omitzero"`
	// From the opened storage; false by default
	Storage bool `json:"storage,omitzero"`
}

// VerifyCertRequest: the parameters of VerifyCert
type VerifyCertRequest struct {
	// Certificate
	Bytes []byte `json:"bytes,omitzero"`
	// Certificate in the cache
	CertID string `json:"certId,omitzero"`
	// Check the revocation status by CRL or by OCSP; not checked by default
	ValidationType CertValidationType `json:"validationType,omitzero"`
	// Time of the validation; now by default
	ValidateTime Time `json:"validateTime,omitzero"`
	// The chain has to end with a trusted certificate; false by default
	CheckTrustedRoot bool `json:"checkTrustedRoot,omitzero"`
}

// GenerateCertBundleRequest: the parameters of GenerateCertBundle
type GenerateCertBundleRequest struct {
	// Certificates
	Certificates [][]byte `json:"certificates,omitzero"`
	// CRLs
	CRLs [][]byte `json:"crls,omitzero"`
}

// CertStatusByOCSPRequest: the parameters of CertStatusByOCSP
type CertStatusByOCSPRequest struct {
	// Address of the responder; from the certificate of the issuer by default
	URL string `json:"url,omitzero"`
	// Serial number of the certificate
	SerialNumber string `json:"serialNumber"`
	// Hash algorithm of the request
	HashAlgo HashAlgo `json:"hashAlgo,omitzero"`
	// Certificate of the issuer in the cache
	IssuerCertID string `json:"issuerCertId,omitzero"`
	// Name of the issuer (DER)
	IssuerBytes []byte `json:"issuerBytes,omitzero"`
	// Hash of the name of the issuer
	IssuerNameHash string `json:"issuerNameHash,omitzero"`
	// Hash of the public key of the issuer
	IssuerKeyHash string `json:"issuerKeyHash,omitzero"`
	// Length of the nonce; no nonce by default
	NonceLen *int `json:"nonceLen,omitzero"`
}

// AddTrustListRequest: the parameters of AddTrustList
type AddTrustListRequest struct {
	// The list
	Bytes []byte `json:"bytes,omitzero"`
	// The list as text
	Text string `json:"text,omitzero"`
}

// AddCRLRequest: the parameters of AddCRL
type AddCRLRequest struct {
	// CRL
	Bytes []byte `json:"bytes"`
	// Write to the directory of the cache; false by default
	Permanent bool `json:"permanent,omitzero"`
}

// CRLInfoRequest: the parameters of CRLInfo
type CRLInfoRequest struct {
	// CRL
	Bytes []byte `json:"bytes,omitzero"`
	// CRL in the cache
	CRLID string `json:"crlId,omitzero"`
	// Return the revoked certificates; true by default
	ShowRevokedCerts *bool `json:"showRevokedCerts,omitzero"`
}

// ListCRLsRequest: the parameters of ListCRLs
type ListCRLsRequest struct {
	// Return information about each CRL; false by default
	ShowCRLInfos bool `json:"showCrlInfos,omitzero"`
	// Index of the first CRL; 0 by default
	Offset *int `json:"offset,omitzero"`
	// Greatest number of CRLs; all by default
	PageSize *int `json:"pageSize,omitzero"`
}

// RemoveCRLRequest: the parameters of RemoveCRL
type RemoveCRLRequest struct {
	// CRL in the cache
	CRLID string `json:"crlId,omitzero"`
	// Also from the directory of the cache; false by default
	Permanent bool `json:"permanent,omitzero"`
}

// DigestRequest: the parameters of Digest
type DigestRequest struct {
	// Hash algorithm
	HashAlgo HashAlgo `json:"hashAlgo,omitzero"`
	// Signature algorithm
	SignAlgo SignAlgo `json:"signAlgo,omitzero"`
	// ML-DSA, DSTU 9212: public key of the signer, needed for the message representative
	SignerPubkey *SignerPublicKey `json:"signerPubkey,omitzero"`
	// The data
	Bytes []byte `json:"bytes,omitzero"`
	// The data: a file
	File string `json:"file,omitzero"`
	// The data: an address in the memory of the process, with size
	Ptr Address `json:"ptr,omitzero"`
	// The data: number of bytes at ptr
	Size int64 `json:"size,omitzero"`
}
