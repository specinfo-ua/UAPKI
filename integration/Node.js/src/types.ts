// The types of the JSON API of the library
// Generated from integration/api/uapki-api.json by generate.py: do not edit

/** Key algorithms (mechanismId of a key, keyAlgo of a certificate) */
export const KeyAlgo = {
  DSTU4145: "1.2.804.2.1.1.1.1.3.1",
  ECDSA: "1.2.840.10045.2.1",
  RSA: "1.2.840.113549.1.1.1",
  ML_DSA_44: "2.16.840.1.101.3.4.3.17",
  ML_DSA_65: "2.16.840.1.101.3.4.3.18",
  ML_DSA_87: "2.16.840.1.101.3.4.3.19",
  SLH_DSA_SHA2_128S: "2.16.840.1.101.3.4.3.20",
  SLH_DSA_SHA2_128F: "2.16.840.1.101.3.4.3.21",
  SLH_DSA_SHA2_192S: "2.16.840.1.101.3.4.3.22",
  SLH_DSA_SHA2_192F: "2.16.840.1.101.3.4.3.23",
  SLH_DSA_SHA2_256S: "2.16.840.1.101.3.4.3.24",
  SLH_DSA_SHA2_256F: "2.16.840.1.101.3.4.3.25",
  SLH_DSA_SHAKE_128S: "2.16.840.1.101.3.4.3.26",
  SLH_DSA_SHAKE_128F: "2.16.840.1.101.3.4.3.27",
  SLH_DSA_SHAKE_192S: "2.16.840.1.101.3.4.3.28",
  SLH_DSA_SHAKE_192F: "2.16.840.1.101.3.4.3.29",
  SLH_DSA_SHAKE_256S: "2.16.840.1.101.3.4.3.30",
  SLH_DSA_SHAKE_256F: "2.16.840.1.101.3.4.3.31",
  SM2: "1.0.14888.3.0.14",
  ED25519: "1.3.101.112",
  ED448: "1.3.101.113",
  X25519: "1.3.101.110",
  X448: "1.3.101.111",
  DSTU9212_128_64: "1.2.804.2.1.1.1.1.3.9.1",
  DSTU9212_256_128: "1.2.804.2.1.1.1.1.3.9.2",
  DSTU9212_384_192: "1.2.804.2.1.1.1.1.3.9.3",
  DSTU9212_512_256: "1.2.804.2.1.1.1.1.3.9.4",
  ML_KEM_512: "2.16.840.1.101.3.4.4.1",
  ML_KEM_768: "2.16.840.1.101.3.4.4.2",
  ML_KEM_1024: "2.16.840.1.101.3.4.4.3",
  DSTU8961_256_128: "1.2.804.2.1.1.1.1.3.10.1",
  DSTU8961_384_192: "1.2.804.2.1.1.1.1.3.10.2",
  DSTU8961_512_256: "1.2.804.2.1.1.1.1.3.10.3",
} as const;
export type KeyAlgo = (typeof KeyAlgo)[keyof typeof KeyAlgo];

/** Key parameters (parameterId of a key): the curve or the length of an RSA key */
export const KeyParameter = {
  M233_PB: "1.2.804.2.1.1.1.1.3.1.1.2.5",
  M257_PB: "1.2.804.2.1.1.1.1.3.1.1.2.6",
  M307_PB: "1.2.804.2.1.1.1.1.3.1.1.2.7",
  M367_PB: "1.2.804.2.1.1.1.1.3.1.1.2.8",
  M431_PB: "1.2.804.2.1.1.1.1.3.1.1.2.9",
  P256: "1.2.840.10045.3.1.7",
  P384: "1.3.132.0.34",
  P521: "1.3.132.0.35",
  RSA_1024: "1024",
  RSA_1536: "1536",
  RSA_2048: "2048",
  RSA_3072: "3072",
  RSA_4096: "4096",
  SM2: "1.2.156.10197.1.301",
} as const;
export type KeyParameter = (typeof KeyParameter)[keyof typeof KeyParameter];

/** Signature algorithms */
export const SignAlgo = {
  DSTU4145_GOST34311: "1.2.804.2.1.1.1.1.3.1.1",
  DSTU4145_KUPYNA256: "1.2.804.2.1.1.1.1.3.6.1.1",
  DSTU4145_KUPYNA384: "1.2.804.2.1.1.1.1.3.6.2.1",
  DSTU4145_KUPYNA512: "1.2.804.2.1.1.1.1.3.6.3.1",
  ECDSA_SHA: "1.2.840.10045.4.1",
  ECDSA_SHA224: "1.2.840.10045.4.3.1",
  ECDSA_SHA256: "1.2.840.10045.4.3.2",
  ECDSA_SHA384: "1.2.840.10045.4.3.3",
  ECDSA_SHA512: "1.2.840.10045.4.3.4",
  RSA_PKCS1_SHA: "1.2.840.113549.1.1.5",
  RSA_PKCS1_SHA224: "1.2.840.113549.1.1.14",
  RSA_PKCS1_SHA256: "1.2.840.113549.1.1.11",
  RSA_PKCS1_SHA384: "1.2.840.113549.1.1.12",
  RSA_PKCS1_SHA512: "1.2.840.113549.1.1.13",
  RSA_PSS: "1.2.840.113549.1.1.10",
  ML_DSA_44: "2.16.840.1.101.3.4.3.17",
  ML_DSA_65: "2.16.840.1.101.3.4.3.18",
  ML_DSA_87: "2.16.840.1.101.3.4.3.19",
  SLH_DSA_SHA2_128S: "2.16.840.1.101.3.4.3.20",
  SLH_DSA_SHA2_128F: "2.16.840.1.101.3.4.3.21",
  SLH_DSA_SHA2_192S: "2.16.840.1.101.3.4.3.22",
  SLH_DSA_SHA2_192F: "2.16.840.1.101.3.4.3.23",
  SLH_DSA_SHA2_256S: "2.16.840.1.101.3.4.3.24",
  SLH_DSA_SHA2_256F: "2.16.840.1.101.3.4.3.25",
  SLH_DSA_SHAKE_128S: "2.16.840.1.101.3.4.3.26",
  SLH_DSA_SHAKE_128F: "2.16.840.1.101.3.4.3.27",
  SLH_DSA_SHAKE_192S: "2.16.840.1.101.3.4.3.28",
  SLH_DSA_SHAKE_192F: "2.16.840.1.101.3.4.3.29",
  SLH_DSA_SHAKE_256S: "2.16.840.1.101.3.4.3.30",
  SLH_DSA_SHAKE_256F: "2.16.840.1.101.3.4.3.31",
  ECDSA_SHA3_224: "2.16.840.1.101.3.4.3.9",
  ECDSA_SHA3_256: "2.16.840.1.101.3.4.3.10",
  ECDSA_SHA3_384: "2.16.840.1.101.3.4.3.11",
  ECDSA_SHA3_512: "2.16.840.1.101.3.4.3.12",
  RSA_PKCS1_SHA512_224: "1.2.840.113549.1.1.15",
  RSA_PKCS1_SHA512_256: "1.2.840.113549.1.1.16",
  RSA_PKCS1_SHA3_224: "2.16.840.1.101.3.4.3.13",
  RSA_PKCS1_SHA3_256: "2.16.840.1.101.3.4.3.14",
  RSA_PKCS1_SHA3_384: "2.16.840.1.101.3.4.3.15",
  RSA_PKCS1_SHA3_512: "2.16.840.1.101.3.4.3.16",
  RSA_PKCS1_SM3: "1.2.156.10197.1.504",
  SM2_SM3: "1.2.156.10197.1.501",
  ED25519: "1.3.101.112",
  ED448: "1.3.101.113",
  DSTU9212_128_64: "1.2.804.2.1.1.1.1.3.9.1",
  DSTU9212_256_128: "1.2.804.2.1.1.1.1.3.9.2",
  DSTU9212_384_192: "1.2.804.2.1.1.1.1.3.9.3",
  DSTU9212_512_256: "1.2.804.2.1.1.1.1.3.9.4",
} as const;
export type SignAlgo = (typeof SignAlgo)[keyof typeof SignAlgo];

/** Hash algorithms */
export const HashAlgo = {
  GOST34311: "1.2.804.2.1.1.1.1.2.1",
  KUPYNA256: "1.2.804.2.1.1.1.1.2.2.1",
  KUPYNA384: "1.2.804.2.1.1.1.1.2.2.2",
  KUPYNA512: "1.2.804.2.1.1.1.1.2.2.3",
  SHA: "1.3.14.3.2.26",
  SHA224: "2.16.840.1.101.3.4.2.4",
  SHA256: "2.16.840.1.101.3.4.2.1",
  SHA384: "2.16.840.1.101.3.4.2.2",
  SHA512: "2.16.840.1.101.3.4.2.3",
  SHA3_224: "2.16.840.1.101.3.4.2.7",
  SHA3_256: "2.16.840.1.101.3.4.2.8",
  SHA3_384: "2.16.840.1.101.3.4.2.9",
  SHA3_512: "2.16.840.1.101.3.4.2.10",
  SHAKE128: "2.16.840.1.101.3.4.2.11",
  SHAKE256: "2.16.840.1.101.3.4.2.12",
  SHA512_224: "2.16.840.1.101.3.4.2.5",
  SHA512_256: "2.16.840.1.101.3.4.2.6",
  SM3: "1.2.156.10197.1.401",
} as const;
export type HashAlgo = (typeof HashAlgo)[keyof typeof HashAlgo];

/** Encryption algorithms: of data (ENCRYPT) and of an exported key (EXPORT_KEY) */
export const CipherAlgo = {
  DSTU7624_CFB: "1.2.804.2.1.1.1.1.1.3.3.2",
  GOST28147_CFB: "1.2.804.2.1.1.1.1.1.1.3",
  AES128_CBC: "2.16.840.1.101.3.4.1.2",
  AES192_CBC: "2.16.840.1.101.3.4.1.22",
  AES256_CBC: "2.16.840.1.101.3.4.1.42",
  DSTU7624_CBC: "1.2.804.2.1.1.1.1.1.3.5.2",
  DSTU7624_128_KW: "1.2.804.2.1.1.1.1.1.3.10.1",
  DSTU7624_256_KW: "1.2.804.2.1.1.1.1.1.3.10.2",
  DSTU7624_512_KW: "1.2.804.2.1.1.1.1.1.3.10.3",
  AES128_KW: "2.16.840.1.101.3.4.1.5",
  AES192_KW: "2.16.840.1.101.3.4.1.25",
  AES256_KW: "2.16.840.1.101.3.4.1.45",
  AES128_KWP: "2.16.840.1.101.3.4.1.8",
  AES192_KWP: "2.16.840.1.101.3.4.1.28",
  AES256_KWP: "2.16.840.1.101.3.4.1.48",
} as const;
export type CipherAlgo = (typeof CipherAlgo)[keyof typeof CipherAlgo];

/** Signature formats */
export const SignatureFormat = {
  RAW: "RAW",
  CMS: "CMS",
  CADES_BES: "CAdES-BES",
  CADES_T: "CAdES-T",
  CADES_C: "CAdES-C",
  CADES_XL: "CAdES-XL",
  CADES_A: "CAdES-A",
  CADES_B_LT: "CAdES-B-LT",
  CADES_B_LTA: "CAdES-B-LTA",
  XADES_B_B: "XAdES-B-B",
  XADES_B_T: "XAdES-B-T",
  XADES_B_LT: "XAdES-B-LT",
  XADES_B_LTA: "XAdES-B-LTA",
  XADES_BES: "XAdES-BES",
  XADES_T: "XAdES-T",
  XADES_LT: "XAdES-LT",
  XADES_A: "XAdES-A",
  XMLDSIG: "XMLDSig",
} as const;
export type SignatureFormat = (typeof SignatureFormat)[keyof typeof SignatureFormat];

/** Place of an XAdES signature */
export const XadesPackaging = {
  ENVELOPED: "ENVELOPED",
  ENVELOPING: "ENVELOPING",
  DETACHED: "DETACHED",
} as const;
export type XadesPackaging = (typeof XadesPackaging)[keyof typeof XadesPackaging];

/** Access to a key storage */
export const StorageMode = {
  RW: "RW",
  RO: "RO",
  CREATE: "CREATE",
} as const;
export type StorageMode = (typeof StorageMode)[keyof typeof StorageMode];

/**
 * What VERIFY checks: the structure and the signature, also the chain, also the revocation status; FULL-ETSI is a
 * report by ETSI EN 319 102-1
 */
export const ValidationType = {
  STRUCT: "STRUCT",
  CHAIN: "CHAIN",
  FULL: "FULL",
  FULL_ETSI: "FULL-ETSI",
} as const;
export type ValidationType = (typeof ValidationType)[keyof typeof ValidationType];

/** How VERIFY_CERT gets the revocation status */
export const CertValidationType = {
  CRL: "CRL",
  OCSP: "OCSP",
} as const;
export type CertValidationType = (typeof CertValidationType)[keyof typeof CertValidationType];

/** Policies of the library for FULL-ETSI */
export const ValidationPolicyName = {
  UKRAINE_DEFAULT: "UkraineDefault",
  ETSI_STRICT: "EtsiStrict",
} as const;
export type ValidationPolicyName = (typeof ValidationPolicyName)[keyof typeof ValidationPolicyName];

/** Status of signed data (validation types STRUCT, CHAIN, FULL) */
export const SignatureStatus = {
  UNDEFINED: "UNDEFINED",
  INDETERMINATE: "INDETERMINATE",
  TOTAL_FAILED: "TOTAL-FAILED",
  TOTAL_VALID: "TOTAL-VALID",
} as const;
export type SignatureStatus = (typeof SignatureStatus)[keyof typeof SignatureStatus];

/** Status of one signature or digest */
export const VerifyStatus = {
  UNDEFINED: "UNDEFINED",
  NOT_PRESENT: "NOT PRESENT",
  INDETERMINATE: "INDETERMINATE",
  FAILED: "FAILED",
  INVALID: "INVALID",
  VALID_WITHOUT_KEYUSAGE: "VALID WITHOUT KEYUSAGE",
  VALID: "VALID",
} as const;
export type VerifyStatus = (typeof VerifyStatus)[keyof typeof VerifyStatus];

/** Revocation status of a certificate */
export const CertStatus = {
  UNDEFINED: "UNDEFINED",
  GOOD: "GOOD",
  REVOKED: "REVOKED",
  UNKNOWN: "UNKNOWN",
} as const;
export type CertStatus = (typeof CertStatus)[keyof typeof CertStatus];

/** Confirmation a key needs before each operation */
export const KeyPresence = {
  NONE: "NONE",
  BUTTON: "BUTTON",
  BUTTON_EACH: "BUTTON_EACH",
  CONFIRM: "CONFIRM",
} as const;
export type KeyPresence = (typeof KeyPresence)[keyof typeof KeyPresence];

/** A certificate with its decoded fields */
export interface Certificate {
  /** The certificate (DER) */
  bytes?: Uint8Array;
  /** Certificate version */
  version: number;
  /** Unique number of the certificate in the CA */
  serialNumber: string;
  /** Description of the certificate issuer */
  issuer: Record<string, string>;
  /** Certificate validity period */
  validity: Validity;
  /** Description of the certificate subject */
  subject: Record<string, string>;
  /** Public key of the certificate subject */
  subjectPublicKeyInfo: SubjectPublicKeyInfo;
  /** Electronic signature of the certificate */
  signatureInfo: SignatureInfo;
  /** The certificate is self-signed */
  selfSigned: boolean;
  /** Trusted: given at initialization or a certificate of a provided service of a trusted list */
  trusted: boolean;
  /** The certificate verifies the signature of trusted lists (INIT, trustListCache.trustListSignerCerts) */
  trustListSigner: boolean;
  /** The services of trusted lists this certificate is the certificate of */
  trustServices?: TrustService[];
  /** A certificate of a CA */
  isCa: boolean;
  /** A certificate of a TSP-service */
  isTsp: boolean;
  /** A certificate of an OCSP-service */
  isOcsp: boolean;
  /** A certificate of a CMP-service */
  isCmp: boolean;
  /** Extensions */
  extensions: Extension[];
}

/** What the library knows about the revocation status of a certificate */
export interface CertStatusInfo {
  /** "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED" */
  status: CertStatus | (string & {});
  /** Time at which the status is valid */
  validTime: Date;
}

/** A certificate of the cache or of a storage, in short */
export interface CertificateShortInfo {
  /** Certificate identifier */
  certId: string;
  /** Unique certificate number in the CA */
  serialNumber: string;
  /** Description of the certificate issuer */
  issuer: Record<string, string>;
  /** Description of the certificate owner */
  subject: Record<string, string>;
  /** Certificate validity period */
  validity: Validity;
  /** Key identifier of the certificate owner */
  subjectKeyIdentifier: string;
  /** Key identifier of the certificate issuer */
  authorityKeyIdentifier: string;
  /** Key usage */
  keyUsage: KeyUsage;
  /** Extended key usage identifiers */
  extendedKeyUsage: string[];
  /** A certificate of a CA */
  isCa?: boolean;
  /** A certificate of a TSP-service */
  isTsp?: boolean;
  /** A certificate of an OCSP-service */
  isOcsp?: boolean;
  /** A certificate of a CMP-service */
  isCmp?: boolean;
  /** The same as extendedKeyUsage: the old name */
  extKeyUsage?: string[];
  /** Known certificate status by CRL */
  statusByCRL?: CertStatusInfo;
  /** Known certificate status by OCSP */
  statusByOCSP?: CertStatusInfo;
  /** Key algorithm identifier */
  keyAlgo: KeyAlgo | (string & {});
}

/** A part of the list of the certificates */
export interface CertsList {
  /** Certificate identifiers */
  certIds: string[];
  /** Information about the certificates, if it is asked for */
  certInfos?: CertificateShortInfo[];
  /** How many certificates match the request */
  count: number;
  /** Index of the first certificate */
  offset: number;
  /** Maximum number of certificates */
  pageSize: number;
}

/** Result of adding one certificate */
export interface AddedCert {
  /** 0 - added; otherwise the certificate is not added and there is no certId */
  errorCode: number;
  /** Identifier in the certificate cache */
  certId?: string;
  /** The certificate was not there before */
  isUnique: boolean;
}

/** Result of the search of the certificates of a key */
export interface SearchCertsResult {
  /** The certificates of the answer, they are in the certificate cache; empty - not found */
  added: AddedCert[];
  /** The server that has the certificate */
  url?: string;
  /** Not found: the servers that did not answer or whose answer cannot be used */
  notAnswered?: string[];
}

/** A CRL used for the status of a certificate */
export interface CrlShortInfo {
  /** CRL storage URL */
  url?: string;
  /** CRL identifier in the CRL cache */
  crlId: string;
  /** Status of the CRL's electronic signature: "VALID", "INVALID", "FAILED" */
  statusSignature: VerifyStatus | (string & {});
}

/** Revocation status by CRL */
export interface ValidateByCrlInfo {
  /** Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN" */
  status: CertStatus | (string & {});
  /**
   * Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
   * "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
   * "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
   */
  revocationReason?: string;
  /** Revocation time */
  revocationTime?: Date;
  /** Information about the full CRL */
  full: CrlShortInfo;
  /** Information about the delta CRL */
  delta?: CrlShortInfo;
}

/** The answer of an OCSP responder about a certificate */
export interface ValidateByOcspInfo {
  /** OCSP request (CERT_STATUS_BY_OCSP only) */
  requestBytes?: Uint8Array;
  /** OCSP response (CERT_STATUS_BY_OCSP only) */
  bytes?: Uint8Array;
  /** The certificate is of an OCSP responder with the extension ocsp-no-check: its status is not asked for */
  ocspNoCheck: boolean;
  /** Why the status is not asked for: "ocspNoCheck" or "noRevocationAvailable"; absent if it is asked for */
  revocationNotChecked?: string;
  /** Certificate status: "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN" */
  status?: CertStatus | (string & {});
  /** Revocation reason */
  revocationReason?: string;
  /** Revocation time */
  revocationTime?: Date;
  /**
   * OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST", "INTERNAL_ERROR", "TRY_LATER",
   * "SIG_REQUIRED", "UNAUTHORIZED"
   */
  responseStatus?: string;
  /** Responder: the SHA-1 hash of its key or its name */
  responderId?: string | Record<string, string>;
  /**
   * Status of the OCSP response's electronic signature: "VALID", "INVALID", "FAILED"; "INDETERMINATE" - not verified:
   * the certificate of the responder is not found
   */
  statusSignature?: VerifyStatus | (string & {});
  /** OCSP response creation time */
  producedAt?: Date;
  /** Creation time of the current OCSP record */
  thisUpdate?: Date;
  /** Creation time of the next OCSP record */
  nextUpdate?: Date;
  /** Certificates of the response */
  certIds?: string[];
  /** Certificate the response is signed with */
  certId?: string;
  /** The certificate tells its status itself: the response is signed with its key (CERT_STATUS_BY_OCSP only) */
  signedBySubject?: boolean;
  /** Certificates of the response (CERT_STATUS_BY_OCSP only) */
  certificates?: Uint8Array[];
  /**
   * The right of the responder to answer for the issuer (RFC 6960, 4.2.2.2): "AUTHORIZED", "NOT_AUTHORIZED";
   * "NOT_CHECKED" - the issuer or the certificate of the responder is not known (CERT_STATUS_BY_OCSP only)
   */
  responderAuthorization?: string;
  /** The right of the responder is given by a trusted list (CERT_STATUS_BY_OCSP only) */
  responderByTrustList?: boolean;
  /**
   * The nonce of the response is the one of the request; absent - the request has no nonce (CERT_STATUS_BY_OCSP only)
   */
  nonceMatches?: boolean;
}

/** Result of the validation of a certificate */
export interface CertValidation {
  /** Validation check time value */
  validateTime: Date;
  /** User certificate identifier */
  subjectCertId: string;
  /** User certificate validity period */
  validity: Validity;
  /** The certificate has expired */
  expired: boolean;
  /** The certificate is self-signed */
  selfSigned: boolean;
  /** The certificate is trusted */
  trusted: boolean;
  /** Status of the certificate's electronic signature: "VALID", "INVALID", "FAILED" */
  statusSignature: VerifyStatus | (string & {});
  /** Issuer certificate identifier */
  issuerCertId?: string;
  /** Result of checking the user certificate using CRL */
  validateByCRL?: ValidateByCrlInfo;
  /** Result of checking the user certificate using OCSP */
  validateByOCSP?: ValidateByOcspInfo;
}

/** A statement of the extension qcStatements */
export interface QcStatements {
  /** Identifier of the statement (OID) */
  statementId: string;
  /** Value of the statement, in text */
  statementInfo?: string;
}

/** otherName of GeneralName */
export interface OtherName {
  /** Type of the name (OID) */
  typeId: string;
  /** The value (DER) */
  value?: Uint8Array;
}

/** An element of GeneralNames: one of the fields */
export interface GeneralNames {
  /** dNSName */
  dns?: string;
  /** rfc822Name */
  email?: string;
  /** uniformResourceIdentifier */
  uri?: string;
  /** otherName */
  otherName?: OtherName;
  /** A name of another kind (DER) */
  bytes?: Uint8Array;
}

/** A qualifier of a certificate policy */
export interface PolicyQualifier {
  /** Identifier of the qualifier (OID) */
  policyQualifierId: string;
  /** The value (DER) */
  qualifier?: Uint8Array;
  /** The address of the certification practice statement */
  cps?: string;
}

/** A certificate policy */
export interface CertificatePolicy {
  /** Identifier of the policy (OID) */
  policyIdentifier: string;
  /** Qualifiers of the policy */
  policyQualifiers?: PolicyQualifier[];
}

/** An attribute of the extension subjectDirectoryAttributes */
export interface Attribute {
  /** Attribute type (OID) */
  type: string;
  /** Value, if it is a string; otherwise it is in bytes */
  value?: string;
  /** The value (DER) */
  bytes?: Uint8Array;
  /** "DRFO", "EDRPOU", "EDDR" */
  friendlyName?: string;
}

/** An attribute */
export interface AttributeInfo {
  /** Attribute type (OID) */
  type: string;
  /** Attribute value (DER) */
  bytes?: Uint8Array;
}

/** An element of authorityInfoAccess or subjectInfoAccess: one of the fields */
export interface CaInfoAccessDescriptor {
  /** Address of the OCSP responder */
  ocsp?: string;
  /** Address of the certificates of the issuer */
  caIssuers?: string;
  /** Address of the time-stamping service */
  timeStamping?: string;
  /** An access of another kind: its method (OID) and location (DER) */
  accessMethod?: string;
  /** Location that is not a URI (DER of GeneralName) */
  accessLocation?: Uint8Array;
}

/** Decoded value of an extension: the fields of the extension */
export interface DecodedExtensionValue {
  /** keyUsage: the bit digitalSignature */
  digitalSignature?: boolean;
  /** keyUsage: the bit nonRepudiation (contentCommitment) */
  contentCommitment?: boolean;
  /** keyUsage: the bit keyEncipherment */
  keyEncipherment?: boolean;
  /** keyUsage: the bit dataEncipherment */
  dataEncipherment?: boolean;
  /** keyUsage: the bit keyAgreement */
  keyAgreement?: boolean;
  /** keyUsage: the bit keyCertSign */
  keyCertSign?: boolean;
  /** keyUsage: the bit cRLSign */
  crlSign?: boolean;
  /** keyUsage: the bit encipherOnly */
  encipherOnly?: boolean;
  /** keyUsage: the bit decipherOnly */
  decipherOnly?: boolean;
  /** Key identifier (subjectKeyIdentifier, authorityKeyIdentifier) */
  keyIdentifier?: string;
  /** Serial number of the certificate of the issuer (authorityKeyIdentifier) */
  authorityCertSerialNumber?: string;
  /** A CA certificate (basicConstraints) */
  cA?: boolean;
  /** Longest chain below the CA (basicConstraints) */
  pathLenConstraint?: number;
  /** Key purposes, OIDs (extendedKeyUsage) */
  keyPurposeId?: string[];
  /** Statements of a qualified certificate */
  qcStatements?: QcStatements[];
  /** Alternative names (subjectAltName, issuerAltName) */
  generalNames?: GeneralNames[];
  /** Certificate policies */
  certificatePolicies?: CertificatePolicy[];
  /** Addresses of CRLs (cRLDistributionPoints, freshestCRL) */
  distributionPoints?: string[];
  /** Addresses of services (authorityInfoAccess, subjectInfoAccess) */
  accessDescriptions?: CaInfoAccessDescriptor[];
  /** Attributes (subjectDirectoryAttributes) */
  attributes?: Attribute[];
  /** Taxpayer number of the person (subjectDirectoryAttributes) */
  DRFO?: string;
  /** Code of the organization (subjectDirectoryAttributes) */
  EDRPOU?: string;
  /** Number in the demographic register (subjectDirectoryAttributes) */
  EDDR?: string;
}

/** A decoded extension */
export interface DecodedExtension {
  /** Extension name */
  id: string;
  /** Extension value */
  value?: DecodedExtensionValue;
}

/** An extension of a certificate */
export interface Extension {
  /** Extension identifier */
  extnId: string;
  /** The extension is critical */
  critical?: boolean;
  /** Encoded extension value */
  extnValue: Uint8Array;
  /** Decoded extension value */
  decoded?: DecodedExtension;
}

/** Key usage: the bits that are set */
export interface KeyUsage {
  /** The bit digitalSignature */
  digitalSignature?: boolean;
  /** The bit nonRepudiation (contentCommitment) */
  contentCommitment?: boolean;
  /** The bit keyEncipherment */
  keyEncipherment?: boolean;
  /** The bit dataEncipherment */
  dataEncipherment?: boolean;
  /** The bit keyAgreement */
  keyAgreement?: boolean;
  /** The bit keyCertSign */
  keyCertSign?: boolean;
  /** The bit cRLSign */
  crlSign?: boolean;
  /** The bit encipherOnly */
  encipherOnly?: boolean;
  /** The bit decipherOnly */
  decipherOnly?: boolean;
}

/** A PKCS #11 module of the provider PKCS11 */
export interface CmProviderModule {
  /** Name of the module from the configuration */
  name: string;
  /** The module is loaded */
  loaded: boolean;
  /** Short description of the provider */
  description?: string;
  /** Name of the provider manufacturer */
  manufacturer?: string;
  /** Provider library version in the major.minor.build format */
  libVersion?: string;
  /** Version of PKCS #11 of the module */
  cryptokiVersion?: string;
}

/** A storage provider */
export interface CmProvider {
  /** Provider identifier. A unique value, for example: "PKCS12", "TOKEN" */
  id: string;
  /** Provider API version in the major.minor.build format */
  apiVersion: string;
  /** Provider library version in the major.minor.build format */
  libVersion: string;
  /** Short description of the provider */
  description: string;
  /** Name of the provider manufacturer */
  manufacturer: string;
  /** Support of the "STORAGES" method */
  supportListStorages: boolean;
  /** Provider capability flags */
  flags?: number;
  /** The libraries the provider works through */
  modules?: CmProviderModule[];
}

/** A certificate of a CRL */
export interface RevokedCertInfo {
  /** Serial number of the revoked certificate */
  userCertificate: string;
  /** Revocation time */
  revocationDate: Date;
  /**
   * Revocation reason Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
   * "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
   * "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
   */
  crlReason?: string;
  /** Invalidity time */
  invalidityDate?: Date;
}

/** A certificate revocation list */
export interface CrlInfo {
  /** CRL identifier, if it is asked by it or is in the cache */
  crlId?: string;
  /** Issuer description */
  issuer: Record<string, string>;
  /** Creation time of the current CRL */
  thisUpdate: Date;
  /** Creation time of the next CRL */
  nextUpdate: Date;
  /** Number of revoked certificates */
  countRevokedCerts: number;
  /** CA key identifier */
  authorityKeyId: string;
  /** CRL issue sequence number */
  crlNumber?: string;
  /** Number of the full CRL issue */
  deltaCrlIndicator?: string;
  /** Revoked certificates */
  revokedCerts?: RevokedCertInfo[];
  /** The addresses of the full CRL */
  distributionPoints?: string[];
  /** Delta CRL storage URLs */
  freshestCRL?: string[];
}

/** Result of adding a CRL */
export interface AddedCrl {
  /** CRL identifier */
  crlId: string;
  /** The CRL was not in the cache */
  isUnique: boolean;
}

/** A part of the list of the CRLs of the cache */
export interface CrlsList {
  /** CRL identifiers */
  crlIds: string[];
  /** Information about the CRLs, if it is asked for */
  crlInfos?: CrlInfo[];
  /** How many CRLs the cache has */
  count: number;
  /** Index of the first CRL */
  offset: number;
  /** Maximum number of CRLs */
  pageSize: number;
}

/** A mechanism of a storage: the key algorithm with its parameters and signature algorithms */
export interface MechanismInfo {
  /** The key algorithm or, in a key wrap mechanism, the wrap algorithm (OID) */
  id: KeyAlgo | (string & {});
  /** Name of the mechanism */
  name: string;
  /** The curves or the lengths of RSA keys */
  keyParam?: (KeyParameter | (string & {}))[];
  /** Signature algorithms of such a key */
  signAlgo?: (SignAlgo | (string & {}))[];
  /** A key wrap mechanism: the algorithms of the keys it is used with */
  keyAlgo?: (KeyAlgo | (string & {}))[];
  /** A key wrap mechanism: the key derivation functions it is used with (OID) */
  dhKdf?: string[];
}

/** Extensions requested for a certificate */
export interface ExtensionRequest {
  /** Key purposes (OID) */
  extendedKeyUsage?: string[];
  /** Key identifier */
  subjectKeyIdentifier?: string;
  /** The attestation of the key (DER) */
  pkaBytes?: Uint8Array;
  /** Extensions */
  extensions?: Extension[];
}

/** A certificate request and the result of its verification */
export interface VerifyCsrInfo {
  /** Certificate request version */
  version: number;
  /** Description of the key owner */
  subject?: Record<string, string>;
  /** Attributes of the request */
  attributes?: AttributeInfo[];
  /** Key identifier, calculated on the public key value with the corresponding digest algorithm */
  keyId?: string;
  /** Key identifier keyId2 (based on Kupyna-256) */
  keyId2?: string;
  /** Electronic signature status: "VALID", "INVALID", "FAILED" */
  statusSignature?: VerifyStatus | (string & {});
  /** Signature of the request */
  signatureInfo?: SignatureInfo;
  /** Public key parameters */
  subjectPublicKeyInfo?: SubjectPublicKeyInfo;
  /** Certificate request extensions */
  extensionRequest?: ExtensionRequest;
}

/** Result of hashing */
export interface DigestInfo {
  /** Hashing algorithm that was used */
  hashAlgo: HashAlgo | (string & {});
  /** Signature algorithm from the request, if it signs a message representative */
  signAlgo?: SignAlgo | (string & {});
  /** The hash or the message representative */
  bytes: Uint8Array;
  /** bytes is the message representative, not a hash */
  messageRepresentative: boolean;
}

/** Encrypted data */
export interface EncryptResult {
  /** The encrypted data (CMS EnvelopedData), if they are not written to the output */
  bytes?: Uint8Array;
  /** How many octets are written to the output */
  size?: number;
}

/** Decrypted data */
export interface DecryptedContent {
  /** The data, if they are decrypted and not written to the output */
  bytes?: Uint8Array;
  /** How many octets are written to the output */
  size?: number;
  /** Data type identifier */
  type: string;
}

/** The encrypted data, their algorithm (OID) and its parameters */
export interface EncryptedContent {
  /** Encrypted data, with returnEncryptedContent */
  bytes?: Uint8Array;
  /** Encryption algorithm identifier */
  algorithm?: string;
  /** Encryption parameters */
  parameters?: Uint8Array;
  /** Encryption key, with returnEncryptionKey */
  dataEncryptionKey?: Uint8Array;
}

/** The key of a recipient: by the issuer and the serial number of the certificate or by the key identifier */
export interface RecipientKey {
  /** Description of the certificate issuer */
  issuer?: Record<string, string>;
  /** The name of the issuer (DER) */
  issuerBytes?: Uint8Array;
  /** Serial number of the recipient certificate */
  serialNumber?: string;
  /** Recipient key identifier */
  keyId?: string;
  /** The certificate of the recipient, if it is in the cache */
  certId?: string;
}

/** Result of the decryption */
export interface DecryptedData {
  /** Decrypted data */
  content: DecryptedContent;
  /** Encryption parameters and encrypted data */
  encryptedContent?: EncryptedContent;
  /** Recipients */
  recipientKeys?: RecipientKey[];
  /** The key the data are decrypted by */
  recipientKeyId?: string;
  /** The certificates of the originator in the encrypted data */
  originatorCertIds?: string[];
  /** Certificate of the originator */
  originatorCertId?: string;
  /** Unprotected attributes */
  unprotectedAttrs?: AttributeInfo[];
  /** The certificates that are missing */
  expectedCerts?: ExpectedCertInfo[];
}

/** State of the certificate cache */
export interface CertCacheInfo {
  /** Number of trusted certificates in the certificate cache */
  countTrustedCerts: number;
  /** Total number of certificates in the certificate cache */
  countCerts: number;
}

/** State of the CRL cache */
export interface CrlCacheInfo {
  /** Number of CRLs in the CRL cache */
  countCrls: number;
  /** Delta CRL is used */
  useDeltaCrl: boolean;
}

/** An address of a trusted list and the last request to it (INIT, LIST_TRUST_LISTS) */
export interface TrustListUpdateInfo {
  /** Address of the trusted list */
  url: string;
  /** Time of the last request to the address (UTC); absent until the address is asked */
  checkTime?: Date;
  /**
   * The last request: "UPDATED" - the list is downloaded and accepted, "NOT_MODIFIED" - the server has the list that is
   * accepted, "FAILED" - no answer or the list of the answer is not accepted; absent until the address is asked
   */
  state?: string;
  /** Error code of "FAILED": CONNECTION_ERROR, HTTP_STATUS_NOT_OK or the error of ADD_TRUST_LIST */
  errorCode?: number;
  /** Error name of "FAILED" */
  error?: string;
  /** Identifier of the trusted list accepted from this address; absent until a list is accepted */
  listId?: string;
}

/** State of the trusted lists */
export interface TrustListCacheInfo {
  /** Number of trusted lists applied from the directory; absent without the directory */
  countLists?: number;
  /** Number of trusted lists of the directory that are not accepted; absent without the directory */
  countRefusedLists?: number;
  /** The accepted lists whose next update time is passed; absent without the directory */
  countListsNextUpdatePassed?: number;
  /**
   * The addresses of the trusted lists (trustListCache.trustListUrls) and the last request to each of them; absent
   * without the addresses
   */
  updates?: TrustListUpdateInfo[];
}

/** A provider that is not loaded */
export interface FailedCmProvider {
  /** Provider library name */
  lib: string;
  /** Load error code */
  errorCode: number;
  /** Error name */
  error: string;
}

/** Storage providers of the initialization */
export interface CmProvidersInfo {
  /** How many providers INIT asks for */
  requested: number;
  /** Number of successfully loaded providers */
  loaded: number;
  /** Providers that are not loaded: it is not an error of INIT */
  failed: FailedCmProvider[];
}

/** The result of INIT: the parameters the library works with */
export interface InitResponse {
  /** Number of loaded storage providers */
  countCmProviders?: number;
  /** Storage providers; absent for the shared memory */
  cmProviders?: CmProvidersInfo;
  /** Information about the certificate cache state */
  certCache: CertCacheInfo;
  /** Information about the CRL cache state */
  crlCache: CrlCacheInfo;
  /** Trusted lists; present with their directory or their addresses */
  trustListCache?: TrustListCacheInfo;
  /** OCSP parameters */
  ocsp?: OcspParams;
  /** TSP parameters */
  tsp?: TspParams;
  /** Proxy server */
  proxy?: ProxyParams;
  /** The network is not used */
  offline: boolean;
  /** VERIFY and AUGMENT_CMS use CRLs only */
  validationByCrl: boolean;
  /** The accuracy (seconds) of a time-stamp token without the accuracy field */
  timeStampOrderTolerance: number;
  /** An OCSP responder of a trusted list is accepted for the CA */
  trustListOcspResponders: boolean;
  /** FULL-ETSI: the name of the policy of the validations that do not set one; "custom" - given by values */
  validationPolicy: string;
}

/** A key of a storage */
export interface Key {
  /** Key identifier */
  id: string;
  /** Key identifier keyId2 (based on Kupyna-256) */
  keyId2?: string;
  /** Key algorithm (OID) */
  mechanismId: KeyAlgo | (string & {});
  /** Curve (OID) or length of an RSA key in bits */
  parameterId: KeyParameter | (string & {});
  /** Text label of the key */
  label?: string;
  /** Text label of the application */
  application?: string;
  /** Certificate identifier in the certificate cache */
  certId?: string;
  /**
   * The confirmation the key needs before each operation: "BUTTON" - the button of the storage has to be held;
   * "BUTTON_EACH" - a new press of the button for every operation; "CONFIRM" - a confirmation is needed, the storage
   * does not tell how
   */
  presence?: KeyPresence | (string & {});
  /** The PIV slot the key is in: "9A", "9C", "9D" or "9E" */
  pivSlot?: string;
  /** The algorithms the key signs with (OID) */
  signAlgo?: (SignAlgo | (string & {}))[];
  /** Public key; only when it is asked for */
  publicKey?: Uint8Array;
  /** Certificate of the key, if it is in the cache (SELECT_KEY) */
  certificate?: Uint8Array;
}

/** State of the selected key */
export interface KeyState {
  /** Confirmation the key needs */
  presence?: KeyPresence | (string & {});
  /** The button of the storage is pressed */
  buttonPressed?: boolean;
  /**
   * The key will perform the operation now: for "BUTTON" - the button is pressed; for "BUTTON_EACH" - the button is
   * pressed and this press is not yet used by an operation
   */
  ready: boolean;
}

/** An exported key: PKCS #8 EncryptedPrivateKeyInfo and the algorithms (OID) it is encrypted with */
export interface ExportedKey {
  /** PrivateKeyInfo or, with a password, EncryptedPrivateKeyInfo */
  bytes: Uint8Array;
  /** Encryption algorithm, with a password */
  cipher?: CipherAlgo | (string & {});
  /** Function of PBKDF2 (OID), with a password */
  kdf?: string;
  /** Number of iterations, with a password */
  iterations?: number;
}

/** A key storage: a file or a device */
export interface KeyStorage {
  /** Storage identifier */
  id: string;
  /** Storage manufacturer */
  manufacturer: string;
  /** Storage model */
  model: string;
  /** Storage description */
  description: string;
  /** Storage serial number */
  serial: string;
  /** Storage text label */
  label: string;
  /** The previous password entry attempt was incorrect, the number of password entry attempts has been reduced */
  passwordCountLow: boolean;
  /** Last password entry attempt */
  passwordFinalTry: boolean;
  /** Password is locked */
  passwordLocked: boolean;
  /** The password must be changed */
  passwordToBeChanged: boolean;
  /** Number of attempts remaining before the password is locked. 255 - not limited or not known */
  passwordAttemptsLeft: number;
  /** Minimum password length */
  passwordMinLen: number;
  /** Maximum password length */
  passwordMaxLen: number;
  /** The PKCS #11 module of the token */
  module?: string;
  /** The flags of the token (CK_TOKEN_INFO), hexadecimal */
  flags?: string;
  /** Maximum number of sessions. Depends on the provider */
  maxSessionCount?: number;
  /** Current number of sessions. Depends on the provider */
  sessionCount?: number;
  /** Maximum number of read-write sessions. Depends on the provider */
  maxRwSessionCount?: number;
  /** Current number of read-write sessions. Depends on the provider */
  rwSessionCount?: number;
  /** Total amount of public memory. Depends on the provider */
  totalPublicMemory?: number;
  /** Free amount of public memory. Depends on the provider */
  freePublicMemory?: number;
  /** Total amount of private memory. Depends on the provider */
  totalPrivateMemory?: number;
  /** Free amount of private memory. Depends on the provider */
  freePrivateMemory?: number;
  /** Hardware version. Depends on the provider */
  hardwareVersion?: string;
  /** Firmware version. Depends on the provider */
  firmwareVersion?: string;
  /** Clock of the device as it gives it (YYYYMMDDhhmmss00); empty - no clock */
  utcTime?: string;
}

/** The result of OPEN */
export interface KeyStorageInfo {
  /** Storage identifier */
  id: string;
  /** Storage description */
  description: string;
  /** Storage manufacturer */
  manufacturer: string;
  /** Storage model */
  model: string;
  /** Storage serial number */
  serial: string;
  /** User-defined text description of the storage */
  label: string;
  /** The PKCS #11 module of the token */
  module?: string;
  /** The mechanisms available for use */
  mechanisms?: MechanismInfo[];
  /** Number of certificates of the storage that are not read */
  certsNotRead?: number;
  /** The storage has PIV slots */
  piv: boolean;
}

/** Result of the change of signed data */
export interface ModifyCmsResult {
  /** SignedData version */
  version: number;
  /** Hash algorithm identifiers */
  digestAlgorithms: string[];
  /** Content, with returnContent */
  content?: SignContent;
  /** Basic information for each signature */
  signatureInfos: SignatureInfoEx[];
  /** Certificates, with returnCerts */
  certificates?: Uint8Array[];
  /** CRLs, with returnCrls */
  crls?: Uint8Array[];
  /** Changed signed data */
  bytes?: Uint8Array;
}

/** Content of signed data */
export interface SignContent {
  /** Content type (OID) */
  type?: string;
  /** Content */
  bytes?: Uint8Array;
}

/** A signature of signed data */
export interface SignatureInfoEx {
  /** SignerInfo version */
  version: number;
  /** Serial number of the certificate of the signer */
  serialNumber?: string;
  /** Issuer of the certificate of the signer (DER) */
  issuerBytes?: Uint8Array;
  /** Issuer of the certificate of the signer */
  issuer?: Record<string, string>;
  /** Key identifier of the signer */
  keyId?: string;
  /** Signature algorithm identifier */
  signAlgo?: SignAlgo | (string & {});
  /** Hash algorithm identifier */
  digestAlgo?: HashAlgo | (string & {});
  /** Content type identifier */
  contentType?: string;
  /** Message (content) digest value */
  messageDigest?: Uint8Array;
  /** DER-encoded SignerInfo structure */
  bytes?: Uint8Array;
}

/** What the library tells of an error besides its code */
export interface ErrorDetails {
  /** The certificates that are missing */
  expectedCerts?: ExpectedCertInfo[];
  /** The CRLs that are missing */
  expectedCrls?: ExpectedCrlInfo[];
  /** ADD_TRUST_LIST: why the list is not accepted */
  detail?: string;
  /** ADD_TRUST_LIST: the error of parsing the XML */
  xmlError?: string;
  /** ADD_TRUST_LIST: at what octet it is found */
  xmlErrorOffset?: number;
}

/** State of the self-test of an algorithm */
export interface SelfTestAlgorithm {
  /** Name of the algorithm */
  name: string;
  /** "PASSED", "FAILED" or "NOT_RUN" */
  state: string;
}

/** State of the self-tests */
export interface SelfTestResult {
  /** Self-tests */
  algorithms: SelfTestAlgorithm[];
  /** The self-tests of all the algorithms are run and passed */
  passed: boolean;
}

/** A signature */
export interface SignedDocument {
  /** SIGN: the identifier of the data in the request */
  id?: string;
  /** Signature data */
  bytes: Uint8Array;
  /** Content type identifier */
  contentType?: string;
  /** Message digest value */
  messageDigest?: Uint8Array;
  /** Remarks, e.g. the CRL of an OCSP responder not embedded (size limit) */
  warnings?: string[];
  /** Host time (untrusted) */
  signingTime?: Date;
  /** Content timestamp value */
  contentTimeStamp?: Date;
  /** Signature timestamp value */
  signatureTimeStamp?: Date;
  /** Archive timestamp value */
  archiveTimeStamp?: Date;
  /** XAdES: value of the attribute Id of the signature */
  signatureId?: string;
}

/** Result of signing */
export interface SignResult {
  /** Identifier of the digest algorithm that was used */
  digestAlgo: HashAlgo | (string & {});
  /** Certificate of the signer; absent - signed without a certificate */
  signerCertId?: string;
  /** In the order of the data */
  signatures: SignedDocument[];
}

/** A status of a trust service in time */
export interface TrustServiceStatus {
  /** The last part of the status identifier: "granted", "withdrawn", "recognisedatnationallevel" */
  status: string;
  /** Time the status started (UTC) */
  from?: Date;
  /** Absent for the current status */
  to?: Date;
}

/** A service of a trusted list a certificate is the certificate of */
export interface TrustService {
  /** Identifier of the trusted list */
  listId: string;
  /** The part of the type identifier after "/Svctype/": "CA/QC", "TSA/QTST", "Certstatus/OCSP/QC" */
  type: string;
  /** Name of the trust service provider */
  tspName?: string;
  /** The registration identifier of the provider from TSPTradeName (ETSI TS 119 612, 5.4.2): "NTRUA-36865753" */
  tspId?: string;
  /** Name of the service */
  serviceName?: string;
  /** The service is for electronic signatures */
  forESignatures: boolean;
  /** The service is for electronic seals */
  forESeals: boolean;
  /** The first is the current status, then the previous ones */
  statuses?: TrustServiceStatus[];
}

/** The result of ADD_TRUST_LIST */
export interface TrustListInfo {
  /**
   * Identifier of the trusted list: its first distribution point (DistributionPoints), or the territory and the type of
   * the list if there is none
   */
  listId: string;
  /** Type of the trusted list: the last part of the TSLType identifier */
  type?: string;
  /** Scheme territory (SchemeTerritory) */
  territory?: string;
  /** The name of the scheme: in English if the list has it, else the first one */
  schemeName?: string;
  /** Name of the scheme operator */
  schemeOperatorName?: string;
  /** Sequence number of the trusted list (TSLSequenceNumber) */
  sequenceNumber: number;
  /** Issue time of the trusted list (UTC) */
  listIssueDateTime?: Date;
  /** Time of the next update (UTC) */
  nextUpdate?: Date;
  /** Identifier of the certificate the trusted list is signed with */
  signerCertId?: string;
  /** Number of trust service providers */
  countProviders: number;
  /** Number of services */
  countServices: number;
  /** Number of certificates of the services */
  countCerts: number;
  /** Number of certificates that were not in the certificate cache */
  countAddedCerts: number;
  /** Number of certificates of the trusted list that are trusted at this time */
  countTrustedCerts: number;
  /**
   * Number of certificates the library did not parse (for example, x.509 version 1); their services are not taken into
   * account
   */
  countSkippedCerts: number;
  /** The list is saved in the directory of trusted lists */
  stored: boolean;
  /** Remarks on the certificate that signs the list (ETSI TS 119 612, 5.7.1) and on the list itself */
  warnings?: string[];
}

/** An accepted trusted list (LIST_TRUST_LISTS) */
export interface AcceptedTrustList {
  /** Identifier of the list */
  listId: string;
  /** Type of the list */
  type?: string;
  /** Scheme territory */
  territory?: string;
  /** The name of the scheme: in English if the list has it, else the first one */
  schemeName?: string;
  /** Name of the scheme operator */
  schemeOperatorName?: string;
  /** Sequence number of the list */
  sequenceNumber: number;
  /** Issue time of the list */
  listIssueDateTime?: Date;
  /** Next update time */
  nextUpdate?: Date;
  /** The next update time of the list is passed: the list is to be obtained again */
  nextUpdatePassed: boolean;
  /** Identifier of the certificate that signs the list */
  signerCertId?: string;
  /** Number of the certificates of the services of the list */
  countCerts: number;
  /** Number of the certificates trusted by the list when it was accepted */
  countTrustedCerts: number;
  /** The list is kept in the directory of trusted lists */
  stored: boolean;
}

/** Signature policy */
export interface SignaturePolicy {
  /** Signature policy identifier */
  sigPolicyId: string;
}

/** A time-stamp */
export interface TimeStampInfo {
  /** Timestamp value */
  genTime: Date;
  /** TSP policy identifier */
  policyId: string;
  /** Hash algorithm identifier */
  hashAlgo: HashAlgo | (string & {});
  /** Hash from the time-stamp */
  hashedMessage: Uint8Array;
  /** Timestamp value status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID" */
  statusDigest: VerifyStatus | (string & {});
  /**
   * Timestamp signature verification status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
   */
  statusSignature: VerifyStatus | (string & {});
  /**
   * Status of the TSA certificate at the time of the time-stamp: "VALID" - the time-stamp is used, "INVALID",
   * "INDETERMINATE" - it is not used. Absent for the validation type STRUCT and for a time-stamp that is not valid
   * itself
   */
  statusCertificate?: VerifyStatus | (string & {});
  /** Identifier of the timestamp signer's certificate */
  signerCertId: string;
}

/** A hash value with its algorithm */
export interface HashInfo {
  /** Hash algorithm identifier */
  hashAlgo?: HashAlgo | (string & {});
  /** Parameters of the hash algorithm (DER) */
  hashAlgoParams?: Uint8Array;
  /** Hash value */
  hashValue?: Uint8Array;
}

/** A reference to a certificate */
export interface CertRefInfo {
  /** Information about the certificate hash */
  certHash?: HashInfo;
  /** Issuer of the certificate */
  issuer?: Record<string, string>;
  /** Certificate serial number */
  serialNumber?: string;
  /** Status of the match between the certificate hash and the certificate */
  status?: VerifyStatus | (string & {});
}

/** Identifier of a CRL */
export interface CrlIdentifier {
  /** Issuer of the CRL */
  crlIssuer?: Record<string, string>;
  /** CRL issue time */
  crlIssuedTime: Date;
  /** CRL number */
  crlNumber?: string;
}

/** A reference to a CRL */
export interface CrlId {
  /** Information about the CRL hash */
  crlHash?: HashInfo;
  /** CRL identifier */
  crlIdentifier?: CrlIdentifier;
}

/** Identifier of an OCSP response */
export interface OcspIdentifier {
  /** Responder: the SHA-1 hash of its key or its name */
  responderId: string | Record<string, string>;
  /** OCSP response creation time */
  producedAt: Date;
}

/** A reference to an OCSP response */
export interface OcspId {
  /** OCSP response identifier */
  ocspIdentifier: OcspIdentifier;
  /** Information about the OCSP response hash */
  ocspHash?: HashInfo;
}

/** References to revocation data */
export interface RevocationRefInfo {
  /** CRL references */
  crlIds?: CrlId[];
  /** References to OCSP responses */
  ocspIds?: OcspId[];
  /** References of another kind */
  otherRev?: AttributeInfo;
}

/** The CRL that tells the status of a certificate of the chain */
export interface ChainCrlInfo {
  /** CRL identifier in the CRL cache */
  crlId: string;
  /** The name of the issuer of the CRL */
  CN: string;
  /** Identifier of the issuer certificate */
  issuerCertId?: string;
  /**
   * CRL electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE",
   * "VALID"
   */
  statusSignature: VerifyStatus | (string & {});
  /** "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED" */
  status: CertStatus | (string & {});
  /**
   * Revocation reason. The following values are possible: "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
   * "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
   * "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
   */
  revocationReason?: string;
  /** Creation time of the current CRL */
  thisUpdate: Date;
  /** Creation time of the next CRL */
  nextUpdate: Date;
  /** Revocation time */
  revocationTime?: Date;
  /** Sequence number of the CRL issue */
  crlNumber?: string;
  /** Number of the full CRL issue */
  deltaCrlIndicator?: string;
}

/** The OCSP response that tells the status of a certificate of the chain */
export interface ChainOcspInfo {
  /** Where the response is from: "SIGNATURE", "CACHE" */
  source: string;
  /**
   * OCSP response status: "UNDEFINED", "SUCCESSFUL", "MALFORMED_REQUEST", "INTERNAL_ERROR", "TRY_LATER",
   * "SIG_REQUIRED", "UNAUTHORIZED"
   */
  responseStatus: string;
  /**
   * OCSP response electronic signature status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID",
   * "VALID"
   */
  statusSignature: VerifyStatus | (string & {});
  /** The certificate that signs the response */
  signerCertId?: string;
  /** The responder is recognized by a trusted list, not by the key of the CA */
  responderByTrustList: boolean;
  /** The responder is not authorized for the CA of the certificate */
  responderNotAuthorized: boolean;
  /** "GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED" */
  status: CertStatus | (string & {});
  /**
   * Revocation reason. The following values are possible: "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
   * "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
   * "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
   */
  revocationReason?: string;
  /** OCSP response creation time */
  producedAt: Date;
  /** Creation time of the current OCSP record */
  thisUpdate: Date;
  /** Creation time of the next OCSP record */
  nextUpdate?: Date;
  /** Revocation time */
  revocationTime?: Date;
}

/** A certificate of the chain and the result of its validation */
export interface CertChainInfo {
  /** Certificate identifier */
  subjectCertId: string;
  /** Name of the certificate owner (commonName) */
  CN: string;
  /** Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT" */
  entity: string;
  /** Source: "UNDEFINED", "SIGNATURE", "STORE" */
  source: string;
  /** Certificate validity period */
  validity: Validity;
  /** The certificate has expired */
  expired: boolean;
  /** The certificate is self-signed */
  selfSigned: boolean;
  /** The certificate is trusted */
  trusted: boolean;
  /** Identifier of the issuer certificate */
  issuerCertId: string;
  /**
   * Certificate electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT
   * KEYUSAGE", "VALID"
   */
  statusSignature: VerifyStatus | (string & {});
  /** Certificate validation status: "UNDEFINED", "NONE", "VALID", "INVALID", "EXPIRED" */
  statusValidation: string;
  /** Status by CRL, if it was used */
  validateByCRL?: ChainCrlInfo;
  /** Status by OCSP, if it was used */
  validateByOCSP?: ChainOcspInfo;
}

/** A certificate that is needed and is not in the cache */
export interface ExpectedCertInfo {
  /** Purpose: "UNDEFINED", "SIGNER", "INTERMEDIATE", "CRL", "OCSP", "TSP", "CA", "ROOT" */
  entity: string;
  /** Issuer of the certificate */
  issuer?: Record<string, string>;
  /** Certificate serial number */
  serialNumber?: string;
  /** The name of the issuer (DER) */
  issuerBytes?: Uint8Array;
  /** Key identifier */
  keyId?: string;
  /** The certificate of an OCSP responder: the name or the key identifier of the responder */
  responderId?: string | Record<string, string>;
}

/** The full CRL a delta CRL is needed for */
export interface CrlFullInfo {
  /** Sequence number of the CRL issue */
  crlNumber: string;
  /** Creation time of the current CRL */
  thisUpdate: Date;
  /** Creation time of the next CRL */
  nextUpdate: Date;
}

/** A CRL that is needed and is not in the cache */
export interface ExpectedCrlInfo {
  /** Issuer key identifier */
  authorityKeyId: string;
  /** Issuer of the CRL */
  issuer?: Record<string, string>;
  /** CRL storage URL */
  url?: string;
  /** Information about the full CRL */
  full?: CrlFullInfo;
}

/** A signature and the result of its validation */
export interface SignatureData {
  /** Identifier of the signer's certificate */
  signerCertId: string;
  /** Signature format */
  signatureFormat: SignatureFormat | (string & {});
  /** Signed data status: "UNDEFINED", "INDETERMINATE", "TOTAL-FAILED", "TOTAL-VALID" */
  status: SignatureStatus | (string & {});
  /** All cryptographic signatures related to the signature format structure are valid */
  validSignatures: boolean;
  /** All hashes related to the signature format structure are valid */
  validDigests: boolean;
  /** Best signature time */
  bestSignatureTime: Date;
  /** Signature algorithm identifier */
  signAlgo: SignAlgo | (string & {});
  /** Data hash algorithm identifier */
  digestAlgo: HashAlgo | (string & {});
  /**
   * Electronic signature status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID WITHOUT KEYUSAGE", "VALID"
   */
  statusSignature: VerifyStatus | (string & {});
  /** Data digest status: "UNDEFINED", "INDETERMINATE", "FAILED", "INVALID", "VALID" */
  statusMessageDigest: VerifyStatus | (string & {});
  /** Local signing time */
  signingTime?: Date;
  /** Signature policy */
  signaturePolicy?: SignaturePolicy;
  /**
   * Status of the signer certificate identification (optional): "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED",
   * "INVALID", "VALID"
   */
  statusEssCert: VerifyStatus | (string & {});
  /** Content timestamp (of several valid ones - the latest) */
  contentTS?: TimeStampInfo;
  /** All the content time-stamps, if there is more than one */
  contentTimeStamps?: TimeStampInfo[];
  /** Signature timestamp (of several valid ones - the earliest) */
  signatureTS?: TimeStampInfo;
  /** All the signature time-stamps, if there is more than one */
  signatureTimeStamps?: TimeStampInfo[];
  /** Archive timestamp (the first) */
  archiveTS?: TimeStampInfo;
  /** All the archive time-stamps, if there is more than one; archiveTS is the first */
  archiveTimeStamps?: TimeStampInfo[];
  /**
   * Status of the references to all certificates in the certificateRefs attribute (present in the signature formats
   * "CAdES-C", "CAdES-XL" and "CAdES-A"): "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
   */
  statusCertificateRefs?: VerifyStatus | (string & {});
  /** References to all certificates in the certificateRefs attribute */
  certificateRefs?: CertRefInfo[];
  /**
   * Identifiers of certificates present in the certValues attribute (present in the signature formats "CAdES-XL" and
   * "CAdES-A")
   */
  certValues?: string[];
  /**
   * References to all revocation elements in the revocationRefs attribute (present in the signature formats "CAdES-C",
   * "CAdES-XL" and "CAdES-A")
   */
  revocationRefs?: RevocationRefInfo[];
  /** Attributes stored in the signedAttributes field */
  signedAttributes?: AttributeInfo[];
  /** Attributes stored in the unsignedAttributes field */
  unsignedAttributes?: AttributeInfo[];
  /** XAdES: what is signed */
  references?: XadesReference[];
  /** Certificate chain validation results */
  certificateChain?: CertChainInfo[];
  /** Information about a certificate required for signature validation */
  expectedCerts?: ExpectedCertInfo[];
  /** Information about a CRL file required for signature validation */
  expectedCrls?: ExpectedCrlInfo[];
  /** Warnings about the verification result */
  warnings?: string[];
  /** The report on this signature is not complete: the error */
  reportError?: string;
}

/** What an XAdES signature signs (VERIFY): the document, an element of it or external data */
export interface XadesReference {
  /** URI of the reference */
  uri?: string;
  /**
   * What the reference names: "DOCUMENT", "ELEMENT" or "EXTERNAL"; "NONE" - the transforms leave nothing of the
   * document, it is not signed
   */
  scope: string;
  /** The name of the signed element (ELEMENT) */
  element?: string;
  /** Type of the reference (URI) */
  type?: string;
  /** MIME type (DataObjectFormat) */
  mimeType?: string;
  /** Description (DataObjectFormat) */
  description?: string;
  /** Hash algorithm */
  digestAlgo: HashAlgo | (string & {});
  /** Hash from the signature */
  digestValue?: Uint8Array;
  /** Status of the hash of the data */
  status: VerifyStatus | (string & {});
  /** The data are named by a signed ds:Manifest, not by the signature itself */
  inManifest?: boolean;
  /** The signed octets, after the transforms (not for external data) */
  bytes?: Uint8Array;
  /** Instead of bytes: the index of the item of references (the first one is 0) that has the same data */
  sameDataAs?: number;
}

/** Signed content */
export interface ContentInfo {
  /** Content type (OID) */
  type: string;
  /** Content; absent if the signature has none or it is not asked for */
  bytes?: Uint8Array;
}

/**
 * Result of the validation. STRUCT, CHAIN and FULL: signatureInfos; FULL-ETSI: signatureValidationReports and
 * signatureValidationObjects; a RAW signature: statusSignature
 */
export interface ValidationResult {
  /** Signed content, if it is in the signature */
  content?: ContentInfo;
  /** Identifiers of certificates present in the signed data */
  certIds?: string[];
  /** Information for each signature */
  signatureInfos?: SignatureData[];
  /** FULL-ETSI: a report on each signature */
  signatureValidationReports?: SignatureValidationReport[];
  /** FULL-ETSI: certificates, revocation data and time-stamps the reports refer to */
  signatureValidationObjects?: ValidationObject[];
  /** A RAW signature: its status */
  statusSignature?: VerifyStatus | (string & {});
}

/** A digest */
export interface DigestAlgAndValue {
  /** Hash algorithm identifier */
  digestMethod: string;
  /** Hash value */
  digestValue?: Uint8Array;
}

/** Identifier of a signature (ETSI TS 119 102-2) */
export interface SignatureIdentifier {
  /** The hash of the signed attributes */
  digestAlgAndValue?: DigestAlgAndValue;
  /** The signature value */
  signatureValue?: Uint8Array;
  /** Only the hash of the data to be signed was processed (always false) */
  hashOnly: boolean;
  /** The hash of the signed data was given instead of the data */
  docHashOnly: boolean;
}

/** Certificate chain: identifiers of the validation objects */
export interface CertificateChainRefs {
  /** The certificate of the signer */
  signingCertificate: string;
  /** The certificates of the CAs */
  intermediateCertificates?: string[];
  /** The trust anchor */
  trustAnchor?: string;
}

/** Revocation of a certificate */
export interface RevocationStatusInformation {
  /** The revoked certificate */
  validationObjectId: string;
  /** Revocation time */
  revocationTime: Date;
  /**
   * Revocation reason. Possible values: "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE",
   * "AFFILIATION_CHANGED", "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "REMOVE_FROM_CRL",
   * "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
   */
  revocationReason?: string;
}

/** A cryptographic algorithm that is not reliable any more (ETSI TS 119 102-2, 4.3.12.7) */
export interface CryptoInformation {
  /** The certificate the algorithm is of; absent - the signature itself */
  validationObjectId?: string;
  /** URI of the algorithm (ETSI TS 119 312) */
  algorithm: string;
  /** Size of the key, bits */
  keySize?: number;
  /** The algorithm is reliable: false */
  secureAlgorithm: boolean;
  /** The algorithm was considered reliable up to this time */
  notAfter: Date;
}

/** A value with its type */
export interface TypedData {
  /** Type */
  type: string;
  /** Value */
  value: string;
}

/** Additional data of the report */
export interface AdditionalValidationReportData {
  /** The values */
  reportData?: TypedData[];
}

/** Either the certificate chain (TrustAnchor, CertificateChain) or the data of one reason of the status */
export interface ValidationReportData {
  /** Identifier of the trusted root certificate */
  trustAnchor?: string;
  /** Chain of the signing certificate */
  certificateChain?: CertificateChainRefs;
  /** Identifier of the certificate the reason is about */
  relatedValidationObject?: string;
  /** The revocation that is the reason */
  revocationStatusInformation?: RevocationStatusInformation;
  /** The algorithm that is the reason */
  cryptoInformation?: CryptoInformation;
  /** Other values: "mainIndication", "subIndication", "info" */
  additionalValidationReportData?: AdditionalValidationReportData;
}

/** Indication and sub-indications (ETSI EN 319 102-1, 5.1.3) */
export interface ValidationStatus {
  /**
   * A signature: "TOTAL-PASSED", "TOTAL-FAILED", "INDETERMINATE"; a constraint or a validation object: "PASSED",
   * "FAILED", "INDETERMINATE"
   */
  mainIndication: string;
  /**
   * The reasons of a status that is not a success (ETSI EN 319 102-1, table 6): "FORMAT_FAILURE", "HASH_FAILURE",
   * "SIG_CRYPTO_FAILURE", "REVOKED", "EXPIRED", "NOT_YET_VALID", "CHAIN_CONSTRAINTS_FAILURE",
   * "CERTIFICATE_CHAIN_GENERAL_FAILURE", "NO_SIGNING_CERTIFICATE_FOUND", "NO_CERTIFICATE_CHAIN_FOUND",
   * "NO_CERTIFICATE_CHAIN_FOUND_NO_POE", "REVOKED_NO_POE", "REVOKED_CA_NO_POE", "OUT_OF_BOUNDS_NO_POE",
   * "REVOCATION_OUT_OF_BOUNDS_NO_POE", "TRY_LATER", "TIMESTAMP_ORDER_FAILURE", "SIG_CONSTRAINTS_FAILURE",
   * "CRYPTO_CONSTRAINTS_FAILURE", "CRYPTO_CONSTRAINTS_FAILURE_NO_POE", "SIGNED_DATA_NOT_FOUND", "CUSTOM"
   */
  subIndications?: string[];
  /** The data of the status */
  associatedValidationReportData?: ValidationReportData[];
}

/** The validation process */
export interface SignatureValidationProcess {
  /** "Basic", "LTVM" or "LTA" (ETSI EN 319 102-1, 5.3, 5.5, 5.6) */
  signatureValidationProcessId: string;
}

/** A proof of existence */
export interface ProofOfExistence {
  /** The object existed at this time */
  poeTime: Date;
  /** How it is proven (URI of ETSI TS 119 102-2) */
  typeOfProof?: string;
  /** The identifier of the time-stamp that proves the time */
  poeObject?: string;
}

/** Validation time and best signature time */
export interface ValidationTimeInfo {
  /** The validation time */
  validationTime: Date;
  /** Best signature time */
  bestSignatureTime?: ProofOfExistence;
}

/** The signed document */
export interface SignersDocument {
  /** Hash of the signed attributes */
  digestAlgAndValue?: DigestAlgAndValue;
}

/** The signer */
export interface SignerInformation {
  /** The certificate of the signer */
  signerCertificate: string;
  /** Name of the signer */
  signer?: string;
  /** true: the subject name of the certificate has the pseudonym attribute */
  pseudonym?: boolean;
}

/**
 * The quality of a signature that passed, by a trusted list; without a list (Basis "certificate") the statements of the
 * signing certificate are not confirmed
 */
export interface SignatureQuality {
  /** "QESig", "AdESig-QC", "AdESig-QC-old", "AdESig" or the same with "Seal" */
  signatureQualityInformation?: string[];
  /** "trustedList" or "certificate" */
  basis?: string;
  /** For the basis "trustedList": the list confirms what the certificate states */
  confirmedByTrustedList?: boolean;
  /**
   * Why the list does not confirm it: "NO_QUALIFIED_SERVICE", "SERVICE_WITHDRAWN", "LIST_OF_ANOTHER_COUNTRY",
   * "ANOTHER_PROVIDER", "SEVERAL_PROVIDERS", "LEGISLATION_OF_ANOTHER_COUNTRY", "SERVICE_NOT_UNDERSTOOD",
   * "CERTIFICATE_NOT_QUALIFIED", "QUALIFICATION_NOT_DETERMINED"
   */
  notConfirmedReason?: string;
  /** The time the reason is about: the best signature time or the time the certificate was issued at */
  notConfirmedTime?: Date;
  /** Remarks on the trusted lists of the CAs of the chain: "LIST_NEXT_UPDATE_PASSED", "LIST_VERSION_NOT_KNOWN" */
  warnings?: string[];
  /** The service of the trusted list (listId, type, tspName, serviceName) */
  trustService?: TrustService;
  /**
   * What the trusted list says about this certificate (ETSI TS 119 612, 5.5.9.2.3): "NotQualified", "QCWithQSCD",
   * "QCNoQSCD"...
   */
  qualifiers?: string[];
  /** Identifiers of the statements of the qcStatements extension of the signing certificate */
  qcStatements?: string[];
}

/** The policy the signature is validated by */
export interface SignatureValidationPolicy {
  /** Name of the policy */
  policyName: string;
  /** The policy of the library it is based on */
  basedOn?: string;
}

/** Whether a constraint is applied */
export interface ConstraintStatus {
  /** "applied" or "disabled" */
  status: string;
}

/** A constraint of the policy and the result of its check */
export interface ValidationConstraint {
  /** Identifier of the constraint (see the table below) */
  validationConstraintIdentifier: string;
  /** The value the policy gives to the constraint: "type" ("value"), "value" (String) */
  validationConstraintParameter?: TypedData;
  /** The "status" field: "applied" or "disabled" (not applied) */
  constraintStatus?: ConstraintStatus;
  /** "fail" - the result defines the status of the signature; "warning" - the result is a remark */
  level?: string;
  /** The result of the constraint */
  validationStatus?: ValidationStatus;
}

/** The policy and its constraints */
export interface ValidationConstraintsEvaluationReport {
  /**
   * The validation policy: "policyName" (String) - "UkraineDefault", "EtsiStrict" or "custom"; "basedOn" (String) - for
   * "custom"
   */
  signatureValidationPolicy?: SignatureValidationPolicy;
  /** The result of every constraint */
  validationConstraints?: ValidationConstraint[];
}

/** The past validation of a signature or a time-stamp (ETSI EN 319 102-1, 5.6.2.4) */
export interface PastValidationItem {
  /** Identifier of the time-stamp; absent for the signature */
  id?: string;
  /** "PASSED" or "NO_POE" */
  status: string;
  /** Why it did not pass */
  reason?: string;
  /** Why the control time is not the current time */
  controlTimeReason?: string;
  /** Control time */
  controlTime?: Date;
  /** Proof of existence of the object */
  poe?: ProofOfExistence;
}

/** Past validation (ETSI EN 319 102-1, 5.6) */
export interface PastValidation {
  /** The signature */
  signature: PastValidationItem;
  /** Time-stamps */
  timeStamps?: PastValidationItem[];
}

/** Report on one signature (ETSI TS 119 102-2) */
export interface SignatureValidationReport {
  /** Index of the signer (the first one is 0) */
  signerInfoIndex: number;
  /** The report on this signature is not complete: the error */
  reportError?: string;
  /** Identification of the signature */
  signatureIdentifier?: SignatureIdentifier;
  /** Indication for the signature */
  signatureValidationStatus: ValidationStatus;
  /** Validation process */
  signatureValidationProcess?: SignatureValidationProcess;
  /** The validation time and the best signature time */
  validationTimeInfo?: ValidationTimeInfo;
  /** Past validation, if it was needed */
  pastValidation?: PastValidation;
  /** Hash of the signed document */
  signersDocument?: SignersDocument;
  /** The signer */
  signerInformation?: SignerInformation;
  /** Quality of the signature */
  signatureQuality?: SignatureQuality;
  /** The validation policy and the result of every constraint */
  validationConstraintsEvaluationReport?: ValidationConstraintsEvaluationReport;
  /** Signature format */
  signatureFormat: SignatureFormat | (string & {});
  /** Signature algorithm identifier */
  signAlgo: SignAlgo | (string & {});
  /** Local signing time */
  signingTime?: Date;
  /** Time-stamps of the signature: identifiers in signatureValidationObjects */
  timeStamps?: string[];
  /** The certificates used, with the data on their status */
  certificates?: CertChainInfo[];
  /** The certificates missing for the validation */
  expectedCerts?: ExpectedCertInfo[];
  /** The CRLs missing for the validation */
  expectedCrls?: ExpectedCrlInfo[];
  /** XAdES: what is signed */
  references?: XadesReference[];
  /** Warnings about the verification result, the same as of the other validation types */
  warnings?: string[];
  /** Signed attributes */
  signedAttributes?: AttributeInfo[];
  /** Unsigned attributes */
  unsignedAttributes?: AttributeInfo[];
}

/** An object used in the validation: a certificate or a time-stamp (with the report of its own validation) */
export interface ValidationObject {
  /**
   * Identifier of the object in the report: for a certificate - its identifier in the cache (Base64), for a time-stamp
   * - "TS-&lt;signer index&gt;-&lt;type&gt;[-&lt;number&gt;]"
   */
  id: string;
  /** "certificate" or "timestamp" */
  objectType: string;
  /** Name of the certificate owner (commonName) */
  CN?: string;
  /** Certificate validity period */
  validity?: Validity;
  /** The certificate is self-signed */
  selfSigned?: boolean;
  /** The certificate is trusted */
  trusted?: boolean;
  /** Identifier of the issuer certificate */
  issuerCertId?: string;
  /**
   * Why the status of the signer of revocation data was not looked for: "ocspNoCheck", "noRevocationAvailable" or
   * "trustedList"; null - it was
   */
  revocationNotChecked?: string;
  /** "CONTENT", "SIGNATURE", "ARCHIVE" or "ARCHIVE-V2" */
  timeStampType?: string;
  /**
   * For a time-stamp whose service a trusted list names by the certificate of the service or of a CA of its chain:
   * "QTSA" or "TSA"
   */
  timeStampQualification?: string;
  /** For a time-stamp: "poeTime" (Time) - the time of the time-stamp */
  poeProvisioning?: ProofOfExistence;
  /** A time-stamp: its indication */
  validationReport?: ValidationObjectReport;
  /** Timestamp value */
  genTime?: Date;
  /** TSP policy identifier */
  policyId?: string;
  /** Hash algorithm identifier */
  hashAlgo?: HashAlgo | (string & {});
  /** The hash of the data that is time-stamped */
  hashedMessage?: Uint8Array;
  /** Timestamp value status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID" */
  statusDigest?: VerifyStatus | (string & {});
  /**
   * Timestamp signature verification status: "UNDEFINED", "NOT PRESENT", "INDETERMINATE", "FAILED", "INVALID", "VALID"
   */
  statusSignature?: VerifyStatus | (string & {});
  /**
   * Status of the TSA certificate at the time of the time-stamp: "VALID" - the time-stamp is used, "INVALID",
   * "INDETERMINATE" - it is not used. Absent for the validation type STRUCT and for a time-stamp that is not valid
   * itself
   */
  statusCertificate?: VerifyStatus | (string & {});
  /** Identifier of the timestamp signer's certificate */
  signerCertId?: string;
}

/** Report on a validation object */
export interface ValidationObjectReport {
  /** Indication for the object */
  signatureValidationStatus?: ValidationStatus;
}

/** Version of the library */
export interface VersionInfo {
  /** Library name */
  name: string;
  /** Library version number */
  version: string;
  /** The version of the cryptographic part of the library */
  uapkicVersion: string;
  /** Version number of the uapkif part */
  uapkifVersion: string;
}

/** Validity period of a certificate */
export interface Validity {
  /** Date from which the certificate becomes valid */
  notBefore: Date;
  /** Date from which the certificate ceases to be valid */
  notAfter: Date;
}

/** Public key */
export interface SubjectPublicKeyInfo {
  /** DER-encoded subjectPublicKeyInfo field */
  bytes: Uint8Array;
  /** Public key algorithm identifier */
  algorithm: string;
  /** Public key algorithm parameters */
  parameters?: Uint8Array;
  /** Public key value */
  publicKey: Uint8Array;
}

/** A signature with its algorithm */
export interface SignatureInfo {
  /** Signature algorithm identifier */
  algorithm: string;
  /** Signature algorithm parameters */
  parameters?: Uint8Array;
  /** Signature value */
  signature: Uint8Array;
}

/**
 * The result of AUGMENT_CMS and AUGMENT_XADES: the augmented signature (null if not augmented) and the result of the
 * validation of the augmented signatures (for the formats B-LT and B-LTA)
 */
export interface AugmentResult {
  /** The augmented signature */
  bytes?: Uint8Array;
  /** Validation of the augmented signatures */
  signatureInfos?: SignatureData[];
  /** Signature timestamp value */
  signatureTimeStamp?: Date;
  /** Archive timestamp value */
  archiveTimeStamp?: Date;
  /** Remarks, e.g. the CRL of an OCSP responder not embedded (size limit) */
  warnings?: string[];
  /** 0, or the error when the signature is not augmented and signatureInfos tell why */
  errorCode?: number;
}

/** OCSP parameters */
export interface OcspParams {
  /** Length of the nonce: 0 (no nonce) or 8..64 */
  nonceLen?: number;
  /** Seconds a response without nextUpdate is taken from the cache (default 1800) */
  cacheTime?: number;
  /** Maximum freshness (seconds) of a response without nextUpdate for VERIFY (default 7200) */
  maxFreshness?: number;
  /** The largest CRL (bytes) of an OCSP responder embedded into CAdES-B-LT/B-LTA (default 10240) */
  responderCrlEmbedMaxSize?: number;
}

/** TSP parameters */
export interface TspParams {
  /** Addresses of the time-stamping services */
  url?: string[];
  /** Ask for the certificate of the service in the time-stamp; false by default */
  certReq?: boolean;
  /** Use these addresses, not the address from the certificate of the signer */
  forced?: boolean;
  /** Length of the nonce: 0 (no nonce) or 4..32 */
  nonceLen?: number;
  /** Policy of the time-stamping service (OID) */
  policyId?: string;
}

/** Proxy server */
export interface ProxyParams {
  /** URL of the PROXY service. If the value is absent or is an empty string, the PROXY service is not used */
  url?: string;
  /** Authentication parameters for the PROXY service */
  credentials?: string;
}

/** Certificate cache */
export interface CertCacheParams {
  /** Directory of the cache; without it the cache is only in memory */
  path?: string;
  /** Trusted certificates */
  trustedCerts?: Uint8Array[];
}

/** CRL cache */
export interface CrlCacheParams {
  /** Directory of the cache; without it the cache is only in memory */
  path?: string;
  /** Use delta CRLs; true by default */
  useDeltaCrl?: boolean;
}

/** Trusted lists */
export interface TrustListCacheParams {
  /** Directory of the accepted trusted lists */
  path?: string;
  /** Certificates that sign trusted lists: a list is accepted only if it is signed by one of them */
  trustListSignerCerts?: Uint8Array[];
  /**
   * Addresses (http:// or https://) the library itself downloads trusted lists from and keeps them up to date; they
   * need trustListSignerCerts
   */
  trustListUrls?: string[];
}

/** How a new PKCS #12 file is encrypted: all the fields or none */
export interface PfxParams {
  /** Encryption of the keys; AES256_CBC by default */
  bagCipher: CipherAlgo | (string & {});
  /** Function of PBKDF2 (OID); HMAC-SHA-512 by default */
  bagKdf: string;
  /** Hash of the MAC; SHA512 by default */
  macAlgo: HashAlgo | (string & {});
  /** Number of iterations; 10000 by default */
  iterations: number;
}

/** A PKCS #11 library */
export interface Pkcs11Module {
  /** File name of the library or the full path */
  name: string;
  /** Certificate requests have the key purpose of a key in a device */
  ekuDevice?: boolean;
  /** Certificate requests have the attestation of the key */
  pka?: boolean;
}

/** Parameters of a storage provider */
export interface CmProviderConfig {
  /** PKCS12: how new files are encrypted */
  createPfx?: PfxParams;
  /** PKCS11: the libraries */
  modules?: Pkcs11Module[];
  /** PKCS11: add the extension subjectKeyIdentifier to the certificate requests of a token */
  subjectKeyId?: boolean;
}

/** A storage provider */
export interface CmProviderParams {
  /** "cm-pkcs12" (files) or "cm-pkcs11" (devices), both built in, or the name of a library of a provider */
  lib: string;
  /** Parameters of the provider */
  config?: CmProviderConfig;
}

/** Storage providers */
export interface CmProvidersParams {
  /** Directory of the libraries of providers that are not built in */
  dir?: string;
  /** The providers */
  allowedProviders?: CmProviderParams[];
}

/** Additional parameters of a storage */
export interface OpenParams {
  /** PKCS12, mode CREATE: how the file is encrypted */
  createPfx?: PfxParams;
  /** PKCS12: content of the file for the storage "file://memory" (mode RO) */
  bytes?: Uint8Array;
  /** Type of the device; depends on the provider */
  deviceType?: string;
}

/** Purpose of a key */
export interface KeyFlags {
  /** The key is for key agreement and decryption; false by default */
  keyAgreement?: boolean;
}

/** Public key: bytes or algorithm, parameters and publicKey */
export interface CsrPublicKey {
  /** SubjectPublicKeyInfo (DER) */
  bytes?: Uint8Array;
  /** Algorithm (OID) */
  algorithm?: string;
  /** Parameters (DER) */
  parameters?: Uint8Array;
  /** The key */
  publicKey?: Uint8Array;
}

/** What a key signs */
export interface TwoPassTbs {
  /** Data to be signed: signed attributes or CertificationRequestInfo */
  bytes: Uint8Array;
  /** Their hash */
  digestBytes?: Uint8Array;
  /** CMS: content type (OID) */
  contentType?: string;
  /** CMS: signing time */
  signingTime?: Date;
}

/** What a key signs in XAdES */
export interface XadesTbs {
  /** The document with the signature that has no value yet */
  bytes: Uint8Array;
  /** Value of the attribute Id of the signature */
  signatureId: string;
  /** Data to be signed: canonical ds:SignedInfo */
  signedInfo: Uint8Array;
  /** Their hash */
  digestBytes: Uint8Array;
  /** Algorithm of this hash */
  digestAlgo: HashAlgo | (string & {});
  /** Signing time */
  signingTime: Date;
  /** Content time-stamp */
  contentTimeStamp?: Date;
}

/** A document of an XAdES signature */
export interface XadesData {
  /** The data */
  bytes?: Uint8Array;
  /** The data: a file */
  file?: string;
  /** The data: an address in the memory of the process, with size */
  ptr?: Uint8Array;
  /** The data: number of bytes at ptr */
  size?: number;
  /** URI of the document in the signature */
  uri?: string;
  /** MIME type */
  mimeType?: string;
  /** bytes is the hash of the document; false by default */
  isDigest?: boolean;
  /** Verification: hash algorithm of bytes with isDigest; by default it is told by the length of the hash */
  digestAlgo?: HashAlgo | (string & {});
}

/** Signature policy */
export interface SignaturePolicyParams {
  /** Identifier of the policy (OID) */
  sigPolicyId: string;
  /** XAdES: hash algorithm of the policy document */
  digestAlgo?: HashAlgo | (string & {});
  /** XAdES: hash of the policy document */
  digestValue?: Uint8Array;
}

/** Parameters of signing */
export interface SignParams {
  /** Format */
  signatureFormat: SignatureFormat | (string & {});
  /** Signature algorithm; by the key by default */
  signAlgo?: SignAlgo | (string & {});
  /** Hash algorithm of the content; by the signature algorithm by default */
  digestAlgo?: HashAlgo | (string & {});
  /** CMS, CAdES: the content is not in the signature; true by default */
  detachedData?: boolean;
  /** CMS, CAdES: add the certificate of the signer; false by default */
  includeCert?: boolean;
  /** CMS, CAdES: add the time of the computer; false by default */
  includeTime?: boolean;
  /** Add a content time-stamp; false by default */
  includeContentTS?: boolean;
  /** Signature policy */
  signaturePolicy?: SignaturePolicyParams;
  /** XAdES: place of the signature; ENVELOPED by default */
  packaging?: XadesPackaging | (string & {});
  /**
   * XAdES, ENVELOPED: exclude the signature by the enveloped-signature transform, not by XPath Filter 2.0; false by
   * default
   */
  envelopedSignatureTransform?: boolean;
}

/** Data to be signed */
export interface DataToSign {
  /** Identifier of the data, returned with the signature */
  id?: string;
  /** The data */
  bytes?: Uint8Array;
  /** The data: a file */
  file?: string;
  /** The data: an address in the memory of the process, with size */
  ptr?: Uint8Array;
  /** The data: number of bytes at ptr */
  size?: number;
  /** CMS, CAdES: content type (OID); data by default */
  type?: string;
  /** bytes is the hash of the data; false by default */
  isDigest?: boolean;
  /** CMS, CAdES: signed attributes */
  signedAttributes?: AttributeInfo[];
  /** CMS, CAdES: unsigned attributes */
  unsignedAttributes?: AttributeInfo[];
  /** XAdES: URI of the data in the signature */
  uri?: string;
  /** XAdES: MIME type of the data */
  mimeType?: string;
  /** XAdES: several documents under one signature, in place of the data above */
  references?: XadesData[];
}

/** Options of signing */
export interface SignOptions {
  /** Do not check the certificate of the signer; false by default */
  ignoreCertStatus?: boolean;
  /** The chain of the signer has to end with a trusted certificate; false by default */
  checkTrustedRoot?: boolean;
  /**
   * Freshness of the data on the status of the certificates for the time of the signature time-stamp obtained in the
   * call, seconds, 0-86400 (SIGN and the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS); not checked by default
   */
  revocationFreshness?: number;
}

/** What is added */
export interface ModifyCmsAdd {
  /** CMS signature or SignerInfo */
  bytes?: Uint8Array;
  /** Bytes is SignerInfo */
  isSignerInfo?: boolean;
  /** Place of the signature */
  signIndex?: number;
  /** Content */
  content?: Uint8Array;
  /** Certificates */
  certificates?: Uint8Array[];
  /** CRLs */
  crls?: Uint8Array[];
}

/** What is removed */
export interface ModifyCmsRemove {
  /** Content */
  content?: boolean;
  /** Signature with this index */
  signIndex?: number;
  /** All certificates */
  certificates?: boolean;
  /** All CRLs */
  crls?: boolean;
}

/** What is returned */
export interface ModifyCmsOptions {
  /** Content */
  returnContent?: boolean;
  /** Certificates */
  returnCerts?: boolean;
  /** CRLs */
  returnCrls?: boolean;
  /** SignerInfo of each signature */
  returnEncodedSignerInfo?: boolean;
}

/** A signature and, if it is detached, the data */
export interface SignedData {
  /** The signature: CMS, an XML document or a RAW signature */
  bytes: Uint8Array;
  /** The data */
  content?: Uint8Array;
  /** The data: a file */
  file?: string;
  /** The data: an address in the memory of the process, with size */
  ptr?: Uint8Array;
  /** The data: number of bytes at ptr */
  size?: number;
  /** content is the hash of the data; false by default */
  isDigest?: boolean;
  /** Hash algorithm of the content with isDigest; by default it is told by the length of the hash */
  digestAlgo?: HashAlgo | (string & {});
  /** XAdES: the documents */
  references?: XadesData[];
}

/** A RAW signature */
export interface RawSignParams {
  /** RAW */
  signatureFormat?: SignatureFormat | (string & {});
  /** Signature algorithm */
  signAlgo: SignAlgo | (string & {});
  /** RSASSA-PSS: hash algorithm */
  digestAlgo?: HashAlgo | (string & {});
}

/** Public key of the signer: one of the fields */
export interface SignerPublicKey {
  /** Certificate */
  certificate?: Uint8Array;
  /** Certificate in the cache */
  certId?: string;
  /** SubjectPublicKeyInfo (DER) */
  spki?: Uint8Array;
}

/** Options of the validation */
export interface VerifyOptions {
  /** STRUCT by default */
  validationType?: ValidationType | (string & {});
  /** FULL-ETSI: the policy */
  validationPolicy?: ValidationPolicy;
  /** Validate only the signature with this index; all by default */
  verifySignerInfoIndex?: number;
  /** FULL-ETSI: the application attests that the signature with all its objects existed at this time */
  proofOfExistenceTime?: Date;
  /** Use only CRLs */
  onlyCrl?: boolean;
  /** A certificate with an unknown critical extension is unusable; false by default */
  checkCriticalExtensions?: boolean;
  /** The CAs remove expired certificates from the revocation data; false by default */
  caRemovesExpiredCerts?: boolean;
}

/** Validation policy of FULL-ETSI: a policy of the library with changes */
export interface ValidationPolicy {
  /** "UkraineDefault" (default) or "EtsiStrict" */
  basedOn?: ValidationPolicyName | (string & {});
  /** Freshness of the data on the status of a certificate, seconds, 0-86400 */
  revocationFreshness?: number;
  /** "allowAdditional" or "strict": key purposes of a time-stamping certificate besides id-kp-timeStamping */
  tsaExtendedKeyUsage?: string;
  /**
   * "timeStampTime" (RFC 3161, section 4) or "proofOfExistence" (ETSI EN 319 102-1): the time a TSA must be trusted at
   */
  tsaTrust?: string;
  /** "bestSignatureTime" or "proofOfExistence": the past validation of ETSI EN 319 102-1, 5.6 */
  pastValidation?: string;
  /** "shell" or "chain": the model of the certification path in the past validation */
  certificatePathModel?: string;
  /**
   * Time-stamp delay, minutes: the claimed signing time plus the delay must be after the time of the signature
   * time-stamp; 0 - not specified
   */
  timeStampDelay?: number;
  /** "off", "warning" or "fail": the constraints on cryptographic algorithms */
  cryptographicConstraints?: string;
  /** Changes to the constraints of the library */
  cryptographicAlgorithms?: CryptoAlgorithm[];
  /** "digitalSignatureOrNonRepudiation" or "nonRepudiation" */
  signerKeyUsage?: string;
  /** The CAs remove the expired certificates from the revocation data */
  caRemovesExpiredCerts?: boolean;
  /** A certificate with an unknown critical extension is unusable; false - a remark */
  checkCriticalExtensions?: boolean;
}

/** A cryptographic constraint */
export interface CryptoAlgorithm {
  /** Name of a hash or key algorithm, e.g. "SHA1", "RSA" */
  algorithm: string;
  /** The constraint is for shorter keys (bits); absent for a key algorithm - for all its keys */
  keySizeBelow?: number;
  /** Date YYYY-MM-DD; an empty string - no limit */
  reliableUntil: string;
}

/** Options of the augmentation */
export interface AugmentOptions {
  /** Freshness of the revocation data, seconds, 0-86400; by default the data of the caches is used as it is */
  revocationFreshness?: number;
  /** Use only CRLs */
  onlyCrl?: boolean;
  /** As in VERIFY */
  checkCriticalExtensions?: boolean;
  /** As in VERIFY */
  caRemovesExpiredCerts?: boolean;
}

/** Data to be encrypted */
export interface ContentToEncrypt {
  /** The data */
  bytes?: Uint8Array;
  /** The data: a file */
  file?: string;
  /** The data: an address in the memory of the process, with size */
  ptr?: Uint8Array;
  /** The data: number of bytes at ptr */
  size?: number;
  /** Content type (OID); data by default */
  type?: string;
  /** Encryption algorithm; by the key of the first recipient by default */
  encryptionAlgo?: CipherAlgo | (string & {});
  /** Its parameters (DER); random by default */
  encryptionAlgoParams?: Uint8Array;
  /** Encryption key; random by default */
  dataEncryptionKey?: Uint8Array;
}

/** A recipient */
export interface EncryptRecipient {
  /** Certificate of the recipient in the cache */
  certId: string;
  /** Key derivation function (OID) */
  kdfAlgo?: string;
  /** Key wrap algorithm (OID) */
  keyWrapAlgo?: string;
  /** RSA: "1.2.840.113549.1.1.7" (OAEP, by default) or "1.2.840.113549.1.1.1" (PKCS #1 v1.5) */
  keyEncryptionAlgo?: string;
  /** RSA OAEP: hash algorithm; SHA256 by default */
  digestAlgo?: HashAlgo | (string & {});
}

/** Where the result is written: a file or memory */
export interface DataOutput {
  /** File; an existing one is replaced */
  file?: string;
  /** Address in the memory of the process */
  ptr?: Uint8Array;
  /** Size of this memory */
  size?: number;
}

/** Options of the decryption */
export interface DecryptOptions {
  /** Only the information about the recipients */
  noDecrypt?: boolean;
  /** Return the encrypted data */
  returnEncryptedContent?: boolean;
  /** Return the encryption key */
  returnEncryptionKey?: boolean;
}

/** A value for ASN1_ENCODE: tag and value or integer */
export interface Asn1Item {
  /** Identifier of the value, returned with the result */
  id?: string;
  /**
   * Type: "BOOLEAN", "INTEGER", "BIT_STRING", "OCTET_STRING", "NULL", "OID", "ENUMERATED", "UTF8_STRING",
   * "PRINTABLE_STRING", "IA5_STRING", "BMP_STRING", "UTC_TIME", "GENERALIZED_TIME", "SEQUENCE", "SET"
   */
  tag: string;
  /** Value: a string, a boolean */
  value?: unknown;
  /** Value of a small integer */
  integer?: number;
}

/** DER for ASN1_DECODE */
export interface Asn1Data {
  /** Identifier, returned with the result */
  id?: string;
  /** DER */
  bytes: Uint8Array;
}

/** A decoded value */
export interface Asn1DecodedItem {
  /** Identifier from the request */
  id?: string;
  /** Type: a name or, for a type without a name, a number */
  tag?: unknown;
  /** Value: a string, a boolean; Base64 for binary data */
  value?: unknown;
  /** Value of a small integer */
  integer?: number;
  /** Value of a binary type */
  bytes?: Uint8Array;
  /** The data are not decoded */
  error?: boolean;
}

/** An encoded value */
export interface Asn1EncodedItem {
  /** Identifier from the request */
  id?: string;
  /** DER */
  bytes?: Uint8Array;
  /** The value is not encoded */
  error?: boolean;
}
