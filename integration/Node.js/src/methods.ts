// The methods of the JSON API of the library
// Generated from integration/api/uapki-api.json by generate.py: do not edit

import type * as t from "./types.ts";

/** Methods that also work on the shared memory of sessions */
export abstract class MemoryMethods {
  /** @internal */
  protected abstract request(method: string, parameters: object, result?: string): Promise<unknown>;

  /** Version of the library (VERSION) */
  version(): Promise<t.VersionInfo> {
    return this.request("VERSION", {}, "VersionInfo") as Promise<t.VersionInfo>;
  }

  /** Self-tests of the cryptographic algorithms (SELF_TEST) */
  selfTest(parameters: {
    /** false - only return the state; true by default */
    run?: boolean;
  } = {}): Promise<t.SelfTestResult> {
    return this.request("SELF_TEST", parameters, "SelfTestResult") as Promise<t.SelfTestResult>;
  }

  /**
   * Initializes the library: caches, services and storage providers. Without parameters - a cache in memory and no
   * storage providers (INIT)
   */
  init(parameters: {
    /** File with all the other parameters */
    configFile?: string;
    /** Storage providers */
    cmProviders?: t.CmProvidersParams;
    /** Certificate cache */
    certCache?: t.CertCacheParams;
    /** CRL cache */
    crlCache?: t.CrlCacheParams;
    /** Trusted lists */
    trustListCache?: t.TrustListCacheParams;
    /** OCSP parameters */
    ocsp?: t.OcspParams;
    /** TSP parameters */
    tsp?: t.TspParams;
    /** Proxy server */
    proxy?: t.ProxyParams;
    /** Do not use the network; false by default */
    offline?: boolean;
    /** VERIFY and AUGMENT_CMS use CRLs only; false by default */
    validationByCrl?: boolean;
    /** Do not run the self-tests: an algorithm is tested before its first use; false by default */
    skipSelfTest?: boolean;
    /** Accuracy (seconds) of a time-stamp that does not give it; 0 by default */
    timeStampOrderTolerance?: number;
    /** Accept an OCSP responder that a trusted list has for the CA */
    trustListOcspResponders?: boolean;
    /** FULL-ETSI: the policy of the validations that do not set one */
    validationPolicy?: t.ValidationPolicy;
  } = {}): Promise<t.InitResponse> {
    return this.request("INIT", parameters, "InitResponse") as Promise<t.InitResponse>;
  }

  /** Frees everything INIT has made (DEINIT) */
  deinit(): Promise<void> {
    return this.request("DEINIT", {}) as Promise<void>;
  }

  /** Adds certificates to the cache or to the storage (ADD_CERT) */
  addCert(parameters: {
    /** Certificates */
    certificates?: Uint8Array[];
    /** A bundle of certificates (CMS) */
    bundle?: Uint8Array;
    /** Write to the directory of the cache; false by default */
    permanent?: boolean;
    /** Add to the opened storage; false by default */
    storage?: boolean;
  } = {}): Promise<t.AddedCert[]> {
    return this.request("ADD_CERT", parameters, "added: AddedCert[]") as Promise<t.AddedCert[]>;
  }

  /**
   * Finds the certificates of a key on the CMP servers of CAs and adds them to the cache. All the servers are asked at
   * once; if none of them answers, the error is CONNECTION_ERROR (SEARCH_CERTS)
   */
  searchCerts(parameters: {
    /** Addresses of the CMP servers */
    urls: string[];
    /** Identifiers of one key, from 1 to 4 (id and keyId2 of a key) */
    keyIds: string[];
    /** Write to the directory of the cache; false by default */
    permanent?: boolean;
  }): Promise<t.SearchCertsResult> {
    return this.request("SEARCH_CERTS", parameters, "SearchCertsResult") as Promise<t.SearchCertsResult>;
  }

  /** Decodes a certificate (CERT_INFO) */
  certInfo(parameters: {
    /** Certificate */
    bytes?: Uint8Array;
    /** Certificate in the cache */
    certId?: string;
  } = {}): Promise<t.Certificate> {
    return this.request("CERT_INFO", parameters, "Certificate") as Promise<t.Certificate>;
  }

  /** Certificate from the cache (GET_CERT) */
  getCert(parameters: {
    /** Certificate in the cache */
    certId: string;
  }): Promise<Uint8Array> {
    return this.request("GET_CERT", parameters, "bytes: bytes") as Promise<Uint8Array>;
  }

  /** Certificates of the cache or of the storage (LIST_CERTS) */
  listCerts(parameters: {
    /** Return information about each certificate; false by default */
    showCertInfos?: boolean;
    /** Certificates of the opened storage; false by default */
    storage?: boolean;
    /** Only certificates of these keys */
    subjectKeyIdentifiers?: string[];
    /** Only certificates of this public key */
    publicKeyBytes?: Uint8Array;
    /** Index of the first certificate; 0 by default */
    offset?: number;
    /** Greatest number of certificates; all by default */
    pageSize?: number;
  } = {}): Promise<t.CertsList> {
    return this.request("LIST_CERTS", parameters, "CertsList") as Promise<t.CertsList>;
  }

  /** Removes a certificate. Without bytes and certId - all the temporary certificates (REMOVE_CERT) */
  removeCert(parameters: {
    /** Certificate */
    bytes?: Uint8Array;
    /** Certificate in the cache */
    certId?: string;
    /** Also from the directory of the cache; false by default */
    permanent?: boolean;
    /** From the opened storage; false by default */
    storage?: boolean;
  } = {}): Promise<void> {
    return this.request("REMOVE_CERT", parameters) as Promise<void>;
  }

  /** Accepts a trusted list (ETSI TS 119 612) (ADD_TRUST_LIST) */
  addTrustList(parameters: {
    /** The list */
    bytes?: Uint8Array;
    /** The list as text */
    text?: string;
  } = {}): Promise<t.TrustListInfo> {
    return this.request("ADD_TRUST_LIST", parameters, "TrustListInfo") as Promise<t.TrustListInfo>;
  }

  /** Accepted trusted lists (LIST_TRUST_LISTS) */
  listTrustLists(): Promise<t.AcceptedTrustList[]> {
    return this.request("LIST_TRUST_LISTS", {}, "trustLists: AcceptedTrustList[]") as Promise<t.AcceptedTrustList[]>;
  }

  /**
   * The addresses of the trusted lists (INIT, trustListCache.trustListUrls) and the last request to each of them
   * (LIST_TRUST_LISTS)
   */
  listTrustListUpdates(): Promise<t.TrustListUpdateInfo[]> {
    return this.request("LIST_TRUST_LISTS/updates", {}, "updates: TrustListUpdateInfo[]") as Promise<t.TrustListUpdateInfo[]>;
  }

  /**
   * Removes an accepted trusted list: its certificates are not trusted by it any more, its file is deleted
   * (REMOVE_TRUST_LIST)
   */
  removeTrustList(parameters: {
    /** Identifier of the list (listId of LIST_TRUST_LISTS) */
    listId: string;
  }): Promise<void> {
    return this.request("REMOVE_TRUST_LIST", parameters) as Promise<void>;
  }

  /** Adds a CRL to the cache (ADD_CRL) */
  addCrl(parameters: {
    /** CRL */
    bytes: Uint8Array;
    /** Write to the directory of the cache; false by default */
    permanent?: boolean;
  }): Promise<t.AddedCrl> {
    return this.request("ADD_CRL", parameters, "AddedCrl") as Promise<t.AddedCrl>;
  }

  /** Decodes a CRL (CRL_INFO) */
  crlInfo(parameters: {
    /** CRL */
    bytes?: Uint8Array;
    /** CRL in the cache */
    crlId?: string;
    /** Return the revoked certificates; true by default */
    showRevokedCerts?: boolean;
  } = {}): Promise<t.CrlInfo> {
    return this.request("CRL_INFO", parameters, "CrlInfo") as Promise<t.CrlInfo>;
  }

  /** CRLs of the cache (LIST_CRLS) */
  listCrls(parameters: {
    /** Return information about each CRL; false by default */
    showCrlInfos?: boolean;
    /** Index of the first CRL; 0 by default */
    offset?: number;
    /** Greatest number of CRLs; all by default */
    pageSize?: number;
  } = {}): Promise<t.CrlsList> {
    return this.request("LIST_CRLS", parameters, "CrlsList") as Promise<t.CrlsList>;
  }

  /** Removes a CRL. Without crlId - all the temporary CRLs (REMOVE_CRL) */
  removeCrl(parameters: {
    /** CRL in the cache */
    crlId?: string;
    /** Also from the directory of the cache; false by default */
    permanent?: boolean;
  } = {}): Promise<void> {
    return this.request("REMOVE_CRL", parameters) as Promise<void>;
  }
}

/** All the methods of the library */
export abstract class SessionMethods extends MemoryMethods {

  /** Storage providers (PROVIDERS) */
  listProviders(): Promise<t.CmProvider[]> {
    return this.request("PROVIDERS", {}, "providers: CmProvider[]") as Promise<t.CmProvider[]>;
  }

  /** Storages of a provider (STORAGES) */
  listStorages(parameters: {
    /** Identifier of the provider, e.g. "PKCS11" */
    provider: string;
  }): Promise<t.KeyStorage[]> {
    return this.request("STORAGES", parameters, "storages: KeyStorage[]") as Promise<t.KeyStorage[]>;
  }

  /** Information about a storage (STORAGE_INFO) */
  storageInfo(parameters: {
    /** Identifier of the provider */
    provider: string;
    /** Identifier of the storage */
    storage: string;
  }): Promise<t.KeyStorage> {
    return this.request("STORAGE_INFO", parameters, "KeyStorage") as Promise<t.KeyStorage>;
  }

  /** Opens a key storage (OPEN) */
  openStorage(parameters: {
    /** "PKCS12" (files) or "PKCS11" (devices) */
    provider: string;
    /** File name, "file://memory" or serial number of the device */
    storage: string;
    /** Password */
    password?: string;
    /** RW by default */
    mode?: t.StorageMode | (string & {});
    /** User; depends on the provider */
    username?: string;
    /** Additional parameters */
    openParams?: t.OpenParams;
  }): Promise<t.KeyStorageInfo> {
    return this.request("OPEN", parameters, "KeyStorageInfo") as Promise<t.KeyStorageInfo>;
  }

  /** Closes the storage (CLOSE) */
  closeStorage(): Promise<void> {
    return this.request("CLOSE", {}) as Promise<void>;
  }

  /** Keys of the storage (KEYS) */
  listKeys(parameters: {
    /** Return the public keys; false by default */
    returnPublicKey?: boolean;
  } = {}): Promise<t.Key[]> {
    return this.request("KEYS", parameters, "keys: Key[]") as Promise<t.Key[]>;
  }

  /** Selects the key for the next operations: by its identifier or by its certificate (SELECT_KEY) */
  selectKey(parameters: {
    /** Key identifier */
    id?: string;
    /** Certificate in the cache */
    certId?: string;
  } = {}): Promise<t.Key> {
    return this.request("SELECT_KEY", parameters, "Key") as Promise<t.Key>;
  }

  /** State of the selected key (KEY_STATE) */
  keyState(): Promise<t.KeyState> {
    return this.request("KEY_STATE", {}, "KeyState") as Promise<t.KeyState>;
  }

  /** Creates a key and selects it (CREATE_KEY) */
  createKey(parameters: {
    /** Key algorithm */
    mechanismId: t.KeyAlgo | (string & {});
    /** Curve or length of an RSA key */
    parameterId?: t.KeyParameter | (string & {});
    /** Label */
    label?: string;
    /** Label of the application */
    application?: string;
    /** PIV slot: "9A", "9C", "9D" or "9E" */
    pivSlot?: string;
    /** Purpose of the key */
    flags?: t.KeyFlags;
  }): Promise<string> {
    return this.request("CREATE_KEY", parameters, "id: hex") as Promise<string>;
  }

  /** Selected key as PKCS #8; with a password it is encrypted (EXPORT_KEY) */
  exportKey(parameters: {
    /** Password */
    password?: string;
    /** Encryption algorithm */
    cipher?: t.CipherAlgo | (string & {});
    /** Function of PBKDF2 (OID) */
    kdf?: string;
    /** Number of iterations; 10000 by default, at least 1000 */
    iterations?: number;
  } = {}): Promise<t.ExportedKey> {
    return this.request("EXPORT_KEY", parameters, "ExportedKey") as Promise<t.ExportedKey>;
  }

  /** Writes a key (PKCS #8) to the storage and selects it (IMPORT_KEY) */
  importKey(parameters: {
    /** PrivateKeyInfo or EncryptedPrivateKeyInfo */
    bytes: Uint8Array;
    /** Password of an encrypted key */
    password?: string;
    /** Label */
    label?: string;
    /** Purpose of the key */
    flags?: t.KeyFlags;
  }): Promise<string> {
    return this.request("IMPORT_KEY", parameters, "id: hex") as Promise<string>;
  }

  /** Deletes a key (DELETE_KEY) */
  deleteKey(parameters: {
    /** Key identifier */
    id: string;
  }): Promise<void> {
    return this.request("DELETE_KEY", parameters) as Promise<void>;
  }

  /** Certificate request signed by the selected key (GET_CSR) */
  getCsr(parameters: {
    /** Signature algorithm; by the key by default */
    signAlgo?: t.SignAlgo | (string & {});
    /** Its parameters (DER) */
    signAlgoParams?: Uint8Array;
    /** Subject (DER of Name) */
    subject?: Uint8Array;
    /** Requested extensions (DER of Extensions) */
    attributes?: Uint8Array;
    /** Do not use the function of the storage provider */
    ignoreProviderGetCsr?: boolean;
  } = {}): Promise<Uint8Array> {
    return this.request("GET_CSR", parameters, "bytes: bytes") as Promise<Uint8Array>;
  }

  /** Certificate request for a key outside the library, first pass: what the key signs (BUILD_CSR_2PASS) */
  buildCsrStep1(parameters: {
    /** Subject (DER of Name) */
    subject?: Uint8Array;
    /** Public key */
    subjectPublicKeyInfo: t.CsrPublicKey;
    /** Requested extensions */
    extensionRequest?: t.ExtensionRequest;
    /** Hash algorithm of digestBytes of the result */
    digestAlgo?: t.HashAlgo | (string & {});
  }): Promise<t.TwoPassTbs> {
    return this.request("BUILD_CSR_2PASS.step1", parameters, "TwoPassTbs") as Promise<t.TwoPassTbs>;
  }

  /** Certificate request for a key outside the library, second pass: the result with the signature (BUILD_CSR_2PASS) */
  buildCsrStep2(parameters: {
    /** What was signed: bytes of the first pass */
    bytes: Uint8Array;
    /** Signature algorithm */
    signAlgo: t.SignAlgo | (string & {});
    /** Its parameters (DER) */
    signAlgoParams?: Uint8Array;
    /** Signature */
    signBytes: Uint8Array;
  }): Promise<Uint8Array> {
    return this.request("BUILD_CSR_2PASS.step2", parameters, "bytes: bytes") as Promise<Uint8Array>;
  }

  /** Verifies a certificate request (VERIFY_CSR) */
  verifyCsr(parameters: {
    /** Certificate request */
    bytes: Uint8Array;
  }): Promise<t.VerifyCsrInfo> {
    return this.request("VERIFY_CSR", parameters, "VerifyCsrInfo") as Promise<t.VerifyCsrInfo>;
  }

  /** Changes the password of the storage (CHANGE_PASSWORD) */
  changePassword(parameters: {
    /** New password */
    newPassword: string;
  }): Promise<void> {
    return this.request("CHANGE_PASSWORD", parameters) as Promise<void>;
  }

  /** Prepares the selected key for use; most storages do not need it (INIT_KEY_USAGE) */
  initKeyUsage(parameters: Record<string, unknown> = {}): Promise<void> {
    return this.request("INIT_KEY_USAGE", parameters) as Promise<void>;
  }

  /** Signs with the selected key (SIGN) */
  sign(parameters: {
    /** Parameters of the signatures */
    signParams: t.SignParams;
    /** Data: a signature is made for each element */
    dataTbs: t.DataToSign[];
    /** Options */
    options?: t.SignOptions;
  }): Promise<t.SignResult> {
    return this.request("SIGN", parameters, "SignResult") as Promise<t.SignResult>;
  }

  /** CMS or CAdES signature by a key outside the library, first pass: what the key signs (BUILD_CMS_2PASS) */
  buildCmsStep1(parameters: {
    /** Hash algorithm */
    digestAlgo?: t.HashAlgo | (string & {});
    /** Its parameters (DER) */
    digestAlgoParams?: Uint8Array;
    /** Content type (OID); data by default */
    contentType?: string;
    /** Hash of the content */
    messageDigest: Uint8Array;
    /** Add the time of the computer; false by default */
    includeTime?: boolean;
    /** Add this signing time */
    signingTime?: Date;
    /** Certificate of the signer in the cache */
    certId?: string;
    /** Add signing-certificate-v2, mandatory for CAdES; false by default */
    includeSigningCert?: boolean;
    /** Add a content time-stamp; false by default */
    includeContentTS?: boolean;
    /** Other signed attributes */
    signedAttributes?: t.AttributeInfo[];
  }): Promise<t.TwoPassTbs> {
    return this.request("BUILD_CMS_2PASS.step1", parameters, "TwoPassTbs") as Promise<t.TwoPassTbs>;
  }

  /**
   * CMS or CAdES signature by a key outside the library, second pass: the result with the signature (BUILD_CMS_2PASS)
   */
  buildCmsStep2(parameters: {
    /** Signed attributes: bytes of the first pass */
    bytes: Uint8Array;
    /** Format of the result */
    signatureFormat: t.SignatureFormat | (string & {});
    /** Signature algorithm */
    signAlgo: t.SignAlgo | (string & {});
    /** Its parameters (DER) */
    signAlgoParams?: Uint8Array;
    /** Signature */
    signBytes: Uint8Array;
    /** Hash algorithm */
    digestAlgo: t.HashAlgo | (string & {});
    /** Its parameters (DER) */
    digestAlgoParams?: Uint8Array;
    /** Certificate of the signer in the cache; mandatory for CAdES */
    certId?: string;
    /** CMS: key identifier */
    keyId?: string;
    /** Content, if it goes into the signature */
    contentBytes?: Uint8Array;
    /** Add the certificate of the signer; false by default */
    includeCert?: boolean;
    /** Unsigned attributes */
    unsignedAttributes?: t.AttributeInfo[];
    /** Options */
    options?: t.SignOptions;
  }): Promise<t.SignedDocument> {
    return this.request("BUILD_CMS_2PASS.step2", parameters, "SignedDocument") as Promise<t.SignedDocument>;
  }

  /** XAdES signature by a key outside the library, first pass: what the key signs (BUILD_XADES_2PASS) */
  buildXadesStep1(parameters: {
    /** Certificate of the signer in the cache */
    certId: string;
    /** Signature algorithm */
    signAlgo: t.SignAlgo | (string & {});
    /** Place of the signature; ENVELOPED by default */
    packaging?: t.XadesPackaging | (string & {});
    /** Hash algorithm of the references */
    digestAlgo?: t.HashAlgo | (string & {});
    /** Signing time; the time of the computer by default */
    signingTime?: Date;
    /**
     * ENVELOPED: exclude the signature by the enveloped-signature transform, not by XPath Filter 2.0; false by default
     */
    envelopedSignatureTransform?: boolean;
    /** Add a content time-stamp; false by default */
    includeContentTS?: boolean;
    /** Signature policy */
    signaturePolicy?: t.SignaturePolicyParams;
    /** The data */
    bytes?: Uint8Array;
    /** The data: a file */
    file?: string;
    /** The data: an address in the memory of the process, with size */
    ptr?: Uint8Array;
    /** The data: number of bytes at ptr */
    size?: number;
    /** URI of the data in the signature */
    uri?: string;
    /** MIME type of the data */
    mimeType?: string;
    /** bytes is the hash of the data; false by default */
    isDigest?: boolean;
    /** Several documents under one signature, in place of the data above */
    references?: t.XadesData[];
  }): Promise<t.XadesTbs> {
    return this.request("BUILD_XADES_2PASS.step1", parameters, "XadesTbs") as Promise<t.XadesTbs>;
  }

  /** XAdES signature by a key outside the library, second pass: the result with the signature (BUILD_XADES_2PASS) */
  buildXadesStep2(parameters: {
    /** Format of the result; XAdES-B-B by default */
    signatureFormat?: t.SignatureFormat | (string & {});
    /** Document of the first pass */
    bytes: Uint8Array;
    /** signatureId of the first pass */
    signatureId: string;
    /** Signature */
    signBytes: Uint8Array;
    /** DETACHED: the data */
    content?: Uint8Array;
    /** DETACHED: the data, a file */
    file?: string;
    /** DETACHED: the documents */
    references?: t.XadesData[];
    /** Options */
    options?: t.SignOptions;
  }): Promise<t.SignedDocument> {
    return this.request("BUILD_XADES_2PASS.step2", parameters, "SignedDocument") as Promise<t.SignedDocument>;
  }

  /** Adds time-stamps and validation data to a CAdES signature (AUGMENT_CMS) */
  augmentCms(parameters: {
    /** The signature */
    signature: t.SignedData;
    /** CAdES-T, CAdES-B-LT, CAdES-B-LTA or CAdES-A */
    signatureFormat: t.SignatureFormat | (string & {});
    /** Augment only the signature with this index; all by default */
    signerInfoIndex?: number;
    /** Options */
    options?: t.AugmentOptions;
  }): Promise<t.AugmentResult> {
    return this.request("AUGMENT_CMS", parameters, "AugmentResult") as Promise<t.AugmentResult>;
  }

  /** Adds time-stamps and validation data to an XAdES signature (AUGMENT_XADES) */
  augmentXades(parameters: {
    /** The document with the signature */
    signature: t.SignedData;
    /** XAdES-B-T, XAdES-B-LT or XAdES-B-LTA */
    signatureFormat: t.SignatureFormat | (string & {});
    /** Augment only the signature with this index; all by default */
    signerInfoIndex?: number;
    /** Options */
    options?: t.AugmentOptions;
  }): Promise<t.AugmentResult> {
    return this.request("AUGMENT_XADES", parameters, "AugmentResult") as Promise<t.AugmentResult>;
  }

  /** Adds to and removes from CMS signed data (MODIFY_CMS) */
  modifyCms(parameters: {
    /** CMS signed data */
    bytes: Uint8Array;
    /** What to add */
    add?: t.ModifyCmsAdd;
    /** What to return */
    options?: t.ModifyCmsOptions;
    /** What to remove */
    remove?: t.ModifyCmsRemove;
  }): Promise<t.ModifyCmsResult> {
    return this.request("MODIFY_CMS", parameters, "ModifyCmsResult") as Promise<t.ModifyCmsResult>;
  }

  /** Validates a signature: CMS, CAdES, XAdES or, with signParams and signerPubkey, RAW (VERIFY) */
  verify(parameters: {
    /** The signature */
    signature: t.SignedData;
    /** Options */
    options?: t.VerifyOptions;
    /** A RAW signature: its algorithm */
    signParams?: t.RawSignParams;
    /** A RAW signature: public key of the signer */
    signerPubkey?: t.SignerPublicKey;
    /** Return the content of the signature; true by default */
    returnContent?: boolean;
  }): Promise<t.ValidationResult> {
    return this.request("VERIFY", parameters, "ValidationResult") as Promise<t.ValidationResult>;
  }

  /** Encrypts data for the recipients (CMS EnvelopedData) (ENCRYPT) */
  encrypt(parameters: {
    /** Data */
    content: t.ContentToEncrypt;
    /** Recipients */
    recipientInfos: t.EncryptRecipient[];
    /** Certificates of the sender in the cache */
    originatorCertIds?: string[];
    /** Unprotected attributes */
    unprotectedAttrs?: t.AttributeInfo[];
    /** Where to write the result; in bytes of the result by default */
    output?: t.DataOutput;
  }): Promise<t.EncryptResult> {
    return this.request("ENCRYPT", parameters, "EncryptResult") as Promise<t.EncryptResult>;
  }

  /** Decrypts data with the selected key (DECRYPT) */
  decrypt(parameters: {
    /** The data */
    bytes?: Uint8Array;
    /** The data: a file */
    file?: string;
    /** The data: an address in the memory of the process, with size */
    ptr?: Uint8Array;
    /** The data: number of bytes at ptr */
    size?: number;
    /** Where to write the data; in content of the result by default */
    output?: t.DataOutput;
    /** Options */
    options?: t.DecryptOptions;
  } = {}): Promise<t.DecryptedData> {
    return this.request("DECRYPT", parameters, "DecryptedData") as Promise<t.DecryptedData>;
  }

  /** Validates a certificate (VERIFY_CERT) */
  verifyCert(parameters: {
    /** Certificate */
    bytes?: Uint8Array;
    /** Certificate in the cache */
    certId?: string;
    /** Check the revocation status by CRL or by OCSP; not checked by default */
    validationType?: t.CertValidationType | (string & {});
    /** Time of the validation; now by default */
    validateTime?: Date;
    /** The chain has to end with a trusted certificate; false by default */
    checkTrustedRoot?: boolean;
  } = {}): Promise<t.CertValidation> {
    return this.request("VERIFY_CERT", parameters, "CertValidation") as Promise<t.CertValidation>;
  }

  /** Bundle of certificates and CRLs (CMS) (GENERATE_CERTBUNDLE) */
  generateCertBundle(parameters: {
    /** Certificates */
    certificates?: Uint8Array[];
    /** CRLs */
    crls?: Uint8Array[];
  } = {}): Promise<Uint8Array> {
    return this.request("GENERATE_CERTBUNDLE", parameters, "bytes: bytes") as Promise<Uint8Array>;
  }

  /** Asks an OCSP responder about a certificate (CERT_STATUS_BY_OCSP) */
  certStatusByOcsp(parameters: {
    /** Address of the responder; from the certificate of the issuer by default */
    url?: string;
    /** Serial number of the certificate */
    serialNumber: string;
    /** Hash algorithm of the request */
    hashAlgo?: t.HashAlgo | (string & {});
    /** Certificate of the issuer in the cache */
    issuerCertId?: string;
    /** Name of the issuer (DER) */
    issuerBytes?: Uint8Array;
    /** Hash of the name of the issuer */
    issuerNameHash?: string;
    /** Hash of the public key of the issuer */
    issuerKeyHash?: string;
    /** Length of the nonce; no nonce by default */
    nonceLen?: number;
  }): Promise<t.ValidateByOcspInfo> {
    return this.request("CERT_STATUS_BY_OCSP", parameters, "ValidateByOcspInfo") as Promise<t.ValidateByOcspInfo>;
  }

  /** Random bytes (RANDOM_BYTES) */
  randomBytes(parameters: {
    /** Number of bytes */
    length: number;
  }): Promise<Uint8Array> {
    return this.request("RANDOM_BYTES", parameters, "bytes: bytes") as Promise<Uint8Array>;
  }

  /** Hash of data. signAlgo in place of hashAlgo gives what a key of this algorithm signs (DIGEST) */
  digest(parameters: {
    /** Hash algorithm */
    hashAlgo?: t.HashAlgo | (string & {});
    /** Signature algorithm */
    signAlgo?: t.SignAlgo | (string & {});
    /** ML-DSA, DSTU 9212: public key of the signer, needed for the message representative */
    signerPubkey?: t.SignerPublicKey;
    /** The data */
    bytes?: Uint8Array;
    /** The data: a file */
    file?: string;
    /** The data: an address in the memory of the process, with size */
    ptr?: Uint8Array;
    /** The data: number of bytes at ptr */
    size?: number;
  } = {}): Promise<t.DigestInfo> {
    return this.request("DIGEST", parameters, "DigestInfo") as Promise<t.DigestInfo>;
  }

  /** Decodes DER values (ASN1_DECODE) */
  asn1Decode(parameters: {
    /** Values */
    items: t.Asn1Data[];
  }): Promise<t.Asn1DecodedItem[]> {
    return this.request("ASN1_DECODE", parameters, "decoded: Asn1DecodedItem[]") as Promise<t.Asn1DecodedItem[]>;
  }

  /** Encodes values in DER (ASN1_ENCODE) */
  asn1Encode(parameters: {
    /** Values */
    items: t.Asn1Item[];
  }): Promise<t.Asn1EncodedItem[]> {
    return this.request("ASN1_ENCODE", parameters, "encoded: Asn1EncodedItem[]") as Promise<t.Asn1EncodedItem[]>;
  }
}
