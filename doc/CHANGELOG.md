# UAPKI change log

The changes made during the development of a version are written here, each with the date it was made. When a release is built, they go into the programmer's manual ([Ukrainian](UAPKI-PM-3.0.0.md), [English](UAPKI-PM-3.0.0.en.md)) as the section of the changes of that version, and this file starts again.

## 3.0.0-rc.1

The changes relative to 2.0.x (the last one is 2.0.20). The methods, the structures and the fields named here are described in the manual.

- 2026-12-30 National standards awaiting clarification: there are questions about DSTU 9212:2023 (Vershyna), DSTU 8961:2019 (Skelya) and DSTU 9041:2020 - in some places the text of a standard does not agree with its examples; the questions and what the library does are listed in [DSTU-ambiguities.docx](DSTU-ambiguities.docx) (in Ukrainian). The library will follow the answers, so keys, signatures and ciphertexts of these algorithms made now may not be accepted by its next versions.

### Incompatible with 2.0.x: what an application changes

- 2026-12-30 The library is one file `uapki` (uapki.dll, libuapki.so, libuapki.dylib): uapkic, uapkif and the providers cm-pkcs12 and cm-pkcs11 are its parts, have no files of their own, and their functions are not exported. An application ships `uapki` alone, with the PKCS #11 libraries and the external providers (cm-*) it uses.
- 2026-12-30 INIT: `"cm-pkcs12"` and `"cm-pkcs11"` in `cmProviders.allowedProviders` name the built-in providers; `cmProviders.dir` is used for the other providers only.
- 2026-09-30 VERSION: `version`, `uapkicVersion` and `uapkifVersion` have a suffix in a build that is not a release, for example "3.0.0-rc.1".
- 2026-12-21 The identifier of a certificate (`certId`, `signerCertId`, `subjectCertId`, `issuerCertId`) is the SHA-256 hash of the DER-encoded certificate; in 2.0.x it was made of the issuer name and the serial number. An application that keeps identifiers obtains them again.
- 2026-12-30 INIT: a file of the certificate cache (`certCache.path`) is named "<SKI>-<certId>.cer" - the first 8 characters of the key identifier and the first 16 of the certificate identifier. The .cer files with other names are renamed, copies of the same certificate are deleted.
- 2026-10-13 SIGN, BUILD_CMS_2PASS: a content time-stamp is added only with `includeContentTS` = true, in any signature format; CAdES-T and the formats above it do not get it by themselves.
- 2026-10-13 BUILD_CMS_2PASS: `step2.keyId` is Hex, the value of the `id` field of the KEYS method (Base64 in 2.0.x).
- 2026-12-23 SIGN: for the CMS format with `includeCert` the status of the certificate is determined, as in BUILD_CMS_2PASS, and the signature is made only with the status GOOD. `ignoreCertStatus` is taken for CMS, CAdES-BES and CAdES-T; the other CAdES formats ignore it.
- 2026-12-30 SIGN, BUILD_CMS_2PASS: an attribute that occurs once (contentType, messageDigest, signingTime, signingCertificate, signingCertificateV2, signaturePolicyIdentifier) is not repeated: given in `signedAttributes` twice, or given when the library adds it too, it is the error `INVALID_ATTRIBUTE`.
- 2026-12-30 INIT: with `skipSelfTest` = true only the self-tests of the entropy source and of the random number generator are performed; the self-test of every other algorithm is performed before the first use of the algorithm or by the SELF_TEST method. Without `skipSelfTest` every INIT performs the self-test of all the algorithms: once per process is enough, later calls and other sessions can pass `skipSelfTest` = true.
- 2026-12-30 A failed self-test of any algorithm puts the library into the error state: every method except VERSION, SELF_TEST, INIT and DEINIT returns `SELF_TEST_FAIL`, in every session, and so does INIT with `skipSelfTest` = true. The library leaves the state when all the self-tests pass again: INIT without `skipSelfTest` or SELF_TEST with `run` = true.
- 2026-12-30 ENCRYPT, a recipient with a DSTU 4145 key: the ephemeral key of the sender (the originatorKey field) is written as the Technical specifications to RFC 5652 (clause 3) define it - the algorithm identifier by the basis of the key of the recipient and the hash function of `kdfAlgo`, the parameters NULL. DECRYPT reads this form and the form with the parameters of the curve; a recipient that works with 2.0.x needs a version that reads the new form.
- 2026-12-30 ENCRYPT: the default parameters of DSTU 9311:2024 (DSTU GOST 28147:2009) are GOST28147Parameters with both fields - the initialization vector (iv) and the long-term key element (dke).
- 2026-12-30 RANDOM_BYTES: `length` is from 1 to 1048576, else the error `INVALID_PARAMETER` is returned.
- 2026-12-30 ADD_TRUST_LIST: the country in the name of the certificate that signs a trusted list is the scheme territory of the list (GB matches UK, GR matches EL), else the list is refused with `TRUST_LIST_SIGNER_NOT_TRUSTED`; 2.0.x accepted it with the warning "SIGNER_COUNTRY_IS_NOT_SCHEME_TERRITORY".
- 2026-10-13 PKCS12 provider: the password of a PKCS #12 file is tried as it is given (UTF-8); the second attempt with the password converted to windows-1251 is not made.

See also: the removed algorithms in "Algorithms", the certificates and the CRLs of verified documents in "Validation of signatures and certificates", the wrappers in "Wrappers".

### New methods

- 2026-10-13 AUGMENT_CMS: augments a CAdES signature without a key - CAdES-BES to CAdES-T, CAdES-BES or CAdES-T to CAdES-B-LT or CAdES-B-LTA, CAdES-B-LT to CAdES-B-LTA, the next archive time-stamp for CAdES-B-LTA, and CAdES-A for a signature with the attributes of CAdES-C, CAdES-XL, CAdES-A. The signature is validated first; `options.revocationFreshness` (seconds, 0-86400) sets the freshness of the revocation data; without it the data of the caches is used as it is.
- 2026-12-30 SELF_TEST: performs the self-tests of all the algorithms (`run`, true by default) or only returns their state: `algorithms` (`name`, `state` - "NOT_RUN", "PASSED", "FAILED") and `passed`. It is called before or after INIT, from any thread.
- 2026-12-30 KEY_STATE: what the selected key needs right now to perform an operation - `presence`, `buttonPressed`, `ready`.
- 2026-12-30 EXPORT_KEY: returns the selected key of a file storage as PKCS#8 - not encrypted or, with `password`, encrypted (PBES2 with PBKDF2; `cipher`, `kdf`, `iterations`). A hardware storage returns `NOT_SUPPORTED`.
- 2026-12-30 IMPORT_KEY: writes a PKCS#8 key (`bytes`, `password`, `label`, `flags`) into the opened storage and selects it. The PKCS12 provider imports the keys of every algorithm it works with, the PKCS11 provider - DSTU 4145, ECDSA and RSA keys.
- 2026-12-30 SEARCH_CERTS: finds the certificates of a key by its identifiers (`keyIds`) on the CMP servers of CAs (`urls`, up to 64) and adds them to the certificate cache (`permanent`); the result has `added`, `url` and `notAnswered`. The servers are asked at the same time, an answer is waited for up to 10 seconds.
- 2026-12-30 REMOVE_TRUST_LIST: removes an accepted trusted list by `listId`; the sequence number is remembered. The error `TRUST_LIST_NOT_FOUND` (0x107D) is new.
- 2026-12-30 BUILD_XADES_2PASS: makes a XAdES signature with a key the library does not have, in two passes - `step1` returns `signedInfo`, the data the key signs, `step2` takes the signature value `signBytes` and augments the signature to `signatureFormat`.
- 2026-12-30 AUGMENT_XADES: augments a XAdES signature to "XAdES-B-T", "XAdES-B-LT" or "XAdES-B-LTA" without a key; new unsigned properties are only inserted into the document, its other octets are not changed.

### New parameters and result fields of existing methods

- 2026-12-30 Response format: the `error` field for a code the library has no name for is "UNKNOWN_ERROR".
- 2026-09-30 INIT: the result has `cmProviders` - `requested`, `loaded` and `failed` (`lib`, `errorCode`, `error`). A provider that is not loaded is not an error of INIT.
- 2026-10-13 INIT: `ocsp.cacheTime` (seconds, default 1800), `ocsp.maxFreshness` (seconds, default 7200) and `ocsp.responderCrlEmbedMaxSize` (bytes, default 10240), in the parameters and in the result.
- 2026-12-30 The freshness and cache times of the API are in seconds: INIT `ocsp.cacheTime` and `ocsp.maxFreshness`, in the parameters and in the result, and `revocationFreshness` - of the validation policy (VERIFY `options.validationPolicy`, INIT `validationPolicy`; "UkraineDefault" and "EtsiStrict" give no number) and of the `options` of AUGMENT_CMS, AUGMENT_XADES, SIGN and the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS. `revocationFreshness` is an integer from 0 to 86400 (24 hours: ETSI TS 119 172-4, REQ-4.2-03 c) ii)); another value is the error `INVALID_PARAMETER`. In a "FULL-ETSI" report the parameter of the constraint revocationFreshnessChecker is this value in seconds; a policy that gives no number has no parameter there.
- 2026-10-24 INIT: `timeStampOrderTolerance` - the accuracy (seconds, default 0) of a time-stamp token without the accuracy field when the order of the time-stamps is checked.
- 2026-12-11 INIT: `trustListOcspResponders` (true by default) - an OCSP responder whose certificate is not issued by the key of the CA of the certificate is recognized by a trusted list.
- 2026-12-30 INIT: `validationPolicy` - the validation policy of the type "FULL-ETSI" for the requests that set none; the result has its name.
- 2026-12-30 INIT: `tsp.policyId` - a time-stamp of another policy than the one of the request is not accepted, the error is `TSP_RESPONSE_NOT_EQUAL_REQUEST`.
- 2026-10-09 SIGN (`options.checkTrustedRoot`), VERIFY_CERT (`checkTrustedRoot`): the certificate chain must end in a trusted root certificate, else the error `CERT_NOT_TRUSTED` is returned; false by default.
- 2026-12-30 SIGN, the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS: `options.revocationFreshness` (seconds, 0-86400) - the freshness of the data on the status of the certificates for the time of the signature time-stamp obtained in the call (before signing the status is determined as without the option; a signature without a signature time-stamp is not affected); the data is judged by the rule of `revocationFreshness` of the validation policy. A value above zero: the data that meets the freshness is used and is not requested again, the other data - also a CRL or an OCSP response that is in force - is obtained from the network once. 0: the status of every certificate is obtained from the network after the time-stamp (a CRL - unless one issued not earlier than the time-stamp is known) and is issued not earlier than it; a time-stamp whose time has a fraction of a second is followed by a wait for the beginning of the next second (less than a second), a time of whole seconds is not waited for; an OCSP response issued up to two seconds earlier than the time-stamp (clocks of the services that differ) is requested again a second later, twice at most. The data that meets the freshness goes to the signature; data that does not meet it gives `CERT_STATUS_UNKNOWN` and no signature. The certificate of an OCSP responder: one that a trusted list names as an OCSP service is not checked for revocation, with the option and without it, as in VERIFY; for another one without id-pkix-ocsp-nocheck whose status is given by a CRL, a CRL in force at the time of the time-stamp is enough, whatever the value. "CAdES-XL" and "CAdES-A" need no status data of a time-stamping service (RFC 5126, 6.2.2 and 6.3.4): data on the status of its certificate that after the time-stamp does not meet the freshness or is not obtained again, for any reason but a revocation, is not an error - it is left out of the signature, and SIGN returns the warning "THE REVOCATION STATUS OF THE TSA CERTIFICATE IS NOT EMBEDDED" (the second pass of BUILD_CMS_2PASS returns no warnings); a revoked certificate of the service is `CERT_STATUS_REVOKED`. "CAdES-T", "CAdES-B-LT", "CAdES-B-LTA" (ETSI EN 319 122-1, 6.3, requirement o), "XAdES-B-LT" and "XAdES-B-LTA": `CERT_STATUS_UNKNOWN`, as for the other certificates.
- 2026-12-31 VERIFY, "FULL-ETSI", `revocationFreshness` of the validation policy: for the certificate of an OCSP responder whose status is given by a CRL, a CRL in force at the best signature time is enough, whatever the value - it is not judged by its issue time and is used after its next update time as well, so a signature made with `options.revocationFreshness` of SIGN is accepted with the same value.
- 2026-12-31 The freshness of the data on the status of a certificate follows ETSI EN 319 102-1, 5.2.5.4: a number that is given is a requirement, the next update time of the data counts only when no number is given. `revocationFreshness` of a validation policy (VERIFY, "FULL-ETSI") and `options.revocationFreshness` of SIGN, of the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS, of AUGMENT_CMS and AUGMENT_XADES: all the data - OCSP responses and CRLs, with the next update time or without it - is issued later than this number of seconds before the time the freshness is counted for (0 - not before that time); a CRL or a response that is in force but older is obtained again by SIGN (no newer one - `CERT_STATUS_UNKNOWN`) and gives "TRY_LATER" with "tryAfter", its next update time, in VERIFY. No number is given: data with the next update time is usable until that time; data without it - by "UkraineDefault" is issued later than INIT `ocsp.maxFreshness` seconds before the best signature time (a number of the policy no longer replaces this value), by "EtsiStrict" - not before the best signature time. The policies "UkraineDefault" and "EtsiStrict" give no number (it was 7200). AUGMENT_CMS and AUGMENT_XADES without the option use the data of the caches as it is (the default was 7200).
- 2026-10-13 SIGN: the `warnings` field of a signature - the remarks on its augmentation.
- 2026-12-30 GET_CSR: a key that does not sign (X25519, X448, ML-KEM, DSTU 8961) makes no request, the error `UNSUPPORTED_ALG` is returned; the public key is given by the KEYS method (`returnPublicKey`).
- 2026-12-30 ENCRYPT, DECRYPT: the data is taken from a file (`file`) or from memory (`ptr`, `size`) and the result is written to a file or to the memory of the user (`output`, the structure OUTPUT_PARAMS); the response then has `size`. The data is processed in portions; a file is written under a temporary name and gets its name after success.
- 2026-12-30 ENCRYPT, DECRYPT: the error `BUFFER_TOO_SMALL` (0x101F) - the memory for the result is too small, the `size` field has the size needed.
- 2026-10-13 REMOVE_CRL: without `crlId` the method removes the obsolete and the temporary CRLs.
- 2026-12-30 INIT, ADD_CERT, REMOVE_CERT: bundles of certificates (.p7b files in the DER encoding) in the directory of the certificate cache are read by INIT after the .cer files and are not changed; REMOVE_CERT with `permanent` returns `NOT_ALLOWED` for a certificate of a bundle.
- 2026-12-30 STORAGES: `passwordAttemptsLeft` equal to 255 - not limited or not known.

### Algorithms

- 2026-12-30 Removed: MD5, RIPEMD-128, RIPEMD-160, Whirlpool, GOST R 34.11-2012, EC-GDSA, EC-KCDSA, EC-RDSA.
- 2026-12-30 Signature: DSTU 9212:2023 (Vershyna), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), EdDSA (Ed25519, Ed448). They sign the data itself; EdDSA and SLH-DSA have no ready message representative (`isDigest`), and the DIGEST method with such a `signAlgo` returns an error.
- 2026-12-30 SLH-DSA in CMS and CAdES: without `digestAlgo` the content is hashed with the hash function of the parameter set (RFC 9814); a shorter hash than the set needs is refused (`INVALID_PARAMETER`).
- 2026-10-13 RSASSA-PSS ("1.2.840.113549.1.1.10"): SIGN (`digestAlgo` is also the hash of the signature, SHA-256 by default), GET_CSR, BUILD_CSR_2PASS, VERIFY_CSR, VERIFY of a RAW signature (`digestAlgo` of SIGN_PARAMS).
- 2026-12-30 RSASSA-PSS: `signAlgoParams` is RSASSA-PSS-params (RFC 4055, 3.1) - a hash, MGF1 with it and a salt of the length of the hash; BUILD_CSR_2PASS and BUILD_CMS_2PASS return `INVALID_PARAMETER` without it.
- 2026-12-30 Hashes: SHA-512/224 and SHA-512/256.
- 2026-12-30 Key encapsulation: ML-KEM (FIPS 203) and DSTU 8961:2019 (Skelya) - ENCRYPT and DECRYPT with KEMRecipientInfo (RFC 9629). ML-KEM follows RFC 9936; DSTU 8961 has no published profile, the library uses its own proposal (KDF2 with DSTU 7564-256 and DSTU 7624 key wrap).
- 2026-12-30 DSTU 9041:2020 in the part uapkic.
- 2026-10-13 ENCRYPT, DECRYPT: a recipient with an RSA key - RSAES-OAEP (the default) or RSAES-PKCS1-v1_5, `keyEncryptionAlgo` and `digestAlgo` of RECIPINFO_PARAMS.
- 2026-10-13 ENCRYPT, DECRYPT: a recipient with an ECDSA key - ECDH with the KDF of ANSI X9.63 and AES Key Wrap (RFC 5753); AES-CBC content (`encryptionAlgo`). The default content encryption is DSTU 7624 if the key of the first recipient is DSTU 4145 or DSTU 8961, otherwise AES-256-CBC.
- 2026-12-30 ENCRYPT, a recipient with an ECDSA key: the schemes with SHA-1 are not used in a new envelope (`UNSUPPORTED_ALG`); DECRYPT decrypts such envelopes.
- 2026-12-30 ENCRYPT, DECRYPT: a recipient with an X25519 or X448 key (RFC 8418) - HKDF or the KDF of ANSI X9.63 in `kdfAlgo`.
- 2026-12-30 ENCRYPT: `keyWrapAlgo` takes AES KW (RFC 3394), AES KWP (RFC 5649) and the KW mode of DSTU 7624 besides the DSTU 7624 and DSTU 9311:2024 (GOST 28147) wraps; these two wraps are for a content-encryption key of 256 bits only.
- 2026-12-30 Keys: X25519 and X448 for key agreement; the PKCS12 provider works with DSTU 4145, ECDSA, SM2, RSA, EdDSA, ML-DSA, SLH-DSA, DSTU 9212, X25519, X448, ML-KEM and DSTU 8961 keys.
- 2026-10-06 The part uapkic: AES-CMAC, AES CBC-MAC and AES key wrap with padding (KWP).
- 2026-12-30 OPEN: after a storage is opened the state of the random number generator is also reseeded with random data of a hardware generator - of the token (C_GenerateRandom) for the PKCS11 provider, of the processor (RDRAND, RNDR) for the PKCS12 provider.

### Signature formats

- 2026-10-13 "CAdES-B-LT" and "CAdES-B-LTA" (the baseline levels of ETSI EN 319 122-1) in SIGN, BUILD_CMS_2PASS, AUGMENT_CMS and VERIFY: the validation data is in SignedData, there are no reference and value attributes. The signature is made as CAdES-T with signingTime, validated and augmented; if the validation does not give "TOTAL-VALID", the error `NOT_ALLOWED` is returned.
- 2026-10-13 "CAdES-LT" and "CAdES-LTA" stay synonyms of "CAdES-XL" and "CAdES-A" in SIGN and BUILD_CMS_2PASS; they are not the levels B-LT and B-LTA.
- 2026-10-13 "CAdES-A", "CAdES-B-LTA": the archive time-stamp is archive-time-stamp-v3 whose token has the ats-hash-index-v3 attribute.
- 2026-10-13 BUILD_CMS_2PASS: for "CAdES-B-LT" and "CAdES-B-LTA" the signed attributes of the first pass have signingTime (`includeTime` or `signingTime`), else the second pass returns `ATTRIBUTE_NOT_PRESENT`.
- 2026-12-30 XAdES (ETSI EN 319 132-1) in SIGN: the formats "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT" and "XAdES-B-LTA" with the `packaging` "ENVELOPED" (the default), "ENVELOPING" or "DETACHED"; `envelopedSignatureTransform`, `uri`, `mimeType`, `references` in the request, `signatureId` in the result.
- 2026-12-30 XAdES in VERIFY: the `signature.bytes` field may be an XML document with XAdES or XML Signature signatures; what is signed is shown by the `references` field of every signature (the structure XML_REFERENCE), the data outside of the document is given by `signature.content` or `signature.references`.
- 2026-12-30 VERIFY names the format of an XML signature "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT", "XAdES-B-LTA", for a signature without one of the mandatory properties - "XAdES-BES", "XAdES-T", "XAdES-LT", "XAdES-A", and "XMLDSig" when the properties are not signed.
- 2026-12-30 SIGN in the offline mode: the formats CMS, CAdES-BES and XAdES-B-B.
- 2026-12-31 SIGN, the XAdES formats, several documents: an error on a document returns no signatures, as for the CAdES formats.
- 2026-12-30 SIGN, the RAW format: the data is read where it is, without a copy - by `ptr` or from `file`, which is mapped into memory while it is signed.
- 2026-12-22 SIGN, BUILD_CMS_2PASS, "CAdES-XL" and "CAdES-A": if the OCSP response about the certificate of a time-stamping service trusted by a trusted list is not obtained, the signature is made without it; SIGN returns the warning "THE REVOCATION STATUS OF THE TSA CERTIFICATE IS NOT EMBEDDED", the second pass of BUILD_CMS_2PASS returns no warnings.
- 2026-12-30 SIGN, BUILD_CMS_2PASS, AUGMENT_CMS: the answer of a time-stamping service is accepted if its token has one signature (else `INVALID_STRUCT`), names the certificate of the service (else `TSP_RESPONSE_INVALID`) and has the message imprint, the nonce and the policy of the request (else `TSP_RESPONSE_NOT_EQUAL_REQUEST`). The token goes into the signature with the octets the service gave.
- 2026-12-30 SIGN, BUILD_CMS_2PASS: the signaturePolicyIdentifier attribute (`signaturePolicy`) has the hash algorithm of the signature and a zero hash of its length (ETSI EN 319 122-1, 5.2.9.1).
- 2026-12-30 SIGN, BUILD_CMS_2PASS, AUGMENT_CMS, MODIFY_CMS: the version of SignedData is the one of RFC 5652, 5.1.
- 2026-12-30 MODIFY_CMS: certificates and CRLs are neither added to nor removed from a signature with an archive time-stamp of the earlier edition (id-aa-ets-archiveTimestampV2) - the error `NOT_SUPPORTED`.
- 2026-12-30 "CAdES-C": when the status is told by a delta CRL, the revocationRefs attribute refers to it and to the full CRL it completes.
- 2026-12-30 AUGMENT_CMS: in a document with several signatures every signature is augmented, or the one `signerInfoIndex` names; a time-stamp is added only when the certificate of the time-stamping service has the status "GOOD".
- 2026-12-30 BUILD_CMS_2PASS: the algorithms that sign the data itself (EdDSA, ML-DSA, SLH-DSA, DSTU 9212) sign the `bytes` field of the first pass, not its hash.

### Validation of signatures and certificates

- 2026-10-13 VERIFY: the validation type "FULL-ETSI" - the full validation with a report of ETSI EN 319 102-1 in the structure of ETSI TS 119 102-2 (`signatureValidationReports`, `signatureValidationObjects`). A signature is accepted only with the status "TOTAL-PASSED"; `errorCode` is 0 when the report is produced.
- 2026-10-13 VERIFY, "FULL-ETSI": `options.validationPolicy` - the name of a predefined policy ("UkraineDefault", "EtsiStrict") or a VALIDATION_POLICY object with the values that differ from one of them (`basedOn`, `revocationFreshness`, `tsaExtendedKeyUsage`, `tsaTrust`, `pastValidation`, `certificatePathModel`, `timeStampDelay`, `cryptographicConstraints`, `cryptographicAlgorithms`, `signerKeyUsage`, `caRemovesExpiredCerts`, `checkCriticalExtensions`).
- 2026-10-13 VERIFY, "FULL-ETSI": `signatureQuality` - the quality of a signature by the trusted lists and the statements of the certificate ("QESig", "AdESig-QC", "AdESig" and the values for seals); `timeStampQualification` of a time-stamp - "QTSA" or "TSA".
- 2026-10-13 VERIFY: `options.proofOfExistenceTime` ("FULL-ETSI"), `options.checkCriticalExtensions` and `options.caRemovesExpiredCerts`.
- 2026-12-30 VERIFY: `returnContent` (true by default) - return the signed data in the response.
- 2026-12-30 VERIFY: `signature.digestAlgo` - the algorithm of the hash given with `isDigest`; a hash of another algorithm than the one of the signature is not compared, the result is INDETERMINATE.
- 2026-10-13 VERIFY: `archiveTimeStamps` - all the archive time-stamps of a signature from the earliest one, when there is more than one.
- 2026-12-30 VERIFY: `contentTimeStamps` and `signatureTimeStamps` - all the time-stamps of the kind when there is more than one; `reportError` of a signature; `statusCertificate` of a time-stamp - the status of the certificate of the time-stamping service at the time of the time-stamp.
- 2026-10-13 VERIFY: every time-stamp is validated separately, as a signature of the time-stamping service. A time-stamp that does not pass is not used, as if it were absent, and does not make the signature invalid; the `warnings` field tells of it.
- 2026-12-30 VERIFY: `bestSignatureTime` is the time of the earliest acceptable time-stamp of the signature or an archive one, without them the validation time. The content time-stamp proves the time of the data, not of the signature.
- 2026-12-30 VERIFY: if the content time-stamp is later than the revocation or the expiration of the signer certificate, the result is "TOTAL-FAILED" with the warning "THE SIGNATURE WAS MADE AFTER THE REVOCATION OF THE CERTIFICATE (CONTENT TIME-STAMP)" or "THE SIGNATURE WAS MADE AFTER THE EXPIRATION OF THE CERTIFICATE (CONTENT TIME-STAMP)".
- 2026-10-09 VERIFY, the types "CHAIN" and "FULL": the certificate chain must end in a trusted root certificate; if the root is not trusted or a certificate of the chain is missing, the status is "INDETERMINATE".
- 2026-12-21 VERIFY: a root certificate that is not trusted is reported by the warning "THE ROOT CERTIFICATE IS NOT TRUSTED".
- 2026-10-13 VERIFY, the types "STRUCT" and "CHAIN": the `warnings` field always tells what the type does not check.
- 2026-12-30 VERIFY asks the network for status data (a CRL, an OCSP response) only for a certification path that reaches a trust anchor; for a path without one the status is determined by the data of the document and of the caches. SIGN, AUGMENT_CMS, VERIFY_CERT and CERT_STATUS_BY_OCSP ask whatever the path is.
- 2026-12-30 VERIFY: an address of a CRL or of an OCSP responder that did not respond is asked once in one call and is not asked again for 10 minutes if the status is determined by the data already known.
- 2026-12-30 VERIFY: the certificates and the CRLs of the verified documents do not get into the caches or onto the disk; CERT_INFO, GET_CERT, VERIFY_CERT and CRL_INFO find them by the identifier from the response while the library remembers the document (the last 1000 documents of up to 32 MB in total).
- 2026-10-10 VERIFY: a CAdES signature is one with the signingCertificateV2 or signingCertificate (ESS v1) attribute.
- 2026-12-30 VERIFY, the types "FULL" and "FULL-ETSI": the levels "CAdES-B-LT" and "CAdES-B-LTA" (and the XAdES ones) are named only when the signature itself has the validation data of all the certificates, also of the service of every time-stamp; otherwise the level with a time-stamp is named.
- 2026-12-11 VERIFY: an OCSP responder recognized by a trusted list - the registration identifier of the provider is equal to organizationIdentifier of the certificates where it is present; with `trustListOcspResponders` = false the response is INVALID, `responderNotAuthorized` is true and the warning is "THE OCSP RESPONDER IS NOT AUTHORIZED FOR THE CA OF THE CERTIFICATE".
- 2026-10-13 VERIFY: the order of the time-stamps is checked with their accuracy; a signature time-stamp earlier than the content one gives INDETERMINATE with the warning "THE ORDER OF THE TIME-STAMPS IS NOT KEPT".
- 2026-12-30 VERIFY: a suspended certificate (certificateHold) gives INDETERMINATE with the warning "THE CERTIFICATE IS SUSPENDED (CERTIFICATE HOLD)".
- 2026-12-30 VERIFY: the invalidity date (invalidityDate) does not change the status; when it is not later than the best signature time and the revocation is later, the warning is "THE KEY OF THE SIGNER MAY BE COMPROMISED BEFORE THE SIGNING (INVALIDITY DATE)".
- 2026-12-30 VERIFY: of several known status data the ones issued last count; if newer data than the signature has is not obtained, the warning is "NEWER REVOCATION DATA THAN THE SIGNATURE HAS IS NOT OBTAINED".
- 2026-12-30 VERIFY: a CRL signed with another key of the same CA is used when there is no CRL of the key the certificate is signed with, the warning is "THE STATUS IS BY A CRL SIGNED WITH ANOTHER KEY OF THE CA".
- 2026-12-30 VERIFY: if a key of a CA has a certificate revoked with the reason keyCompromise or cACompromise, a signature by another certificate of the same key is accepted only with a time-stamp that proves it was made before that revocation; otherwise the result is "INDETERMINATE" ("REVOKED_CA_NO_POE", "CA_KEY_COMPROMISED").
- 2026-12-30 VERIFY: the name and policy constraints of CA certificates (nameConstraints, policyConstraints, inhibitAnyPolicy, policyMappings) are checked for the whole chain.
- 2026-12-30 A certificate whose pathLenConstraint is negative or greater than 2147483647 is not decoded (`INVALID_STRUCT`) and is not used.
- 2026-12-30 VERIFY: the digest algorithm of an Ed448 signature is accepted as id-shake256-len with the parameter 512 (RFC 8419) and as id-shake256 without parameters (RFC 8702).
- 2026-12-30 VERIFY, "FULL-ETSI": a CMS signature whose signed attributes have no content-type or message-digest, or have one of them repeated, is "TOTAL-FAILED" with "FORMAT_FAILURE".
- 2026-12-30 VERIFY of an XML document: the transforms Canonical XML 1.0 and 1.1, Exclusive XML Canonicalization, enveloped-signature, base64, XPath and XPath Filter 2.0 that exclude signatures; a signed ds:Manifest is verified with the references. The encoding is UTF-8, US-ASCII or windows-1251.
- 2026-12-30 VERIFY of an XML document: the limits - a document of up to 64 MB, up to 1000 signatures and one more for every 1024 octets, up to 1000 references and 500 time-stamps in a signature; over them the error `NOT_SUPPORTED` or the status "INDETERMINATE".
- 2026-10-13 VERIFY_CERT: `revocationNotChecked` - why the status was not asked for ("ocspNoCheck", "noRevocationAvailable").
- 2026-12-30 VERIFY_CERT: the id-pkix-ocsp-nocheck extension counts only in a certificate with id-kp-OCSPSigning; if a known CRL issued later than the OCSP response tells of a revocation, the status is "REVOKED" and the data of the CRL is in `validateByCRL`.
- 2026-12-30 CERT_STATUS_BY_OCSP: `signedBySubject` - the response is signed with the key of the certificate itself. In VERIFY such a response does not determine the status, the warning is "THE OCSP RESPONSE IS SIGNED BY THE CERTIFICATE IT IS ABOUT AND PROVES NOTHING".
- 2026-12-30 INIT: `trustListCache.trustListUrls` - the addresses the library itself downloads trusted lists from and keeps them up to date: during INIT and then in a call of a method that builds a certification path, 12 hours after a request that got an answer, one hour after one that failed. The outcome is in `updates` of the results of INIT (`trustListCache.updates`) and LIST_TRUST_LISTS (the structure TRUST_LIST_UPDATE_INFO: `url`, `checkTime`, `state`, `errorCode`, `error`, `listId`).
- 2026-12-30 Trusted lists by their addresses: a server that fails neither delays nor fails INIT or a validation, the list that is there stays in effect; in the offline mode the addresses are not asked.
- 2026-12-30 VERIFY: the warning "THE NEXT UPDATE TIME OF THE TRUSTED LIST OF A TRUST ANCHOR IS PASSED" - the trust anchor is trusted by a trusted list whose next update time is passed.
- 2026-12-30 ADD_TRUST_LIST: the identifier of a trusted list is the address it is published at; a list with a new address is a separate list, the previous one stays in effect until it is removed by REMOVE_TRUST_LIST.
- 2026-12-30 ADD_TRUST_LIST: the warning "LIST_VERSION_NOT_KNOWN" - the version of the format of the list is neither 5 nor 6, the list is accepted.
- 2026-12-30 A time-stamping service named by a trusted list is trusted by the list at the time of its time-stamp and the revocation of its certificate is not looked up; a service trusted through a path to a CA is checked by the revocation data of its certificate.

### HTTP client

- 2026-12-30 The servers of the providers (CRL, OCSP, time-stamps, search for certificates) are asked by the HTTP client of the library itself; libcurl is not used. For https:// addresses TLS 1.3 is used, or TLS 1.2 with ECDHE on the curve P-256, AES-128-GCM and SHA-256.
- 2026-12-30 The certificate of a server is not checked: the data obtained is authenticated by its own signature, which the library verifies.
- 2026-12-30 A connection takes up to 10 seconds, the beginning of an answer is waited for up to 15 seconds, the whole request with its redirects takes up to 60 seconds.
- 2026-12-30 The size of an answer to a GET request (a CRL) is up to 256 MB, to a POST request (OCSP, a time-stamp, search for certificates) - up to 1 MB.
- 2026-12-30 INIT: `proxy.url` is an http:// address, the default port is 1080; `proxy.credentials` is "name:password", the authentication scheme is Basic.
- 2026-12-30 In a browser (WebAssembly) the requests are made by the browser: only full http:// and https:// addresses are asked, the cookies of the page are not sent, the whole request takes up to 60 seconds, the size of an answer is up to 256 MB.

### Sessions

- 2026-09-30 A session is an independent instance of the library in one process: its own configuration, caches, opened storage and selected key. The functions `uapki_session_create`, `uapki_session_free` and `uapki_session_process` are declared in uapki-sessions-export.h; `process` works with the global session, an application that uses only `process` and `json_free` needs no changes.
- 2026-09-30 Shared memory: one copy of the certificate and CRL caches for any number of sessions - `uapki_session_shared_memory_create`, `uapki_session_shared_memory_free`, `uapki_session_shared_memory_process`. The last one accepts the cache methods only, another method returns `NOT_ALLOWED`.
- 2026-09-30 The error codes `INVALID_SESSION` (0x101D) and `INVALID_SHARED_MEMORY` (0x101E) - an invalid handle.
- 2026-09-30 One storage is open and one key is selected in a session; different sessions open their storages independently and work in parallel.
- 2026-09-30 The provider libraries are loaded once per process and shared by the sessions; the parameters of a provider are applied by the session that loads it first.
- 2026-09-30 DEINIT in the last initialized session releases the global state of the crypto library; after that the library can be initialized again.
- 2026-10-13 A trusted list added by a session with a shared memory is applied to the shared memory and is in effect for all its sessions.
- 2026-12-30 The shared memory accepts the methods SEARCH_CERTS and REMOVE_TRUST_LIST too.
- 2026-12-30 When the same certificate is in a session and in its shared memory and the one of the session is not trusted, the entry of the shared memory is used, with the trust and the services of a trusted list.

### Storages and tokens

- 2026-12-30 PKCS11 provider: `storage` of OPEN is a serial number ("3100011"), the name of a PKCS #11 library with the serial number ("sisp11://3100011"), or the name of a library with the address of a network crypto module and the partition number ("sisp11://10.0.0.5:3").
- 2026-12-30 PKCS11 provider: if the connection to a crypto module is not established or is lost, the methods return `RET_CM_CONNECTION_ERROR`; the library does not reconnect.
- 2026-12-30 PKCS11 provider: a PKCS #11 library is loaded from the library search paths of the operating system or, if it is not there, from the directory of the uapki file.
- 2026-12-30 PROVIDERS: `modules` - the PKCS #11 libraries of the PKCS11 provider and their data; STORAGES and OPEN: `module` - the library the storage is found through.
- 2026-12-14 OPEN: `certsNotRead` - the number of certificates on the storage that could not be read; the storage is opened, they are skipped.
- 2026-12-30 KEYS, SELECT_KEY: `presence` - the confirmation a key needs before each operation ("BUTTON", "BUTTON_EACH", "CONFIRM"); the KEY_STATE method tells whether the key will perform the operation now.
- 2026-12-30 PIV slots: `piv` in the result of OPEN; `pivSlot` ("9A", "9C", "9D", "9E") in CREATE_KEY, KEYS and SELECT_KEY. ADD_CERT with `storage` = true writes the certificate of a key of a slot to this slot, DELETE_KEY frees the slot.
- 2026-12-30 REMOVE_CERT with `storage` = true removes exactly the certificate given by `certId` or `bytes`; other certificates of the same key stay in the storage.
- 2026-12-30 PKCS11 provider: a key with the algorithm EdDSA, ML-DSA, SLH-DSA or DSTU 9212 signs the data itself, which the PKCS #11 library is given whole; a ready message representative for ML-DSA and DSTU 9212 is signed through a library with the function SIS_SignMulti, with another library `UNSUPPORTED_ALG` is returned.
- 2026-12-30 PKCS11 provider: an ML-KEM or DSTU 8961 key decapsulates on the device (C_DecapsulateKey of PKCS #11 3.2).
- 2026-12-30 PKCS11 provider: X25519 and X448 keys - the shared secret is computed by the device (CKM_ECDH1_DERIVE); SLH-DSA keys - if the device has the mechanism CKM_SLH_DSA.
- 2026-10-13 PKCS11 and PKCS12 providers: RSASSA-PSS signing; the PKCS11 provider offers it for a key if the token has the mechanism.

### Wrappers

- 2026-09-30 .NET (integration/Net): `Uapki` is an instance class - every instance is a session, `Uapki.Global` is the global instance, `Uapki.CreateSharedMemory` makes a shared memory. The static methods of 2.x became instance methods: `Uapki.Global` replaces `Uapki` in the calls.
- 2026-09-30 Java (integration/Java): a port of the .NET wrapper - the package com.specinfosystems.uapki, Java 17 or later, sessions and shared memory.
- 2026-10-09 .NET, Java: `SignDetached`, `SignFilesDetached` and `VerifyDetached` (Java: `signDetached`, `signFilesDetached`, `verifyDetached`) - one call, no disk writes; the methods Verify(string) and SignFiles are removed.
- 2026-12-30 .NET, Java: the class `Cmp` is removed, the certificates are searched for by `SearchCerts` (`searchCerts`) - the SEARCH_CERTS method of the library.
- 2026-12-30 Go (integration/Go): a new typed wrapper with sessions (`NewSession`, `NewSharedMemory`), the module path ends with /v3, Go 1.26 or later; the API of the wrapper of 2.x is not kept.
- 2026-12-30 Node.js (integration/Node.js): a typed package in TypeScript, Node.js 22.12 or later; it loads the library uapki itself as an add-on (Node-API), the separate add-on integration/Node.js/napi is removed.
- 2026-12-30 Python (integration/Python) and PHP (integration/PHP): typed wrappers - Python 3.11 or later; PHP 8.3 or later with the extension FFI.
- 2026-12-30 integration/api/uapki-api.json describes the JSON API; the types and the methods of the wrappers for Python, Node.js, Go and PHP are generated from it (generate.py).

### Platforms and build

- 2026-09-30 The minimum versions of the operating systems are those of the system entropy source: Windows Vista / Server 2008 (BCryptGenRandom), Linux 3.17 and Android 9 (getrandom), macOS 10.12 and FreeBSD 12 (getentropy), iOS 10 (CCRandomGenerateBytes), WebAssembly with Web Crypto API. There is no fallback source such as /dev/urandom; a CPU jitter entropy source is used besides the system one.
- 2026-09-30 CMake: `UAPKI_VERSION_SUFFIX` in library/CMakeLists.txt is the suffix of the version strings, empty for a release.
- 2026-10-08 CMake: the library is built as a part of another CMake project (add_subdirectory).
- 2026-10-08 The directory apps: tsp-checker, ocsp-checker, gost34311 and kupyna256; they call uapkic and uapkif as separate libraries.
- 2026-12-30 uapki-hostapp is in apps/hostapp (library/hostapp in 2.0.x).
- 2026-12-30 CMake: `UAPKI_BUILTIN_LIBS` and `UAPKI_BUILTIN_PROVIDERS` (ON by default) build uapkic, uapkif and the providers cm-pkcs12 and cm-pkcs11 into uapki; uapkic and uapkif are also built as separate libraries for the tests and the applications in apps.
- 2026-12-30 Android: the library exports only `process`, `json_free`, `set_jni` and the functions uapki_session_*.
- 2026-12-30 WebAssembly: the provider cm-pkcs12 is a part of uapki as in the other builds, the provider cm-pkcs11 is absent.
- 2026-12-30 libcurl is not needed to build or to run the library: the directory library/common/curl with the prebuilt libraries is removed.

### In 2.0.18 - 2.0.20 as well

These changes were made during the development of 3.0 and are in the last versions of 2.0.x too.

- 2026-10-13 Trusted lists (ETSI TS 119 612): the methods ADD_TRUST_LIST and LIST_TRUST_LISTS, `trustListCache` of INIT (`path`, `trustListSignerCerts`), the fields `trusted`, `trustListSigner` and `trustServices` of CERT_INFO. A certificate chain ends at the first certificate trusted at the time the trust is decided for.
- 2026-10-13 REMOVE_CERT: a certificate trusted at the initialization is not removed, the error is `CERT_TRUSTED_NOT_REMOVABLE`.
- 2026-10-13 INIT: a repeated call returns the error `ALREADY_INITIALIZED` and, in the `parameters` field of the result, the parameters the library was initialized with.
- 2026-10-24 VERIFY: an OCSP responder given by name is the certificate with this name whose key verifies the signature of the response.
- 2026-10-24 VERIFY: certificateRefs and revocationRefs that cannot be decoded do not stop the validation, they are not used; the warnings are "THE CERTIFICATE REFERENCES ARE NOT DECODED AND ARE NOT USED" and "THE REVOCATION REFERENCES ARE NOT DECODED AND ARE NOT USED".
- 2026-10-24 HTTP: redirects are followed, up to 5.
- 2026-10-24 Trusted lists are recommended for signature validation, see "Trusted lists and the speed of validation" in the manual.
- 2026-10-26 VERIFY: an OCSP responder whose certificate is not issued by the key of the CA of the certificate is recognized if it is an OCSP service of a trusted list of the same provider and its certificate is issued by a CA service of this provider - `responderByTrustList`, the warning "THE OCSP RESPONDER IS AUTHORIZED BY A TRUSTED LIST, NOT BY THE KEY OF THE CA"; `tspId` of TRUST_SERVICE is the registration identifier of the provider.
