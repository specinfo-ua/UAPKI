/*
 * Copyright (c) 2026, The UAPKI Project Authors.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are
 * met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef DOC_VERIFY_H
#define DOC_VERIFY_H

#include "uapki-ns.h"
#include "archive-timestamp-helper.h"
#include "archive-timestamp-v3.h"
#include <memory>
#include "cer-store.h"
#include "cert-validator.h"
#include "content-hasher.h"
#include "crl-store.h"
#include "ocsp-helper.h"
#include "signature-format.h"
#include "signeddata-helper.h"
#include "tsp-helper.h"
#include "verify-status.h"
#include "xades-signature.h"
#include "parson.h"


namespace UapkiNS {

namespace Doc {

namespace Verify {

using CertChainItem = CertValidator::CertChainItem;
using CertEntity = CertValidator::CertEntity;
using DataSource = CertValidator::DataSource;
using ExpectedCertItem = CertValidator::ExpectedCertItem;
using ExpectedCrlItem = CertValidator::ExpectedCrlItem;
using ResultValidationByCrl = CertValidator::ResultValidationByCrl;
using ResultValidationByOcsp = CertValidator::ResultValidationByOcsp;

enum class ValidationStatus : uint32_t {
    UNDEFINED       = 0,
    INDETERMINATE   = 1,
    TOTAL_FAILED    = 2,
    TOTAL_VALID     = 3
};  //  end enum ValidationStatus


//  The revocation data of SignedData.crls (baseline B-LT, ETSI EN 319 122-1; OCSP responses - RFC 5940), read once for all the signatures
struct SignedDataRevocation {
    VectorBA    crls;
    VectorBA    ocspVals;           //  BasicOCSPResponse
    std::vector<std::shared_ptr<Ocsp::OcspHelper>>
                ocspHelpers;        //  ocspVals parsed, nullptr - one is not decoded
    bool        isStored;           //  The CRLs are in the store
    bool        hasNotDecodedCrl;
    //  For the indexes of the archive time-stamps, the certificates of the SignedData as well
    std::shared_ptr<Pkcs7::AtsV3::HashesByAlgo>
                certHashes, crlHashes;

    SignedDataRevocation (void)
        : isStored(false), hasNotDecodedCrl(false)
        , certHashes(std::make_shared<Pkcs7::AtsV3::HashesByAlgo>()), crlHashes(std::make_shared<Pkcs7::AtsV3::HashesByAlgo>()) {}
};

class VerifiedSignerInfo;

struct AttrTimeStamp {
    SmartBA     encoded;            //  the token as it is in the signature
    Tsp::TsTokenParser
                tsTokenParser;
    Pkcs7::SignedDataParser::SignerInfo
                signerInfo;
    std::string policy;
    std::string hashAlgo;
    SmartBA     hashedMessage;
    uint64_t    msGenTime;
    Cert::CerItem*
                cerSigner;
    DigestVerifyStatus
                statusDigest;
    SignatureVerifyStatus
                statusSignature;
    //  The token names the certificate of its TSA it is verified with: ESSCertID (RFC 3161, 2.4.2), ESSCertIDv2 (RFC 5816)
    DataVerifyStatus
                statusEssCert;
    //  The certificate of the TSA, its path and revocation status at the time of the time-stamp. UNDEFINED - not
    //  validated (the validation type STRUCT); VALID - the time-stamp is used
    DataVerifyStatus
                statusCertificate;
    //  The validation of the certificate of the TSA (ETSI EN 319 102-1, 5.4) and why the time-stamp is not used
    std::shared_ptr<VerifiedSignerInfo>
                tsaInfo;
    std::vector<std::string>
                reasons;
    int         error;
    //  The attribute value is not a time-stamp token that can be parsed: the time-stamp is as if absent
    bool        parseFailed;
    //  An archive-time-stamp-v3 without a hash index in its token: it cannot be validated
    bool        noHashIndex;
    //  archive-time-stamp of TS 101 733, 6.4.1 (id-aa-ets-archiveTimestampV2), not archive-time-stamp-v3
    bool        isV2;
    //  isV2: the unsigned attributes that are not hashed - this time-stamp and the later ones
    std::vector<bool>
                excludedAttrs;
    //  The position of the attribute in unsignedAttrs (XAdES: of the property in Xades::Signature::timeStamps)
    size_t      attrIndex;

    AttrTimeStamp (void);
    ~AttrTimeStamp (void);

    bool isPresent (void) const;
    //  The token is right: the message imprint, the signature, the certificate it names
    bool isCryptoValid (void) const;
    //  The time-stamp is used: it is right and its TSA is trusted. Else it is ignored as if absent (ETSI EN 319 102-1,
    //  5.5.4, step 3 b), 5.6.3.4, step 5 d))
    bool isUsable (void) const;
    //  ats-hash-index-v3 (ATSHashIndexV3) of an archive-time-stamp-v3 (EN 319 122-1, 5.5.2), nullptr if absent
    const ByteArray* getAtsHashIndexV3 (void) const;
    //  The hash index of an archive-time-stamp-v3 in its token: ats-hash-index-v3 (EN 319 122-1) or
    //  ats-hash-index (TS 101 733), nullptr if absent
    const ByteArray* getAtsHashIndex (
        Pkcs7::AtsV3::IndexType& indexType
    ) const;
    int parse (
        const ByteArray* baEncoded
    );
    //  TSTInfo is the content the TSA signed (its hash is the messageDigest of the token)
    int verifyTstInfo (void);
    int verifyDigest (
        ContentHasher& contentHasher,
        const bool isDigest = false
    );

};  //  end struct AttrTimeStamp


struct CadesXlInfo {
    bool        isPresentCertRefs;
    bool        isPresentRevocRefs;
    bool        isPresentCertVals;
    bool        isPresentRevocVals;
    std::vector<OtherCertId>
                certRefs;
    VectorBA    certValues;
    AttributeHelper::RevocationRefsParser
                revocationRefsParser;
    AttributeHelper::RevocationValuesParser
                revocationValuesParser;
    DigestVerifyStatus
                statusCertRefs;
    DigestVerifyStatus
                statusRevocationRefs;   //  complete-revocation-references against the CRLs and OCSP responses known
    std::vector<DigestVerifyStatus>
                statusesCertRefs;

    CadesXlInfo (void);

    bool isPresentCadesC (void) const {
        return (isPresentCertRefs && isPresentRevocRefs);
    }
    bool isPresentCadesXL (void) const {
        return (isPresentCertVals && isPresentRevocVals);
    }
    int parseCertValues (
        const ByteArray* baValues
    );
    int parseCertificateRefs (
        const ByteArray* baValues
    );
    int parseRevocationRefs (
        const ByteArray* baValues
    );
    int parseRevocationValues (
        const ByteArray* baValues
    );
    int verifyCertRefs (
        Cert::CerStore* cerStore
    );

};  //  end struct CadesXlInfo


//  The validation policy of the validation type FULL-ETSI: the constraints the library can apply. A named policy
//  or the values given in the request (then the policy is "custom", based on a named one)
//  A cryptographic constraint: a hash algorithm ("SHA1"...) or a key of a family ("RSA", "EC") shorter than
//  keySizeBelow bits is reliable until msEnd. withdrawn: the algorithm is taken out of use by a decision of
//  a regulator, it is not weak - only a certificate issued after the date does not meet the constraint, a signature
//  or a time-stamp made after it gives a warning
struct CryptoRule {
    static const uint32_t ANY_KEY_SIZE = 0xFFFFFFFF;

    std::string algorithm;
    uint32_t    keySizeBelow;   //  0 - a hash algorithm, ANY_KEY_SIZE - all the keys of the family
    uint64_t    msEnd;          //  0 - no end date
    bool        withdrawn;
};

//  The constraints of the library: ETSI TS 119 312 V1.5.1 (tables 1, 6), the end dates of the algorithms it lists
//  no more - as in its earlier versions and in ETSI TS 102 176-1; GOST 34.311 - withdrawn in Ukraine
std::vector<CryptoRule> defaultCryptoRules (void);

enum class CryptoLevel : uint32_t {
    OFF     = 0,
    WARNING = 1,
    FAIL    = 2
};

struct ValidationPolicy {
    static const char* NAME_UKRAINE_DEFAULT;
    static const char* NAME_ETSI_STRICT;
    static const char* NAME_CUSTOM;
    //  revocationFreshness, seconds; the maximum - 24 hours (ETSI TS 119 172-4, REQ-4.2-03 c) ii))
    static const uint32_t REVOCATION_FRESHNESS_MAX = 86400;

    std::string name;
    std::string basedOn;                        //  of a custom policy
    bool        hasRevocationFreshness;         //  the policy gives the maximum accepted revocation freshness (ETSI
                                                //  EN 319 102-1, 5.2.5.4, step 1); a named policy does not
    uint32_t    revocationFreshness;            //  hasRevocationFreshness: seconds; the revocation data of every
                                                //  certificate is issued later than this before the best signature
                                                //  time, 0 - not before it (NOTE 2); else TRY_LATER
    bool        freshnessFromSignatureTime;     //  without revocationFreshness, of revocation data without nextUpdate:
                                                //  it is issued not before the best signature time; false - an
                                                //  allowance of UkraineDefault: within INIT ocsp.maxFreshness before it
    bool        tsaAdditionalKeyPurposes;       //  a TSA certificate may have key purposes besides id-kp-timeStamping
    bool        caRemovesExpiredCerts;          //  see VerifyOptions::caRemovesExpiredCerts
    bool        chainModel;                     //  the past validation: the revocation of a CA certificate moves the
                                                //  control time only if the reason is a compromise or is not given
                                                //  (5.6.2.2.4, the chain model); false - the shell model
    CryptoLevel cryptoLevel;                    //  the cryptographic constraints (ETSI EN 319 102-1, 5.2.8.4.1): not
                                                //  applied, reported as warnings, or change the result
    std::vector<CryptoRule>
                cryptoRules;
    uint32_t    timeStampDelay;                 //  minutes; the claimed signing time plus the delay must be after the
                                                //  time of the signature time-stamp (ETSI EN 319 102-1, 5.5.4,
                                                //  step 5); 0 - the policy does not specify a delay
    bool        pastValidationByPoe;            //  the past validation of ETSI EN 319 102-1, 5.6: a signature is accepted
                                                //  when it is proven to have existed at the time its path can be
                                                //  validated at (the control time: the trust anchor sunset date, the
                                                //  revocation of a CA, the end of an algorithm), with the proofs of
                                                //  existence of the certificates and revocation data the path needs;
                                                //  false - an allowance of UkraineDefault: the path is validated at
                                                //  the best signature time
    bool        tsaTrustByProofOfExistence;     //  the TSA of a time-stamp must be trusted at a time proven apart from
                                                //  the time-stamp (a later time-stamp over it, else the validation
                                                //  time; ETSI EN 319 102-1, 5.2.6.4 and 5.6.2); false - an allowance
                                                //  of UkraineDefault: at the time of the time-stamp, by RFC 3161,
                                                //  section 4, items 1 and 2 - a time-stamp made before its TSA was
                                                //  taken out of service stays valid unless the key of the TSA is
                                                //  compromised or the certificate is revoked with no reason given
    bool        checkCriticalExtensions;        //  see VerifyOptions::checkCriticalExtensions; false - reported, the
                                                //  result is not changed
    bool        signerNonRepudiation;           //  the signing certificate must have the key usage nonRepudiation

    ValidationPolicy (void)
        : name(NAME_UKRAINE_DEFAULT)
        , hasRevocationFreshness(false)
        , revocationFreshness(0)
        , freshnessFromSignatureTime(false)
        , tsaAdditionalKeyPurposes(true)
        , caRemovesExpiredCerts(false)
        , chainModel(false)
        , cryptoLevel(CryptoLevel::WARNING)
        , cryptoRules(defaultCryptoRules())
        , timeStampDelay(0)
        , pastValidationByPoe(false)
        , tsaTrustByProofOfExistence(false)
        , checkCriticalExtensions(false)
        , signerNonRepudiation(false)
    {}
    bool isCustom (void) const {
        return (name == NAME_CUSTOM);
    }
    //  The freshness of the policy; maxFreshness - INIT ocsp.maxFreshness
    CertValidator::Freshness freshness (const uint32_t maxFreshness) const {
        if (hasRevocationFreshness) return { true, revocationFreshness };
        return { false, freshnessFromSignatureTime ? 0 : maxFreshness };
    }
    //  The constraint of a hash algorithm, or of a key of a family (isKey) with this size - the most exact one; nullptr - no end date
    const CryptoRule* findCryptoRule (
        const std::string& algorithm,
        const uint32_t bits,
        const bool isKey
    ) const;
    //  The values of a named policy; false - there is no such policy
    bool setNamed (const std::string& policyName) {
        if (policyName == NAME_UKRAINE_DEFAULT) {
            *this = ValidationPolicy();
        }
        else if (policyName == NAME_ETSI_STRICT) {
            //  ETSI EN 319 102-1 without the allowances of UkraineDefault (the trust in a TSA at the time of its
            //  time-stamp is the one of RFC 3161, section 4; here it needs a proof of existence): an unknown critical extension makes
            //  a certificate unusable (RFC 5280, 4.2), a TSA certificate has only id-kp-timeStamping (RFC 3161, 2.3), revocation data
            //  issued after a certificate expired does not prove it was not revoked (5.2.6.4, NOTE 4), revocation data without
            //  nextUpdate is issued not before the best signature time (5.2.5.4, NOTE 1, 2)
            *this = ValidationPolicy();
            freshnessFromSignatureTime = true;
            checkCriticalExtensions = true;
            tsaAdditionalKeyPurposes = false;
            caRemovesExpiredCerts = true;
            tsaTrustByProofOfExistence = true;
            pastValidationByPoe = true;
            cryptoLevel = CryptoLevel::FAIL;
        }
        else {
            return false;
        }
        name = policyName;
        return true;
    }
};  //  end struct ValidationPolicy


struct VerifyOptions {
    enum class ValidationType : uint32_t {
        UNDEFINED   = 0,
        STRUCT      = 1,
        CHAIN       = 2,
        FULL        = 3,
        FULL_ETSI   = 4     //  as FULL, the report by ETSI EN 319 102-1 and ETSI TS 119 102-2 (api/verify-etsi.cpp)
    };  //  end enum ValidationType

    ValidationType
                validationType;
    bool        onlyCrl;
    int         verifySignerInfoIndex;
    HashAlg     digestAlgo;                 //  isDigest: the algorithm of the given digest, HASH_ALG_UNDEFINED - not told
    bool        checkCriticalExtensions;    //  unknown critical extensions make a certificate unusable (RFC 5280, 4.2)
    bool        caRemovesExpiredCerts;      //  the CAs remove the expired certificates from the revocation data
                                            //  (RFC 5280, 3.3), see CertValidator::revocationCoversCert()
    uint64_t    msProvidedPoe;              //  FULL-ETSI: the time the caller attests the signature with all its
                                            //  objects existed at (a proof of existence given as an input); 0 - none
    uint64_t    revocationMinThisUpdate;    //  AUGMENT_CMS: the cached/stored revocation data issued before is obtained
                                            //  again, for a signature without revocation data; 0 - no requirement
    bool        noRequestsWithoutAnchor;    //  VERIFY: nothing is requested from the network for a path without a trust
                                            //  anchor, its status is told by the data of the document and of the caches
    ValidationPolicy
                policy;                     //  FULL-ETSI

    VerifyOptions (void)
        : validationType(ValidationType::UNDEFINED)
        , onlyCrl(false)
        , verifySignerInfoIndex(-1)
        , digestAlgo(HASH_ALG_UNDEFINED)
        , checkCriticalExtensions(false)
        , caRemovesExpiredCerts(false)
        , msProvidedPoe(0)
        , revocationMinThisUpdate(0)
        , noRequestsWithoutAnchor(false)
    {}

};  //  end struct VerifyOptions


//  What a CRL or an OCSP response tells about a certificate
struct RevocationInstance {
    const ByteArray*
                baData;
    const Cert::CerItem*
                cerSigner;
    HashAlg     signHashAlgo;
    uint64_t    msIssued;
    uint64_t    msNextUpdate;   //  0 - the data has none
    bool        isRevoked;
    uint64_t    msRevoked;
    UapkiNS::CrlReason
                reason;
};  //  end struct RevocationInstance


class VerifiedSignerInfo : public CertValidator::CertValidator {
    struct ListAddedCerts {
        std::vector<Cert::CerItem*> certValues;    //  Certs from attribute certValues
        std::vector<Cert::CerItem*> fromOnline;    //  Certs from OCSP-response
        std::vector<Cert::CerItem*> fromSignature; //  All certs from SignerInfo (including OCSP/TSP-response)
    };  //  end struct ListAddedCerts

    bool        m_IsDigest;
    HashAlg     m_GivenDigestAlgo;      //  isDigest: the algorithm of the given digest, HASH_ALG_UNDEFINED - not told
    int         m_LastError;
    bool        m_NotProcessed;     //  the verification of this signature stopped with m_LastError
    bool        m_TsaTrustByPoe;        //  see ValidationPolicy::tsaTrustByProofOfExistence
    uint64_t    m_TimeStampOrderToleranceUs;    //  the accuracy of a time-stamp token without it (INIT: timeStampOrderTolerance)
    Pkcs7::SignedDataParser::SignerInfo
                m_SignerInfo;
    Cert::CerItem*
                m_CerSigner;
    ValidationStatus
                m_ValidationStatus;
    SignatureVerifyStatus
                m_StatusSignature;
    DigestVerifyStatus
                m_StatusMessageDigest;
    uint64_t    m_SigningTime;
    std::vector<EssCertId>
                m_EssCerts;
    DataVerifyStatus
                m_StatusEssCert;
    bool        m_IsAlgorithmsProtected;    //  the algorithms are the ones of the algorithm protection attribute, if it is present
    std::string m_SigPolicyId;
    std::vector<std::string>
                m_ChainWarnings;
    //  The revocation data of the signature not used for a certificate (not valid, not fresh, issued after it expired):
    //  a warning and an error only if its status is not determined from other data
    struct UnusedRevocationData {
        const CertChainItem*
                    chainItem;
        std::string warning;
        int         error;
    };
    std::vector<UnusedRevocationData>
                m_UnusedRevocationData;
    std::map<const CertChainItem*, std::shared_ptr<ResultValidationByOcsp>>
                m_StaleHolds;           //  setStatusByStaleHold()
    std::map<const CertChainItem*, std::vector<RevocationInstance>>
                m_RevocationInstances;  //  collectRevocationInstances()
    bool        m_IsTrustedNowFirst;    //  setTrustedNowFirst()
    bool        m_IsNewerDataNotObtained;   //  setNewerDataNotObtained()
    uint64_t    m_KnownTime;            //  setKnownTime()
    //  The OCSP responses of the signature, parsed (setRevocationValuesForChain)
    struct OcspValue;
    mutable std::shared_ptr<std::vector<OcspValue>>
                m_OcspValues;
    //  The certificates and crls of the SignedData as they are in the signature (CAdES)
    const VectorBA*
                m_SdataCertsEncoded;
    const VectorBA*
                m_SdataCrlsEncoded;
    //  The SignedData of the signature: its octets are hashed by archive-time-stamp (verifyArchiveTimeStamp)
    const Pkcs7::SignedDataParser*
                m_SdataParser;
    std::shared_ptr<SignedDataRevocation>
                m_SdataRevocation;
    mutable Pkcs7::AtsV3::HashCache
                m_IndexHashes;
    VectorBA    m_TsCrls;               //  CRLs of the validation data of the TSUs (in their time-stamp tokens)
    VectorBA    m_TsOcspVals;           //  BasicOCSPResponse of the validation data of the TSUs
    //  All the time-stamps, of several authorities as well. The archive ones: CAdES - by their times (the unsigned
    //  attributes are a SET OF, their order tells nothing), XAdES - in document order
    std::vector<std::shared_ptr<AttrTimeStamp>>
                m_ContentTSs;
    std::vector<std::shared_ptr<AttrTimeStamp>>
                m_SignatureTSs;
    std::vector<std::shared_ptr<AttrTimeStamp>>
                m_ArchiveTSs;
    CadesXlInfo m_CadesXlInfo;
    //  The validation of the certificate of a TSA: the signature the time-stamp is of, the time the TSA has to be
    //  trusted at (0 - now), the time a later time-stamp proves the token existed at (0 - none)
    const VerifiedSignerInfo*
                m_Owner;
    uint64_t    m_TrustTime;
    uint64_t    m_ProvenTime;
    Pkcs7::ArchiveTs3Helper
                m_ArchiveTsHelper;
    SignatureFormat
                m_SignatureFormat;
    bool        m_IsValidSignatures;
    bool        m_IsValidDigests;
    uint64_t    m_BestSignatureTime;
    std::vector<CertChainItem*>
                m_CertChainItems;
    ListAddedCerts
                m_ListAddedCerts;
    Xades::Signature*
                m_Xades;            //  a signature of an XML document: XAdES, XML Signature

public:
    VerifiedSignerInfo (void);
    ~VerifiedSignerInfo (void);

    int init (
        LibraryConfig* iLibConfig,
        Cert::CerStore* iCerStore,
        Crl::CrlStore* iCrlStore,
        const bool isDigest
    );
    int addCertChainItem (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        CertChainItem** certChainItem
    );
    int addCertChainItem (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        CertChainItem** certChainItem,
        bool& isNewItem
    );
    //  The issuance time of the revocation data the certificate signed: producedAt of an OCSP response
    //  (certEntity OCSP), thisUpdate of a CRL (certEntity CRL), of the latest of the data used; 0 - none. The validity
    //  period and the revocation status of such a certificate are checked for this time, not for the validation time
    //  (ETSI EN 319 102-1, 5.2.6.4)
    uint64_t getTimeOfStatusData (
        const CertEntity certEntity,
        const Cert::CerItem* cerItem
    ) const;
    //  The certificate or one of its issuers is trusted at the time
    bool hasTrustedPath (
        const Cert::CerItem* cerItem,
        const uint64_t msTime
    ) const;
    int addSignerOfStatusToChain (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        const uint64_t validateTime
    );
    int addCrlCertsToChain (
        const uint64_t validateTime
    );
    int addOcspCertsToChain (
        const uint64_t validateTime
    );
    int buildCertChain (void);
    //  The path built by buildCertChain() ends at a certificate that is trusted at the time of the path, and every
    //  certificate before it is signed by the next one: a certificate that only names a trusted issuer has no trust anchor
    bool pathHasTrustAnchor (void) const;
    int certValuesToStore (void);
    //  The CRLs of the signature (revocation-values, SignedData.crls) go to the cache the same way as ADD_CRL
    int crlValuesToStore (void);
    //  The revocation data of SignedData.crls (CRLs and OCSP responses, RFC 5940)
    void setSignedDataRevocation (
        const std::shared_ptr<SignedDataRevocation>& sdataRevocation
    );
    //  The revocation values the signature has: attributes (TS 101 733 XL) or SignedData.crls (EN 319 122-1 B-LT)
    bool hasRevocationValues (void) const {
        return m_CadesXlInfo.isPresentCadesXL() || !m_SdataRevocation->crls.empty() || !m_SdataRevocation->ocspVals.empty();
    }
    //  Any revocation data to tell the status by, also of the time-stamp tokens (EN 319 122-1, A.1.2.2) and without certificate-values (A.1.1.2:
    //  the certificates of SignedData.certificates are not repeated there)
    bool hasRevocationData (void) const {
        const AttributeHelper::RevocationValuesParser& values = m_CadesXlInfo.revocationValuesParser;
        return hasRevocationValues() || !values.getCrlVals().empty() || !values.getOcspVals().empty() || !m_TsCrls.empty() || !m_TsOcspVals.empty();
    }
    bool isPresentCadesC (void) const {
        return m_CadesXlInfo.isPresentCadesC();
    }
    //  The attributes of the validation data of TS 101 733 (C, X-L): they are not in B-LT/B-LTA (EN 319 122-1, table 1)
    bool hasCadesXlAttributes (void) const {
        return m_CadesXlInfo.isPresentCertRefs || m_CadesXlInfo.isPresentRevocRefs ||
            m_CadesXlInfo.isPresentCertVals || m_CadesXlInfo.isPresentRevocVals;
    }
    int verifyRevocationRefs (void);
    void determineSignFormat (void);
    //  The validation data of the signature (certificates and revocation data) is enough for every certificate
    //  of the chains: signer, CAs, TSUs, OCSP responders and CRL signers without id-pkix-ocsp-nocheck
    //  (EN 319 122-1 5.5.1, table 1 o; as EU DSS). After FULL validation and detectCertSources()
    //  onlySignerPath: of the signing certificate and the CA certificates of its path (TS 101 733, 6.2.2, 6.3.4)
    bool hasCompleteValidationData (const bool onlySignerPath) const;
    //  The level by the validation data, as EU DSS: B-LT and B-LTA without the complete validation data are T,
    //  CAdES-XL and CAdES-A without the data of the path of the signer - C (with the references) or T.
    //  The data was obtained elsewhere: not a warning
    void lowerSignFormatByValidationData (void);
    const char* getValidationStatus (void) const;
    bool isTotalValid (void) const {
        return (m_ValidationStatus == ValidationStatus::TOTAL_VALID);
    }
    std::vector<std::string> getWarningMessages (void) const;
    void addWarning (
        const std::string& warning
    );
    //  Newer revocation data than the signature has is not obtained (refresh_cert_status); of the TSA of a time-stamp that
    //  is used it is told with the signature
    void setNewerDataNotObtained (void) {
        m_IsNewerDataNotObtained = true;
    }
    bool isNewerDataNotObtained (void) const {
        return m_IsNewerDataNotObtained;
    }
    //  The valid time-stamps that do not keep the order content - signature - archive time-stamps (ETSI
    //  EN 319 102-1, 5.5.4, step 4 e): what is before what, empty if the order is kept, see the definition
    //  isArchive - the order of the archive time-stamps (a remark), else of the content and the signature ones (ETSI EN 319 102-1,
    //  5.5.4, step 4 e))
    std::vector<std::string> getTimeStampOrderFailures (
        const bool isArchive
    ) const;
    int parseAttributes (void);
    int setRevocationValuesForChain (
        const uint64_t validateTime
    );
    //  The status of one more certificate (of a signer of revocation data) by the OCSP responses of the signature
    void setStatusBySignatureData (
        CertChainItem& chainItem,
        const uint64_t validateTime
    );
    //  The status by an OCSP response gives way to a CRL already known and issued later
    void setStatusByNewerCrl (
        CertChainItem& chainItem,
        const uint64_t validateTime
    );
    void setGivenDigestAlgo (const HashAlg digestAlgo) {
        m_GivenDigestAlgo = digestAlgo;
    }
    //  The past validation of the policy (ETSI EN 319 102-1, 5.6.2.2.4, step 2 a)) selects among all the revocation data of the signature
    //  about a certificate, not only the one its status is taken from
    void collectRevocationInstances (void);
    const std::vector<RevocationInstance>& getRevocationInstances (
        const CertChainItem& chainItem
    ) const;
    //  The past validation: a path to an anchor trusted now is taken before one whose anchor is not trusted any more (5.2.6.4, step 3)
    void setTrustedNowFirst (const bool isTrustedNowFirst) {
        m_IsTrustedNowFirst = isTrustedNowFirst;
    }
    //  The time the signature with all its objects is known to have existed at without its time-stamps: the validation time or the
    //  earlier one the caller attests
    void setKnownTime (const uint64_t msTime) {
        m_KnownTime = msTime;
    }
    uint64_t getKnownTime (void) const {
        return m_KnownTime;
    }
    void setStatusByStaleHold (
        CertChainItem& chainItem
    );
    //  The issuers of a certificate of the chain one after another
    std::vector<const CertChainItem*> issuersOf (
        const CertChainItem& chainItem
    ) const;
    //  The certificate of the signer or of its issuers, not of a signer of revocation data
    bool isOfSignerPath (
        const CertChainItem& chainItem
    ) const;
    //  A CA certificate of the path is revoked, and there is another path without it: the one built is dropped with its
    //  statuses, buildCertChain() takes the other one. false - the path stays. The counts - what was expected before the path
    bool dropRevokedPath (
        const size_t cntExpectedCerts,
        const size_t cntExpectedCrls
    );
    //  The signer of the revocation data used (an OCSP responder, a CRL signer): what it says is trusted when its
    //  certificate was not revoked at the time the data was issued. Revoked later for a compromise, or with no reason
    //  given - who has the key can make a response with an earlier date: the data must be proven to exist before the
    //  revocation by an archive time-stamp
    enum class StatusSigner : uint32_t {
        TRUSTED         = 0,
        NOT_DETERMINED  = 1,
        REVOKED         = 2,
        COMPROMISED     = 3
    };
    StatusSigner checkStatusSigner (
        const CertChainItem& chainItem
    ) const;
    //  What a signer of revocation data that is revoked, or whose key may be compromised, says proves nothing: it is not used any
    //  more; the certificates whose status it tells - the status is to be told by other data
    std::vector<CertChainItem*> excludeUntrustedSigners (void);
    //  The signers excluded that nothing in the chain needs are not shown
    void removeUnusedSigners (void);
    //  A certificate that is not found is needed for the result (not only a responder of an OCSP response)
    bool isExpectedCertNeeded (void) const;
    int tspCertToStore ();
    int tspValidationData (
        AttrTimeStamp& attrTS
    );
    //  For the validation of the certificate of the TSA of a time-stamp: with the revocation data of the signature. msLater -
    //  the time of a valid time-stamp that covers this one (0 - none)
    int initForTimeStamp (
        const VerifiedSignerInfo& owner,
        const AttrTimeStamp& attrTS,
        const uint64_t msLater
    );
    //  The signature whose revocation data are used
    const VerifiedSignerInfo& dataOwner (void) const {
        return m_Owner ? *m_Owner : *this;
    }
    //  A later archive time-stamp covers the time-stamp
    bool isCoveredBy (
        const AttrTimeStamp& attrTS,
        const AttrTimeStamp& archiveTS
    ) const;
    //  A certificate, a CRL or an OCSP response is embedded in the signature or in its time-stamp tokens
    bool hasData (
        const ByteArray* baData
    ) const;
    bool hasCrl (
        const ByteArray* baCrl
    ) const;
    //  The signature itself is not valid: its time-stamps are not validated and prove nothing
    void dropTimeStamps (void);
    void setErrorOfTimeStamps (void);
    //  An archive time-stamp made before the time-stamp is no later proof of it; the clocks of two TSAs may differ a little
    static bool isMadeBefore (
        const AttrTimeStamp& archiveTS,
        const AttrTimeStamp& attrTS
    );
    //  The time of the earliest usable archive time-stamp that covers the time-stamp; 0 - none
    uint64_t timeOfLaterTimeStamp (
        const AttrTimeStamp& attrTS
    ) const;
    //  After initForTimeStamp() and the validation: the result for the time-stamp
    void setTimeStampStatus (
        AttrTimeStamp& attrTS
    ) const;
    //  Signed before the revocation, but after the date the key of the signer is suspected to be compromised since
    //  (invalidityDate, RFC 5280, 5.3.2)
    bool isSignedAfterInvalidityDate (
        const CertChainItem& chainItem
    ) const;
    //  The certificate of the TSA, or of a CA above it that is not a trust anchor: who has the key of the CA can make a TSA
    bool isOfTsa (
        const CertChainItem& chainItem
    ) const;
    //  A time-stamp of a TSA whose key is compromised, or whose certificate is revoked with no reason given (RFC 3161, 4),
    //  is trusted only if it is proven to exist before the revocation
    bool isTsaKeyTrusted (
        const CertChainItem& chainItem
    ) const;
    //  The verification of this signature stopped with an error: the report has what was found before it.
    //  A signature value that does not verify - TOTAL-FAILED; anything the library could not process -
    //  INDETERMINATE with a remark (ETSI EN 319 102-1, 5.1.3: a status is returned for every signature)
    void setNotProcessed (
        const uint64_t validateTime,
        const int errorCode
    );
    void validateSignFormat (
        const uint64_t validateTime
    );
    void validateStatusCerts (
        const bool checkCriticalExtensions
    );
    void validateValidityTimeCerts (
        const uint64_t validateTime
    );
    //  sdataParser - the SignedData of the signature, it is used while the signature is validated
    int verifyArchiveTimeStamp (
        const Pkcs7::SignedDataParser& sdataParser,
        const ContentHasher& contentHasher
    );
private:
    int verifyOneArchiveTimeStamp (
        AttrTimeStamp& archiveTS,
        const VectorBA& certsEncoded,
        const VectorBA& crls,
        const ContentHasher& contentHasher
    );
    //  The message imprint of an archive-time-stamp (TS 101 733, 6.4.1)
    void verifyArchiveTimeStampV2Digest (
        AttrTimeStamp& archiveTS,
        const ContentHasher& contentHasher
    );
public:
    int verifyCertificateRefs (void);
    int verifyContentTimeStamp (
        ContentHasher& contentHasher
    );
    //  isOtherData - the digest the caller gave besides the content of the signature is of other data
    int verifyMessageDigest (
        ContentHasher& contentHasher,
        const bool isOtherData,
        const bool isNotCompared
    );
    int verifySignatureTimeStamp (void);
    //  signatureCerts - the certificates of the signature (a signer with the same key in other certificates)
    int verifySignedAttribute (
        const std::vector<Cert::CerItem*>& signatureCerts,
        const std::string& contentType
    );
    void selectSignerByTime (void);
    int verifySigningCertificateV2 (void);
    //  A signature of an XML document: the same data from its elements, instead of a SignerInfo with its attributes
    int parseXades (
        Xades::Signature& xadesSignature
    );
    void verifyXadesReferences (
        const Xades::ExternalContents& contents
    );
    //  keyInfoCerts - the certificates of ds:KeyInfo
    int verifyXadesSignature (
        const std::vector<Cert::CerItem*>& keyInfoCerts
    );
    int verifyXadesTimeStamps (
        const Xades::ExternalContents& contents
    );
private:
    void addXadesWarnings (void);
    Cert::CerItem* findXadesSigner (
        const std::vector<Cert::CerItem*>& keyInfoCerts
    );

public:
    //  The CRLs of the validation data in the time-stamp tokens of the signature
    const VectorBA& getTsCrls (void) const {
        return m_TsCrls;
    }
    //  All the time-stamps of a kind
    const std::vector<std::shared_ptr<AttrTimeStamp>>& getContentTSs (void) const {
        return m_ContentTSs;
    }
    const std::vector<std::shared_ptr<AttrTimeStamp>>& getSignatureTSs (void) const {
        return m_SignatureTSs;
    }
    const std::vector<std::shared_ptr<AttrTimeStamp>>& getArchiveTSs (void) const {
        return m_ArchiveTSs;
    }
    //  The one that counts: of the usable ones the latest content time-stamp and the earliest signature one; the
    //  first archive one. None is usable - the first of them, none at all - an empty one (isPresent() is false)
    const AttrTimeStamp& getContentTS (void) const;
    const AttrTimeStamp& getSignatureTS (void) const;
    const AttrTimeStamp& getArchiveTS (void) const;
    uint64_t getBestSignatureTime (void) const {
        return m_BestSignatureTime;
    }
    CadesXlInfo& getCadesXlInfo (void) {
        return m_CadesXlInfo;
    }
    //  The path of the signing certificate and the paths of the signers of revocation data
    const std::vector<CertChainItem*>& getCertChainItems (void) const {
        return m_CertChainItems;
    }
    //  The same with the paths of the TSAs of the time-stamps: every certificate once, or every item (onlyUsed - of the
    //  time-stamps that are used)
    std::vector<CertChainItem*> getUniqueChainItems (void) const;
    std::vector<CertChainItem*> getUsedChainItems (void) const;
    //  The time the certificate of the item is validated for: the best signature time, for the path of a TSA - the time
    //  of its time-stamp
    uint64_t getTimeOfChainItem (
        const CertChainItem* chainItem
    ) const;
    //  What was not found, for the TSAs of the time-stamps as well
    std::vector<const UapkiNS::CertValidator::ExpectedCertItem*> getAllExpectedCerts (void) const;
    std::vector<const UapkiNS::CertValidator::ExpectedCrlItem*> getAllExpectedCrls (void) const;
    const ListAddedCerts& getListAddedCerts (void) const {
        return m_ListAddedCerts;
    }
    ListAddedCerts& getListAddedCerts (void) {
        return m_ListAddedCerts;
    }
    AttributeHelper::RevocationRefsParser& getRevocationRefs (void) {
        return m_CadesXlInfo.revocationRefsParser;
    }
    const std::string& getSigPolicyId (void) const {
        return m_SigPolicyId;
    }
    SignatureFormat getSignatureFormat (void) const {
        return m_SignatureFormat;
    }
    //  The name of the format: a level of XAdES has the same content as the level of CAdES
    const char* getSignatureFormatName (void) const;
    Xades::Signature* getXades (void) const {
        return m_Xades;
    }
    const ByteArray* getSignerCertId (void) const {
        return (m_CerSigner) ? m_CerSigner->getCertId() : nullptr;
    }
    Pkcs7::SignedDataParser::SignerInfo& getSignerInfo (void) {
        return m_SignerInfo;
    }
    const std::vector<EssCertId>& getEssCerts (void) const {
        return m_EssCerts;
    }
    uint64_t getSigningTime (void) const {
        return m_SigningTime;
    }
    DataVerifyStatus getStatusEssCert (void) const {
        return m_StatusEssCert;
    }
    DigestVerifyStatus getStatusMessageDigest (void) const {
        return m_StatusMessageDigest;
    }
    Cert::CerItem* getCerSigner (void) const {
        return m_CerSigner;
    }
    SignatureVerifyStatus getStatusSignature (void) const {
        return m_StatusSignature;
    }
    //  The cryptographic verification failed (ETSI EN 319 102-1, 5.2.7.4 2), 4): the hash of the content does not
    //  match the message-digest attribute, or the signature value is wrong. The result is TOTAL-FAILED whatever
    //  the certificates (5.3.4 5)); not proven (no content, no signing certificate) - it is not
    bool isCryptoFailed (void) const {
        return (m_StatusMessageDigest == DigestVerifyStatus::INVALID) || (m_StatusSignature == SignatureVerifyStatus::INVALID);
    }
    //  An archive time-stamp covers the data (a certificate, a CRL, an OCSP response) embedded in the signature: by its
    //  hash index; an archive time-stamp without an index covers the signature as it is encoded
    bool archiveTimeStampCovers (
        const AttrTimeStamp& archiveTS,
        const ByteArray* baData
    ) const;
    void setTsaTrustByProofOfExistence (const bool byProofOfExistence) {
        m_TsaTrustByPoe = byProofOfExistence;
    }
    void setTimeStampOrderTolerance (const uint32_t seconds) {
        m_TimeStampOrderToleranceUs = (uint64_t)seconds * 1000000;
    }
    //  The content was given as its hash
    bool isContentDigest (void) const {
        return m_IsDigest;
    }
    void addIssuerWarnings (void);
    //  A compromise is of the key: the CAs whose key has another certificate revoked for it
    void findCompromisedKeys (void);
    //  Every OCSP response (CRL) of the signer is embedded in the signature and covered by an archive time-stamp made before the time
    bool isStatusDataProvenBefore (
        const CertEntity certEntity,
        const Cert::CerItem* cerSigner,
        const uint64_t msTime
    ) const;
    //  The status of the certificate is told by the revocation data the signature has
    bool isStatusDataOfSignature (
        const CertChainItem& chainItem
    ) const;
    //  A valid content time-stamp proves that the signature was made after it (ETSI EN 319 102-1, 5.3.4, step 4): after the revocation, or the
    //  expiration, of the certificate of the signer, whatever the other time-stamps say
    bool isSignedAfterRevocation (
        const CertChainItem& chainItem
    ) const;
    bool isSignedAfterExpiration (
        const CertChainItem& chainItem
    ) const;
    bool isNotProcessed (void) const {
        return m_NotProcessed;
    }
    int getLastError (void) const {
        return m_LastError;
    }
    bool isValidDigests (void) const {
        return m_IsValidDigests;
    }
    bool isValidSignatures (void) const {
        return m_IsValidSignatures;
    }

private:
    std::vector<OcspValue*> findOcspValues (
        const Cert::CerItem* cerSubject,
        const Cert::CerItem* cerIssuer
    ) const;
    std::shared_ptr<ResultValidationByOcsp> verifyOcspValue (
        OcspValue& ocspValue,
        Cert::CerItem* cerSubject,
        Cert::CerItem* cerIssuer,
        int& errorCode
    );
    void setStatusByOcspValues (
        CertChainItem& chainItem,
        const uint64_t validateTime
    );
    void addStatusWarnings (
        const CertChainItem& chainItem
    );
    int parseSignedAttrs (
        const std::vector<Attribute>& signedAattrs
    );
    int parseUnsignedAttrs (
        const std::vector<Attribute>& unsignedAttrs
    );
    int verifyAttrTimestamp (
        AttrTimeStamp& attrTS
    );
    int verifyTimeStampSignature (
        AttrTimeStamp& attrTS
    );
    int expectTsaCert (
        AttrTimeStamp& attrTS
    );
    void addTimeStamp (
        std::vector<std::shared_ptr<AttrTimeStamp>>& timeStamps,
        const ByteArray* baToken,
        const size_t attrIndex,
        const bool isV2
    );

};  //  end class VerifiedSignerInfo


struct VerifySignedDoc {
    LibraryConfig*
                libConfig;
    Cert::CerStore*
                cerStore;
    Crl::CrlStore*
                crlStore;
    const uint64_t
                validateTime;
    const Doc::Verify::VerifyOptions&
                verifyOptions;
    Pkcs7::SignedDataParser
                sdataParser;
    std::unique_ptr<Xades::SignedDocument>
                xades;              //  the signatures of an XML document, instead of sdataParser
    ContentHasher*
                refContentHasher;
    bool        isOtherData;        //  isDigest for a signature that has its content: the digest the caller gave is of other data
    bool        isNotCompared;      //  ... or of an algorithm the signature does not have
    std::shared_ptr<SignedDataRevocation>
                sdataRevocation;
    std::vector<Cert::CerItem*>
                addedCerts;
    std::vector<Crl::CrlItem*>
                addedCrls;
    std::vector<Doc::Verify::VerifiedSignerInfo>
                verifiedSignerInfos;

    VerifySignedDoc (
        LibraryConfig* iLibConfig,
        Cert::CerStore* iCerStore,
        Crl::CrlStore* iCrlStore,
        const Doc::Verify::VerifyOptions& iVerifyOptions
    );
    ~VerifySignedDoc (void);

    bool isInitialized (void) const {
        return libConfig && cerStore && crlStore;
    }
    //  The time the signatures are known to have existed at before their time-stamps are looked at (ETSI EN 319 102-1, 5.5.4 1)):
    //  the validation time, or the earlier one the caller attests (FULL-ETSI)
    uint64_t startTime (void) const {
        const bool is_provided = (verifyOptions.validationType == VerifyOptions::ValidationType::FULL_ETSI) && (verifyOptions.msProvidedPoe > 0);
        return is_provided ? std::min(validateTime, verifyOptions.msProvidedPoe) : validateTime;
    }

    int parse (
        const ByteArray* baSignature
    );
    //  The content of the signature, if it has one, is used instead of the given one
    int getContent (
        ContentHasher& contentHasher,
        const bool isDigest
    );
    int addCertsToStore (void);
    void detectCertSources (void);
    int getLastError (void);

};  //  end struct VerifyOptions


//  VERIFY of a CMS/CAdES signature without the result in JSON (api/verify.cpp): the signers of
//  verifySdoc.verifyOptions; one code for VERIFY, AUGMENT_CMS and SIGN with CAdES-B-LT/B-LTA
int verifySignedDocument (
    VerifySignedDoc& verifySdoc,
    const ByteArray* baSignature,
    ContentHasher& contentHasher,
    const bool isDigest
);
//  The same for the signatures of an XML document (XAdES); contents - the data of the detached signatures
int verifyXmlDocument (
    VerifySignedDoc& verifySdoc,
    const ByteArray* baDocument,
    const Xades::ExternalContents& contents
);
//  The references of an XML signature: what it signs (api/verify.cpp)
int xmlReferencesToJson (
    JSON_Object* joResult,
    const Xades::Signature& signature,
    const bool returnContent
);
//  The result of a signer as VERIFY (signatureInfos[]) (api/verify.cpp)
int verifiedSignerInfoToJson (
    JSON_Object* joSignInfo,
    VerifiedSignerInfo& verifyInfo,
    const VerifyOptions& verifyOptions
);
int setReportError (
    JSON_Object* joReport,
    const int errorCode
);
//  Parts of the result of VERIFY that have one form in every report (api/verify.cpp)
int attrTimeStampToJson (
    JSON_Object* joResult,
    const char* attrName,
    const AttrTimeStamp& attrTS
);
int attributesToJson (
    JSON_Object* joResult,
    const char* key,
    const std::vector<UapkiNS::Attribute>& attrs
);
int certChainItemToJson (
    JSON_Object* joResult,
    const CertChainItem& certChainItem,
    const VerifyOptions& verifyOptions,
    const uint64_t bestSignatureTime
);
//  FULL-ETSI: a time-stamp that does not meet the constraints of the validation policy (the key purposes of the TSA
//  certificate, the cryptographic constraints, the strict freshness, the past validation) is not used. msLater - the time a
//  later time-stamp proves it existed at, 0 - none (api/verify-etsi.cpp)
void applyPolicyToTimeStamp (
    const VerifiedSignerInfo& verifiedInfo,
    const VerifyOptions& verifyOptions,
    AttrTimeStamp& attrTS,
    const uint64_t msLater
);
//  The result of VERIFY with the validation type FULL-ETSI (api/verify-etsi.cpp)
int etsiReportToJson (
    JSON_Object* joResult,
    VerifySignedDoc& verifySdoc,
    const bool returnContent
);

//  A time-stamp token names the certificate of its TSA: ESSCertIDv2 (RFC 5816), else ESSCertID (RFC 3161, 2.4.2)
bool tokenNamesCert (
    const Pkcs7::SignedDataParser::SignerInfo& signerInfo,
    Cert::CerItem* cerItem
);

//  OCSPResponse (successful) around a BasicOCSPResponse, DER
ByteArray* ocspResponseFromBasic (
    const ByteArray* baBasicOcspResponse
);

const char* validationStatusToStr (
    const ValidationStatus validationStatus
);

VerifyOptions::ValidationType validationTypeFromStr (
    const std::string& validationType
);


}   //  end namespace Verify

}   //  end namespace Doc

}   //  end namespace UapkiNS


#endif
