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

#ifndef UAPKI_CERT_VALIDATOR_H
#define UAPKI_CERT_VALIDATOR_H


#include "uapki-ns.h"
#include "cer-store.h"
#include "crl-store.h"
#include "http-helper.h"
#include "library-config.h"
#include "ocsp-helper.h"
#include "parson.h"
#include "signeddata-helper.h"
#include <algorithm>
#include <memory>
#include <set>


namespace UapkiNS {

namespace CertValidator {


enum class CertEntity : uint32_t {
    UNDEFINED       = 0,
    SIGNER          = 1,
    ORIGINATOR      = 2,
    RECIPIENT       = 3,
    INTERMEDIATE    = 4,
    CRL             = 5,
    OCSP            = 6,
    TSP             = 7,
    CA              = 8,
    ROOT            = 9
};  //  end enum CertEntity

enum class DataSource : uint32_t {
    UNDEFINED   = 0,
    SIGNATURE   = 1,
    STORE       = 2
};  //  end enum DataSource

struct ResultValidationByCrl {
    CertStatus  certStatus;
    Crl::CrlItem*
                crlItem;        //  the last one used: delta, if used, else full
    Crl::CrlItem*
                crlFull;        //  the full CRL
    Cert::CerItem*
                cerIssuer;
    bool        isOtherKey;     //  the CRL is signed with another key of the issuer: used when nothing else tells the status
    bool        isDeltaMissing; //  the delta CRL is not obtained, the status is by the full one
    Crl::RevokedCertItem
                revokedCertItem;
    //  "Not revoked" by a CRL issued after the certificate expired is not proven (see revocationCoversCert)
    bool        issuedAfterExpiration;
    //  Not revoked at the time of the validation, revoked later (the CRL is newer): the entry, see tsaKeyTrust()
    bool        hasRevokedLater;
    Crl::RevokedCertItem
                revokedLater;

    ResultValidationByCrl (void)
        : certStatus(CertStatus::UNDEFINED)
        , crlItem(nullptr)
        , crlFull(nullptr)
        , cerIssuer(nullptr)
        , isOtherKey(false)
        , isDeltaMissing(false)
        , issuedAfterExpiration(false)
        , hasRevokedLater(false)
    {}

};  //  end struct ResultValidationByCrl

struct OcspResponseInfo {
    Ocsp::ResponseStatus
                responseStatus;
    Ocsp::ResponderIdType
                responderIdType;
    SmartBA     baResponderId;
    uint64_t    msProducedAt;
    Ocsp::OcspHelper::SingleResponseInfo
                singleResponseInfo;
    SignatureVerifyStatus
                statusSignature;
    Cert::CerItem*
                cerResponder;
    HashAlg     signHashAlgo;   //  the hash algorithm of the signature of the response
    //  The responder is authorized by a trusted list (RFC 6960, 4.2.2.2, 1), not by the key of the CA
    bool        responderByTrustList;
    //  The signature of the response is right, but the responder is not authorized for the CA (RFC 6960, 4.2.2.2)
    bool        responderNotAuthorized;

    OcspResponseInfo (void)
        : responseStatus(Ocsp::ResponseStatus::UNDEFINED)
        , responderIdType(Ocsp::ResponderIdType::UNDEFINED)
        , msProducedAt(0)
        , statusSignature(SignatureVerifyStatus::UNDEFINED)
        , cerResponder(nullptr)
        , signHashAlgo(HASH_ALG_UNDEFINED)
        , responderByTrustList(false)
        , responderNotAuthorized(false)
    {}

};  //  end struct OcspResponseInfo

struct ResultValidationByOcsp : public OcspResponseInfo {
    Ocsp::OcspHelper::SingleResponseInfo
                singleResponseInfo;
    SmartBA     basicOcspResponse;
    SmartBA     ocspIdentifier;
    //  For sign
    SmartBA     ocspResponse;
    //  For verify
    DataSource  dataSource;
    //  "Good" by a response issued after the certificate expired is not proven (see revocationCoversCert)
    bool        issuedAfterExpiration;
    //  "Good" said by the certificate about itself (see isSignedBySubject): not proven
    bool        signedBySubject;

    ResultValidationByOcsp (void)
        : dataSource(DataSource::UNDEFINED)
        , issuedAfterExpiration(false)
        , signedBySubject(false)
    {}

};  //  end struct ResultValidationByOcsp

class CertChainItem;

//  The requirement to the freshness of status data (ETSI EN 319 102-1, 5.2.5.4, step 1). isGiven - the maximum accepted
//  freshness is given (a validation policy, options.revocationFreshness): all the data is judged by the seconds. Not
//  given - data with nextUpdate is fresh up to it, the seconds are for the data without nextUpdate
struct Freshness {
    bool        isGiven;
    uint32_t    seconds;
};

//  The key of a certificate that is, or was later, revoked. The time-stamps of a TSA (RFC 3161, 4): revoked for a reason that is not a compromise
//  (affiliationChanged, superseded, cessationOfOperation...) - the ones made before the revocation stay valid, that
//  is told by the status at their time; revoked for the compromise of a key, or with no reason given (the reason unspecified (0) is a
//  given one) - none of them can be trusted, whenever the certificate was revoked
//  The same for the signer of revocation data: who has its key can make an older OCSP response or CRL now
enum class TsaKeyTrust {
    OK,
    COMPROMISED,
    REASON_NOT_GIVEN
};

TsaKeyTrust tsaKeyTrust (
    const CertChainItem& tsaItem,
    uint64_t* msRevocationTime = nullptr
);


class CertChainItem {
    CertEntity  m_CertEntity;
    Cert::CerItem*
                m_CerSubject;
    DataSource  m_DataSource;
    bool        m_IsStatusInSignature;  //  setStatusInSignature()
    std::string m_CommonName;
    Cert::CerItem*
                m_CerIssuer;
    Cert::VerifyStatus
                m_VerifyStatus;     //  the signature of m_CerIssuer
    bool        m_Trusted;
    bool        m_Expired;
    Cert::ValidationType
                m_ValidationType;
    ResultValidationByCrl
                m_ResultValidationByCrl;
    std::shared_ptr<ResultValidationByOcsp>
                m_ResultValidationByOcsp;
    uint64_t    m_KeyCompromiseTime;    //  setKeyCompromiseTime()

public:
    //  What is known about the revocation status
    struct Status {
        Cert::ValidationType
                    validationType;
        ResultValidationByCrl
                    byCrl;
        std::shared_ptr<ResultValidationByOcsp>
                    byOcsp;
    };  //  end struct Status

    CertChainItem (
        const CertEntity iCertEntity = CertEntity::UNDEFINED,
        Cert::CerItem* iCerSubject = nullptr
    );
    ~CertChainItem (void);

public:
    bool checkValidityTime (
        const uint64_t validateTime
    );
    int decodeName (void);
    void setCerItem (
        const CertEntity certEntity,
        Cert::CerItem* cerItem
    );
    void setDataSource (
        const DataSource dataSource
    );
    void setIssuer (
        Cert::CerItem* cerIssuer
    );
    void setRoot (void);
    //  The certificate is a trust anchor itself though it is not a CA at the top of a path (a TSA or an OCSP
    //  responder of a trusted list, a certificate given to INIT as trusted): no issuer and no revocation status are
    //  looked for (RFC 5280, 6.1); the entity stays what it is
    void setTrustAnchor (void);
    //  Another certificate of the same key is revoked for the compromise of the key; 0 - there is none
    void setKeyCompromiseTime (const uint64_t msRevoked) {
        m_KeyCompromiseTime = msRevoked;
    }
    void setValidationType (
        const Cert::ValidationType validationType
    );

public:
    CertEntity getCertEntity (void) const {
        return m_CertEntity;
    }
    const std::string& getCommonName (void) const {
        return m_CommonName;
    }
    DataSource getDataSource (void) const {
        return m_DataSource;
    }
    Cert::CerItem* getIssuer (void) const {
        return m_CerIssuer;
    }
    uint64_t getKeyCompromiseTime (void) const {
        return m_KeyCompromiseTime;
    }
    bool isKeyCompromisedAt (const uint64_t msTime) const {
        return (m_KeyCompromiseTime > 0) && (m_KeyCompromiseTime <= msTime);
    }
    const ByteArray* getIssuerCertId (void) const {
        return (m_CerIssuer) ? m_CerIssuer->getCertId() : nullptr;
    }
    const ResultValidationByCrl& getResultValidationByCrl (void) const {
        return m_ResultValidationByCrl;
    }
    ResultValidationByCrl& getResultValidationByCrl (void) {
        return m_ResultValidationByCrl;
    }
    const ResultValidationByOcsp& getResultValidationByOcsp (void) const {
        return *m_ResultValidationByOcsp;
    }
    ResultValidationByOcsp& getResultValidationByOcsp (void) {
        return *m_ResultValidationByOcsp;
    }
    void setResultValidationByOcsp (
        const std::shared_ptr<ResultValidationByOcsp>& result
    );
    void setResultValidationByCrl (
        const ResultValidationByCrl& result
    );
    Status getStatus (void) const {
        return { m_ValidationType, m_ResultValidationByCrl, m_ResultValidationByOcsp };
    }
    void setStatus (
        const Status& status
    ) {
        m_ValidationType = status.validationType;
        m_ResultValidationByCrl = status.byCrl;
        m_ResultValidationByOcsp = status.byOcsp;
    }
    //  The status is told by data of this signer
    bool isStatusBy (
        const Cert::CerItem* cerSigner
    ) const {
        return ((m_ValidationType == Cert::ValidationType::CRL) && (m_ResultValidationByCrl.cerIssuer == cerSigner)) ||
            ((m_ValidationType == Cert::ValidationType::OCSP) && (m_ResultValidationByOcsp->cerResponder == cerSigner));
    }
    //  The status by the revocation data used: UNDEFINED - no data or the data is not valid
    CertStatus getCertStatus (void) const;
    //  The status is "good" or "revoked": "unknown" of an OCSP responder is not a status, it does not know the
    //  certificate (RFC 6960, 2.2)
    bool isStatusDetermined (void) const {
        return (getCertStatus() == CertStatus::GOOD) || (getCertStatus() == CertStatus::REVOKED);
    }
    //  The signature has data that tells the status, newer data is used instead of it
    void setStatusInSignature (void) {
        m_IsStatusInSignature = true;
    }
    bool isStatusInSignature (void) const {
        return m_IsStatusInSignature;
    }
    //  The time of the final revocation known, whenever it is; 0 - there is none
    uint64_t getRevocationTime (void) const;
    //  The time the revocation data the status is taken from is in force until: its nextUpdate, an OCSP response without it -
    //  for the freshness (seconds) from its thisUpdate; 0 - no data
    uint64_t getStatusDataEnd (
        const uint32_t freshness
    ) const;
    //  The revocation data the status is taken from meets the freshness for the time (CertValidator::isStatusDataFresh);
    //  no data - nothing to judge. The certificate of an OCSP responder: a CRL in force at the time meets any freshness
    bool isStatusDataFresh (
        const uint64_t msTime,
        const Freshness& freshness
    ) const;
    //  options.revocationFreshness of signing (seconds): the freshness is given
    bool isStatusDataFresh (
        const uint64_t msTime,
        const uint32_t freshness
    ) const {
        return isStatusDataFresh(msTime, Freshness{ true, freshness });
    }
    //  A revocation is final, except a hold
    bool isRevokedFinally (void) const {
        if (getCertStatus() != CertStatus::REVOKED) return false;
        const CrlReason reason = (m_ValidationType == Cert::ValidationType::CRL)
            ? m_ResultValidationByCrl.revokedCertItem.crlReason : m_ResultValidationByOcsp->singleResponseInfo.revocationReason;
        return (reason != CrlReason::CERTIFICATE_HOLD);
    }
    Cert::CerItem* getSubject (void) const {
        return m_CerSubject;
    }
    const ByteArray* getSubjectCertId (void) const {
        return (m_CerSubject) ? m_CerSubject->getCertId() : nullptr;
    }
    const ByteArray* getSubjectKeyId (void) const {
        return (m_CerSubject) ? m_CerSubject->getKeyId() : nullptr;
    }
    Cert::ValidationType getValidationType (void) const {
        return m_ValidationType;
    }
    Cert::VerifyStatus getVerifyStatus (void) const;
    bool isExpired (void) const {
        return m_Expired;
    }
    bool isSelfSigned (void) const {
        return (m_CerSubject) ? m_CerSubject->isSelfSigned() : false;
    }
    //  Trusted at the time the chain was built for (buildCertChain); an item made apart from a chain - now
    bool isTrusted (void) const {
        return m_Trusted;
    }
    void setTrustAt (const bool trusted) {
        m_Trusted = trusted;
    }
    void addTrust (const bool trusted) {
        m_Trusted = m_Trusted || trusted;
    }

};  //  end class CertChainItem


class ExpectedCertItem {
public:
    enum class IdType : uint32_t {
        UNDEFINED = 0,
        CER_IDTYPE,
        ORS_IDTYPE  //  Warning: OCSP_RESPONSE - clash with wincrypt.h
    };  //  end enum IdType

private:
    CertEntity  m_CertEntity;
    IdType      m_IdType;
    SmartBA     m_KeyId;
    SmartBA     m_IssuerName;
    SmartBA     m_SerialNumber;

public:
    ExpectedCertItem (
        const CertEntity iCertEntity
    );

public:
    int copyFrom (
        const ExpectedCertItem* item
    );
    int setResponderId (
        const bool isKeyId,
        const ByteArray* baNameEncoded
    );
    int setSignerIdentifier (
        const ByteArray* baKeyIdOrSN,
        const ByteArray* baIssuerName
    );

public:
    CertEntity getCertEntity (void) const {
        return m_CertEntity;
    }
    IdType getIdType (void) const {
        return m_IdType;
    }
    const ByteArray* getKeyId (void) const {
        return m_KeyId.get();
    }
    const ByteArray* getIssuerName (void) const {
        return m_IssuerName.get();
    }
    const ByteArray* getSerialNumber (void) const {
        return m_SerialNumber.get();
    }

};  //  end class ExpectedCertItem


class ExpectedCrlItem {
    SmartBA     m_AuthorityKeyId;
    SmartBA     m_Name;
    std::string m_Url;
    //  If present Full-CRL
    uint64_t    m_ThisUpdate;
    uint64_t    m_NextUpdate;
    SmartBA     m_CrlNumber;

public:
    ExpectedCrlItem (void);

public:
    int copyFrom (
        const ExpectedCrlItem* item
    );
    int set (
        const Cert::CerItem* cerSubject,
        const Crl::CrlItem* crlFull
    );

public:
    const ByteArray* getAuthorityKeyId (void) const {
        return m_AuthorityKeyId.get();
    }
    const ByteArray* getCrlNumber (void) const {
        return m_CrlNumber.get();
    }
    const ByteArray* getName (void) const {
        return m_Name.get();
    }
    uint64_t getNextUpdate (void) const {
        return m_NextUpdate;
    }
    uint64_t getThisUpdate (void) const {
        return m_ThisUpdate;
    }
    std::string getUrl (void) const {
        return m_Url;
    }
    bool isPresentFullCrl (void) const {
        return !m_CrlNumber.empty();
    }

};  //  end class ExpectedCrlItem


//  CertValidator::setRevocationMinThisUpdate(): nothing is taken from the caches, the revocation data is obtained from the
//  network
static const uint64_t REVOCATION_FROM_NETWORK = UINT64_MAX;
//  Signing with options.revocationFreshness 0: how much earlier than the time-stamp an OCSP response may be issued to be
//  asked for again. The time of a time-stamping service and of the other services of a provider is that of UTC to within
//  a second (the Law of Ukraine 2155-VIII, article 26, part 2; the Requirements approved by the resolution of the Cabinet
//  of Ministers of Ukraine No. 764 of 28.06.2024, point 45): two of them differ by two seconds at most
static const uint64_t CLOCKS_DIFFERENCE_MS = 2000;


class CertValidator {
    LibraryConfig*
                m_LibConfig;
    Cert::CerStore*
                m_CerStore;
    Crl::CrlStore*
                m_CrlStore;
    Cert::ValidationType
                m_ValidationType;
    bool        m_CheckTrustedRoot;
    bool        m_CaRemovesExpiredCerts;
    bool        m_DeltaCrlRequired;
    uint64_t    m_RevocationMinThisUpdate;
    uint64_t    m_FreshnessTime;
    Freshness   m_Freshness;
    std::vector<const Cert::CerItem*>
                m_ExcludedIssuers;
    struct ExcludedSigner {
        const Cert::CerItem*
                    cerSigner;
        bool        isKeyExcluded;
    };
    std::vector<ExcludedSigner>
                m_ExcludedSigners;
    bool        m_IsStatusKnown;        //  setStatusKnown()
    bool        m_OnlyKnownData;        //  setOnlyKnownData()
    //  The requests that failed: a server that does not respond is asked once in a verification, whatever the number of the
    //  time-stamps; nullptr - every time (rememberFailedRequests)
    std::shared_ptr<std::set<std::string>>
                m_FailedRequests;

    std::vector<CertChainItem*>
                m_CertChain;
    std::vector<CertChainItem*>
                m_ObtainedCerts;

    std::vector<ExpectedCertItem*>
                m_ExpectedCerts;
    std::vector<ExpectedCrlItem*>
                m_ExpectedCrls;

public:
    CertValidator (void);
    ~CertValidator (void);

    bool init (
        CertValidator& iCertValidator
    );
    bool init (
        CertValidator* iCertValidator
    );
    bool init (
        LibraryConfig* iLibConfig,
        Cert::CerStore* iCerStore,
        Crl::CrlStore* iCrlStore
    );
    void setValidationType (
        const Cert::ValidationType validationType
    );
    //  getStatus(): the root of the chain must be trusted (signing: options.checkTrustedRoot)
    void setCheckTrustedRoot (
        const bool checkTrustedRoot
    );
    //  The CAs remove the expired certificates from the revocation data (VERIFY: caRemovesExpiredCerts)
    void setCaRemovesExpiredCerts (
        const bool caRemovesExpiredCerts
    );

    //  The status without the delta CRL the certificate names is not told (signing, VERIFY_CERT); VERIFY - by the full CRL with a remark
    void setDeltaCrlRequired (
        const bool deltaCrlRequired
    ) {
        m_DeltaCrlRequired = deltaCrlRequired;
    }

    bool getCheckTrustedRoot (void) const {
        return m_CheckTrustedRoot;
    }
    bool getCaRemovesExpiredCerts (void) const {
        return m_CaRemovesExpiredCerts;
    }
    //  The revocation data from the cache (OCSP) or the CRL store issued before this time is obtained again
    //  (AUGMENT_CMS: revocationFreshness); 0 - no requirement, REVOCATION_FROM_NETWORK - nothing is taken from the caches
    void setRevocationMinThisUpdate (
        const uint64_t revocationMinThisUpdate
    ) {
        m_RevocationMinThisUpdate = revocationMinThisUpdate;
    }
    //  The freshness of the status data by a validation policy (VERIFY); without it - as the library is configured: not
    //  given, INIT ocsp.maxFreshness for the data without nextUpdate
    void setFreshness (
        const Freshness& freshness
    ) {
        m_Freshness = freshness;
    }
    const Freshness& getFreshness (void) const {
        return m_Freshness;
    }
    //  The time the freshness is counted for (the best signature time). A cached OCSP response that does not meet the
    //  freshness for it is asked again; a CRL that does not meet a freshness that is given is used up to its nextUpdate
    //  (the same CRL would come) and downloaded again after it; for the certificate of an OCSP responder (validateByCrl:
    //  isResponder) a CRL in force at this time is used after it too. 0 - the data obtained is not judged
    void setFreshnessTime (
        const uint64_t freshnessTime
    ) {
        m_FreshnessTime = freshnessTime;
    }
    uint64_t getRevocationMinThisUpdate (void) const {
        return m_RevocationMinThisUpdate;
    }
    void rememberFailedRequests (void) {
        m_FailedRequests = std::make_shared<std::set<std::string>>();
    }
    bool isFailedRequest (
        const std::string& request
    ) const {
        return m_FailedRequests && (m_FailedRequests->count(request) > 0);
    }
    void setFailedRequest (
        const std::string& request
    ) {
        if (m_FailedRequests) m_FailedRequests->insert(request);
    }
    void shareFailedRequests (
        const CertValidator& other
    ) {
        m_FailedRequests = other.m_FailedRequests;
    }
    //  A CA certificate that is not to be in the path: revoked, another path is looked for (buildCertChain)
    void excludeIssuer (
        const Cert::CerItem* cerIssuer
    ) {
        m_ExcludedIssuers.push_back(cerIssuer);
    }
    bool isExcludedIssuer (
        const Cert::CerItem* cerIssuer
    ) const {
        return (std::find(m_ExcludedIssuers.begin(), m_ExcludedIssuers.end(), cerIssuer) != m_ExcludedIssuers.end());
    }
    //  A signer of revocation data that is not to be used: its certificate, or its key when it may be compromised
    void excludeSigner (
        const Cert::CerItem* cerSigner,
        const bool isKeyExcluded
    ) {
        m_ExcludedSigners.push_back({ cerSigner, isKeyExcluded });
    }
    bool isExcludedSigner (
        const Cert::CerItem* cerSigner
    ) const {
        return std::any_of(m_ExcludedSigners.begin(), m_ExcludedSigners.end(), [cerSigner](const ExcludedSigner& it) {
            return (it.cerSigner == cerSigner) || (it.isKeyExcluded && cerSigner && (ba_cmp(it.cerSigner->getSpki(), cerSigner->getSpki()) == 0));
        });
    }
    //  The status is already told by older data: a server that has not responded lately is not waited for again
    void setStatusKnown (
        const bool isStatusKnown
    ) {
        m_IsStatusKnown = isStatusKnown;
    }
    //  Nothing is requested from the network: the status is told only by the data already known - of the document and of
    //  the caches (VERIFY: a path without a trust anchor)
    void setOnlyKnownData (
        const bool onlyKnownData
    ) {
        m_OnlyKnownData = onlyKnownData;
    }
    bool isOnlyKnownData (void) const {
        return m_OnlyKnownData;
    }
    //  The issuers of cerItem up to the trust anchor: valid at the time, may sign certificates, the constraints are met
    bool isValidPath (
        const Cert::CerItem* cerItem,
        const std::vector<Cert::CerItem*>& issuers,
        const uint64_t msTrustTime,
        const uint64_t msValidTime
    ) const;
    LibraryConfig* getLibConfig (void) const {
        return m_LibConfig;
    }
    Cert::CerStore* getCerStore (void) const {
        return m_CerStore;
    }
    Crl::CrlStore* getCrlStore (void) const {
        return m_CrlStore;
    }

    size_t getCountAllCerts (void) const {
        return m_CertChain.size() + m_ObtainedCerts.size();
    }
    const std::vector<CertChainItem*>& getCertChain (void) const {
        return m_CertChain;
    }
    const std::vector<ExpectedCertItem*>& getExpectedCerts (void) const {
        return m_ExpectedCerts;
    }
    void removeExpectedCrls (
        const std::function<bool(const ExpectedCrlItem&)>& isNotNeeded
    );
    const std::vector<ExpectedCrlItem*>& getExpectedCrls (void) const {
        return m_ExpectedCrls;
    }
    //  The expected CRLs added after the first count removed (an attempt that does not count)
    void truncateExpectedCrls (
        const size_t count
    ) {
        while (m_ExpectedCrls.size() > count) {
            delete m_ExpectedCrls.back();
            m_ExpectedCrls.pop_back();
        }
    }
    //  The same for the expected certificates
    void truncateExpectedCerts (
        const size_t count
    ) {
        while (m_ExpectedCerts.size() > count) {
            delete m_ExpectedCerts.back();
            m_ExpectedCerts.pop_back();
        }
    }
    const std::vector<CertChainItem*>& getObtainedCerts (void) const {
        return m_ObtainedCerts;
    }
    Cert::ValidationType getValidationType (void) const {
        return m_ValidationType;
    }

public:
    //  Before signing: the chain of cerItem, its validity, status (OCSP or CRL) and usage
    int getStatus (
        Cert::CerItem* cerItem,
        const CertEntity certEntity,
        const uint64_t validateTime
    );

    //  The status of a delegated OCSP responder is "good" (or is not looked for: id-pkix-ocsp-nocheck, no OCSP URI, an OCSP
    //  service of a trusted list)
    int checkResponderStatus (
        Cert::CerItem* cerResponder
    );
    //  Signing with options.revocationFreshness (seconds), after getStatus(): the revocation data of the chain that does
    //  not meet the freshness for the time (isStatusDataFresh; 0 - all of it) is obtained again from the network, once
    //  (with 0 an OCSP response issued no more than CLOCKS_DIFFERENCE_MS before the time - up to twice more, a second apart).
    //  The certificate of an OCSP responder without id-pkix-ocsp-nocheck that is not an OCSP service of a trusted list: its
    //  status is determined as VERIFY does it - by OCSP if the certificate names a responder (the response meets the
    //  freshness as well), else by a CRL in force at the time. What is obtained does not meet the freshness -
    //  RET_UAPKI_CERT_STATUS_UNKNOWN
    int obtainFreshStatus (
        const uint64_t msTime,
        const uint32_t freshness
    );
    //  The status data of the chain is left out: nothing of it gets into a signature
    void dropStatusData (void);
    //  After getStatus() of a TSA that is its own trust anchor (a trusted list): the OCSP response about its certificate
    //  for the validation data of the signature. The trust does not depend on it: a response that is not obtained or
    //  proves nothing is not an error (isObtained = false), only the status "revoked" is
    int obtainTsaAnchorStatus (
        Cert::CerItem* cerTsa,
        bool& isObtained
    );

    //  The one chain builder for signing and verifying: the item of cerItem and its issuers up to
    //  a self-signed root are added to chainItems (an item already there is reused), each link is
    //  verified, the root is marked. A missing issuer is expected: RET_UAPKI_CERT_ISSUER_NOT_FOUND.
    //  msTrustTime - the time the trust is decided at (0 - now): the chain ends at the first certificate trusted
    //  then, see Cert::CerItem::isTrustedAt(). msValidTime - the time the certificates of the path are to be valid at (0 - the same)
    int buildCertChain (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        std::vector<CertChainItem*>& chainItems,
        CertChainItem** subjectItem = nullptr,
        const uint64_t msTrustTime = 0,
        const uint64_t msValidTime = 0
    );
    //  The chain built as for signing and VERIFY ends in a trusted root, every link verified, the constraints of
    //  the chain met; else RET_UAPKI_CERT_NOT_TRUSTED or the error of the chain. The trust is decided at validateTime
    int verifyTrustedPath (
        Cert::CerItem* cerSubject,
        const uint64_t validateTime
    );
    int addChainItem (
        std::vector<CertChainItem*>& chainItems,
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        CertChainItem** chainItem,
        bool& isNewItem
    );

public:
    int getCertByIssuerAndSN (
        const CertEntity certEntity,
        const ByteArray* baIssuerAndSN,
        Cert::CerItem** cerItem
    );
    int getCertByKeyId (
        const CertEntity certEntity,
        const ByteArray* baKeyId,
        Cert::CerItem** cerItem
    );
    int getCertBySID (
        const CertEntity certEntity,
        const ByteArray* baSID,
        Cert::CerItem** cerItem
    );
    int getIssuerCert (
        Cert::CerItem* cerSubject,
        Cert::CerItem** cerIssuer,
        bool& isSelfSigned
    );

    int validateByCrl (
        Cert::CerItem* cerSubject,
        const uint64_t validateTime,
        const bool needUpdateCert,
        ResultValidationByCrl& resultValidation,
        JSON_Object* joResult = nullptr,
        const bool onlyKnown = false,
        const bool isResponder = false  //  the certificate of an OCSP responder: see setFreshnessTime()
    );
    int validateByOcsp (
        Cert::CerItem* cerSubject,
        Cert::CerItem* cerIssuer,
        ResultValidationByOcsp& resultValidation,
        JSON_Object* joResult = nullptr
    );

public:
    int addExpectedCert (
        const CertEntity certEntity,
        Cert::CerItem* cerItem
    );
    int addExpectedCertByIssuerAndSN (
        const CertEntity certEntity,
        const ByteArray* baIssuerAndSN
    );
    int addExpectedCertByKeyId (
        const CertEntity certEntity,
        const ByteArray* baKeyId
    );
    int addExpectedCertBySID (
        const CertEntity certEntity,
        const ByteArray* baSID
    );
    int addExpectedCerts (
        const std::vector<ExpectedCertItem*>& expectedCerts
    );
    int addExpectedCrl (
        Cert::CerItem* cerSubject,
        Crl::CrlItem* crlFull
    );
    int addExpectedCrls (
        const std::vector<ExpectedCrlItem*>& expectedCrls
    );
    int addExpectedOcspCert (
        const bool isKeyId,
        const ByteArray* baResponderId
    );

    int expectedCertsToJson (
        JSON_Object* joResult,
        const char* keyName
    );
    int expectedCrlsToJson (
        JSON_Object* joResult,
        const char* keyName
    );

    //  What CRL is looked for
    struct CrlQuery {
        const Cert::CerItem*
                    cerSubject;
        uint64_t    validateTime;
        const Crl::CrlItem*
                    crlFull;        //  nullptr - a full CRL, else - a delta CRL that updates this one
        const ByteArray*
                    baMinNumber;    //  The least number of the CRL, nullptr - any
        bool        onlyKnown;      //  Nothing is downloaded
        bool        onlyNewest;     //  The newest CRL known is out of date - an older one that is still in force is not taken
        bool        hasFallback;    //  The status is told without the download too: an address that has not responded lately is not waited for
        uint64_t    msQueued;       //  The time the request began to wait for its turn to download
        bool        isResponder;    //  The certificate is used as the certificate of an OCSP responder
    };  //  end struct CrlQuery

    //  One of the CRLs known that is usable at the time. An error - crlItem is the one whose signature is not verified, if any
    int findKnownCrl (
        const CrlQuery& query,
        const bool isOwn,
        Crl::CrlItem** crlItem,
        Cert::CerItem** cerCrlSigner
    );
    //  A CRL meets the freshness a validation policy gives for the time of setFreshnessTime(); a freshness that is not
    //  given is not judged here: a CRL is used up to its nextUpdate
    bool isCrlFresh (
        const Crl::CrlItem& crl
    ) const;
    int downloadCrl (
        const CrlQuery& query,
        const std::vector<std::string>& uris,
        Crl::CrlItem** crlItem,
        Cert::CerItem** cerCrlSigner
    );
    //  A CRL of the key that signed the certificate: known, else downloaded; else a known one of another key of the issuer
    int getCrl (
        const CrlQuery& query,
        Crl::CrlItem** crlItem,
        Cert::CerItem** cerCrlSigner,
        bool& isOtherKey,
        JSON_Object* joResult = nullptr
    );
    //  The full CRL and, if the certificate has the address of a delta CRL, the delta CRL: crlFull, crlItem, cerIssuer
    int getCrls (
        const Cert::CerItem* cerSubject,
        const uint64_t validateTime,
        const bool onlyKnown,
        const bool isResponder,
        ResultValidationByCrl& resultValidation,
        JSON_Object* joResult
    );
    //  What this CRL tells about the certificate; false - nothing: it is not signed for its issuer, was issued after it expired
    bool statusByCrl (
        const Cert::CerItem* cerSubject,
        Crl::CrlItem& crlItem,
        ResultValidationByCrl& resultValidation
    );
    bool isRevokedByKnownCrl (
        const Cert::CerItem* cerSubject
    );
    //  The status of a certificate before signing: by OCSP (a response the certificate signs itself tells nothing), else
    //  by CRL. Only the status "good" is RET_OK
    int validateStatus (
        CertChainItem& chainItem,
        const uint64_t validateTime,
        const bool byOcsp
    );
    //  obtainFreshStatus(): the status of one certificate. The data it has that does not meet the freshness (0 - any) is
    //  replaced with data obtained from the network. isObtained: the data it has is obtained from the network after the
    //  time-stamp and does not meet the freshness 0 - only an OCSP response is asked for again, as obtainFreshStatus() does it
    int obtainFreshData (
        CertChainItem& chainItem,
        const bool byOcsp,
        const uint64_t msTime,
        const uint32_t freshness,
        const bool isObtained = false
    );
    //  A revocation is final, except a hold (RFC 5280, 3.3: an entry stays in the CRLs until the certificate expires, and 6.3.3:
    //  the CRLs are checked until one tells it): the newest of the CRLs known that tells it, also an expired one
    bool findRevocation (
        const Cert::CerItem* cerSubject,
        ResultValidationByCrl& resultValidation,
        std::vector<const Crl::RevokedCertItem*>& revokedItems
    );
    //  One check of an OCSP response for all callers (sign, VERIFY_CERT, VERIFY online and embedded):
    //  the SingleResponse about baSerialNumber of cerIssuer, the responder signature and its authority.
    //  The certificates of the response are added to the store (and to addedCerts)
    //  The one way a CRL gets into the cache (ADD_CRL, a download) and into the store of a document: signed by its issuer
    //  (crlSigners), and if it is for cerSubject - by the key that signed cerSubject
    int addCrlToStore (
        Crl::CrlStore& crlStore,
        Cert::CerStore& cerStore,
        const ByteArray* baEncoded,
        const bool permanent,
        const Cert::CerItem* cerSubject,
        bool& isUnique,
        Crl::CrlItem** crlItem
    );
    //  The certificates of the CRL issuer (name, key id) having cRLSign whose key verifies the CRL, the better ones first
    int crlSigners (
        Crl::CrlItem& crlItem,
        Cert::CerStore& cerStore,
        std::vector<Cert::CerItem*>& cerSigners,
        const uint64_t documentId = 0
    );
    //  The CRL is signed by the issuer of cerSubject (same name and key) having cRLSign
    int verifyCrlSigner (
        Crl::CrlItem& crlItem,
        const Cert::CerItem* cerSubject,
        Cert::CerStore& cerStore,
        Cert::CerItem** cerCrlSigner
    );
    int processResponseData (
        Ocsp::OcspHelper& ocspHelper,
        const ByteArray* baSerialNumber,
        const bool isNegative,
        Cert::CerItem* cerIssuer,
        ResultValidationByOcsp& resultValidation,
        std::vector<Cert::CerItem*>* addedCerts = nullptr,
        JSON_Object* joResult = nullptr
    );
    int verifyResponseData (
        Ocsp::OcspHelper& ocspHelper,
        Cert::CerItem* cerIssuer,
        ResultValidationByOcsp& resultValidation,
        JSON_Object* joResult = nullptr
    );
    //  Public key from SubjectPublicKeyInfo: the content of subjectPublicKey without the unused-bits octet
    static int publicKeyFromSpki (
        const ByteArray* baSpki,
        ByteArray** baPublicKey
    );
    //  RFC 6960, 4.2.2.2: a responder of a trusted list for the CA (byTrustList is set), the issuer itself or
    //  a certificate issued by it with id-kp-OCSPSigning
    int authorizeOcspResponder (
        Cert::CerItem* cerResponder,
        Cert::CerItem* cerIssuer,
        const uint64_t producedAt,
        bool& byTrustList
    );
    //  The responder is an OCSP service of a trusted list, provided at the time, of the trust service provider
    //  whose CA service the issuer is (or the first of its issuers that is a CA service), in the same list
    bool responderListedForCa (
        const Cert::CerItem* cerResponder,
        Cert::CerItem* cerIssuer,
        const uint64_t msTime
    );
    int verifySignatureSignerInfo (
        const CertEntity certEntity,
        Pkcs7::SignedDataParser::SignerInfo& signerInfo,
        Cert::CerItem** cerSigner
    );

};  //  end class CertValidator


int addUniqueItem (
    std::vector<Cert::CerItem*>& chainItems,
    Cert::CerItem* cerItem
);

int addUniqueItem (
    std::vector<CertChainItem*>& chainItems,
    const CertEntity certEntity,
    Cert::CerItem* cerItem
);

bool checkCertUsage (
    const CertEntity certEntity,
    const Cert::CerItem* cerItem
);

//  A key with the purpose id-kp-timeStamping or id-kp-OCSPSigning signs no documents (RFC 5280, 4.2.1.12); the key of a
//  TSA signs the content TSTInfo (RFC 3161, 2.3). Other key purposes, or none, do not restrict the signer
bool checkSignerKeyPurpose (
    const Cert::CerItem* cerItem,
    const std::string& contentType
);

//  The certificate has a path to a trust anchor, every link verified. Whether it has does not depend on the time: a certificate
//  that may be a trust anchor (of INIT or of a trusted list, whatever its service is now) ends the path. A search of the path
//  that was stopped by its limit gives no path
bool hasTrustAnchor (
    Cert::CerStore& cerStore,
    const Cert::CerItem* cerItem
);

//  No revocation status is looked for: the certificate has none (CerItem::isNoRevocationCheck()) or it is of an OCSP
//  responder with id-pkix-ocsp-nocheck. That extension is only for OCSP responders (RFC 6960, 4.2.2.2.1): in any
//  other certificate, or in another role of it, it is forbidden (checkChainConstraints) and does not hide a revocation.
//  certEntity UNDEFINED - the certificate itself, without a role (VERIFY_CERT)
bool isStatusNotChecked (
    const CertEntity certEntity,
    const Cert::CerItem* cerItem
);

//  The response "good" is signed by the key it tells about, and it is not the key of the issuer: who has a stolen key with
//  id-kp-OCSPSigning would tell that it is not revoked. Such a response proves nothing (RFC 6960, 3.2, 4: the signer must
//  be authorized, and that is what is being asked)
bool isSignedBySubject (
    const ResultValidationByOcsp& resultValidation,
    const Cert::CerItem* cerSubject,
    const Cert::CerItem* cerIssuer
);

//  The status data is fresh for a time (ETSI EN 319 102-1, 5.2.5.4). Step 1: the freshness is not given and the data
//  has nextUpdate - the freshness is the interval from thisUpdate to nextUpdate, so the data is fresh up to its
//  nextUpdate; else it is the seconds. Step 2: the data is issued later than the freshness before the time; 0 - not
//  before the time (NOTE 2). Data whose nextUpdate is reached at the time is never fresh
bool isStatusDataFresh (
    const uint64_t msThisUpdate,
    const uint64_t msNextUpdate,
    const uint64_t msTime,
    const Freshness& freshness
);
//  The freshness for a validation at the current time: 0 would accept nothing (5.2.5.4, NOTE 2) - then it is the one
//  of the library
inline Freshness freshnessAtCurrentTime (
    const Freshness& freshness,
    const uint32_t maxFreshness
) {
    return (freshness.seconds > 0) ? freshness : Freshness{ false, maxFreshness };
}

//  The time the freshness of options.revocationFreshness of signing is counted for: of the signature time-stamp obtained
//  in the call. 0: the status data is to be issued not earlier than that time, and thisUpdate has whole seconds (RFC 5280,
//  4.1.2.5.2; RFC 6960, 4.2.2.1) - for a time with a fraction of a second the time is the beginning of the next second,
//  and it is waited for (less than a second); a time of whole seconds is not waited for
uint64_t freshnessTime (
    const uint64_t msSignatureTimeStamp,
    const uint32_t freshness
);

//  The constraints a certificate of a built chain breaks (the first one)
enum class ChainConstraint : uint32_t {
    NONE                        = 0,
    ISSUER_NOT_CA               = 1,    //  RFC 5280, 6.1.4 (k): basicConstraints cA of an issuer
    PATH_LENGTH                 = 2,    //  RFC 5280, 6.1.4 (l), (m): pathLenConstraint
    SIGNER_KEY_USAGE            = 3,    //  RFC 5280, 4.2.1.3: digitalSignature or nonRepudiation
    TSP_KEY_PURPOSE             = 4,    //  RFC 3161, 2.3: id-kp-timeStamping; RFC 5280, 4.2.1.12: the key usage consistent with it
    UNKNOWN_CRITICAL_EXTENSION  = 5,    //  RFC 5280, 4.2 (the check is optional)
    FORBIDDEN_EXTENSION         = 6,    //  ocsp-nocheck in a certificate that is not of an OCSP responder (RFC 6960, 4.2.2.2.1),
                                        //  noRevAvail in a CA certificate or in one that names a source of its
                                        //  revocation status (RFC 9608, 2 and 4), as EU DSS
    NAME_CONSTRAINTS            = 7,    //  RFC 5280, 4.2.1.10: nameConstraints of a CA above
    POLICY_CONSTRAINTS          = 8,    //  RFC 5280, 4.2.1.11: a CA above requires a valid policy, there is none
    SIGNER_KEY_PURPOSE          = 9     //  RFC 5280, 4.2.1.12: checkSignerKeyPurpose()
};  //  end enum ChainConstraint

//  One check for SIGN, VERIFY_CERT and VERIFY: the certificate of chainItem and its issuers in chain
ChainConstraint checkChainConstraints (
    const CertChainItem& chainItem,
    const std::vector<CertChainItem*>& chain,
    const bool checkCriticalExtensions
);

const char* chainConstraintToStr (
    const ChainConstraint chainConstraint
);

//  Revocation data issued after the certificate expired. A CA may remove an expired certificate from its CRLs
//  (RFC 5280, 3.3) and an OCSP responder may forget it: then "not revoked" says nothing (ETSI EN 319 102-1, 5.2.6,
//  NOTE 4; 5.6.2.1, NOTE 3). By default the CAs keep the status (caRemovesExpiredCerts false: the data covers the
//  certificate). If the data says since when the expired certificates are kept - expiredCertsOnCRL (ITU-T X.509)
//  of a CRL, archiveCutoff (RFC 6960, 4.4.4) of an OCSP response - it is processed as for a CA that removes them,
//  as EU DSS: the data covers the certificate if it expired not before min(thisUpdate, that date). A trusted list may
//  tell the same date of the service that issued the data (msListedSince, 0 - it does not): what the data says prevails
//  (ETSI TS 119 612, 5.5.9.1).
//  certHash (Common PKI, 1.3.36.8.3.13) of an OCSP response is not checked: the Ukrainian QTSPs (KNEDP) do not
//  produce it. If they do, it is to be added (a matching certHash covers the certificate, as EU DSS); until then
//  the status is trusted without it
bool revocationCoversCert (
    const Cert::CerItem* cerSubject,
    const uint64_t msThisUpdate,
    const uint64_t msExpiredCertsSince,
    const bool caRemovesExpiredCerts,
    const uint64_t msListedSince
);

//  msListedSince of an OCSP response: a responder that is not listed itself is a part of the service of the CA (5.5.1.1)
uint64_t expiredCertsSinceByList (
    const Cert::CerItem* cerResponder,
    const Cert::CerItem* cerIssuer,
    const uint64_t msThisUpdate
);

const char* certEntityToStr (
    const CertEntity certEntity
);

const char* dataSourceToStr (
    const DataSource dataSource
);

bool findItemByCertId (
    std::vector<Cert::CerItem*>& chainItems,
    Cert::CerItem* cerItem
);

bool findItemByCertId (
    std::vector<CertChainItem*>& chainItems,
    Cert::CerItem* cerItem
);

bool findItemByKeyId (
    std::vector<CertChainItem*>& chainItems,
    const ByteArray* baKeyId
);

int expectedCertItemToJson (
    JSON_Object* joResult,
    const ExpectedCertItem& expectedCertItem
);

int expectedCrlItemToJson (
    JSON_Object* joResult,
    const ExpectedCrlItem& expectedCrlItem
);

int responderIdToJson (
    JSON_Object* joResult,
    const Ocsp::ResponderIdType responderIdType,
    const ByteArray* baResponderId
);


}   //  end namespace CertValidator

}   //  end namespace UapkiNS


#endif
