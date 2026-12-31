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

#define FILE_MARKER "uapki/cert-validator.cpp"

#include "cert-validator.h"
#include <algorithm>
#include "ba-utils.h"
#include "cert-path-constraints.h"
#include "macros-internal.h"
#include "oid-utils.h"
#include "parson-ba-utils.h"
#include "parson-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "trust-list-update.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include "uapki-ns-verify.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


namespace UapkiNS {

namespace CertValidator {


CertChainItem::CertChainItem (
        const CertEntity iCertEntity,
        Cert::CerItem* iCerSubject
)
    : m_CertEntity(iCertEntity)
    , m_CerSubject(iCerSubject)
    , m_DataSource(DataSource::UNDEFINED)
    , m_IsStatusInSignature(false)
    , m_CerIssuer(nullptr)
    , m_VerifyStatus(Cert::VerifyStatus::UNDEFINED)
    , m_Trusted(iCerSubject ? iCerSubject->isTrusted() : false)
    , m_Expired(true)
    , m_ValidationType(Cert::ValidationType::UNDEFINED)
    , m_ResultValidationByOcsp(std::make_shared<ResultValidationByOcsp>())
    , m_KeyCompromiseTime(0)
{
}

CertChainItem::~CertChainItem (void)
{
}

CertStatus CertChainItem::getCertStatus (void) const
{
    switch (m_ValidationType) {
    case Cert::ValidationType::CRL:
        return m_ResultValidationByCrl.certStatus;
    case Cert::ValidationType::OCSP:
        return (m_ResultValidationByOcsp->statusSignature == SignatureVerifyStatus::VALID)
            ? m_ResultValidationByOcsp->singleResponseInfo.certStatus : CertStatus::UNDEFINED;
    default:
        return CertStatus::UNDEFINED;
    }
}

bool CertChainItem::checkValidityTime (
        const uint64_t validateTime
)
{
    //  Of a trust anchor only the name and the key are used (RFC 5280, 6.1.1 (d); ETSI TS 119 612, 5.5.3): until when it is trusted is told
    //  by the application or by the trusted list, not by its certificate
    const bool is_anchor = (m_CertEntity == CertEntity::ROOT) && m_Trusted;
    m_Expired = !is_anchor && (m_CerSubject->checkValidity(validateTime) != RET_OK);
    return (!m_Expired);
}

int CertChainItem::decodeName (void)
{
    return rdnameFromName(
        m_CerSubject->getCert()->tbsCertificate.subject,
        OID_X520_CommonName,
        m_CommonName
    );
}

void CertChainItem::setCerItem (
        const CertEntity certEntity,
        Cert::CerItem* cerItem
)
{
    m_CertEntity = certEntity;
    m_CerSubject = cerItem;
    m_VerifyStatus = Cert::VerifyStatus::UNDEFINED;
}

void CertChainItem::setDataSource (
        const DataSource dataSource
)
{
    m_DataSource = dataSource;
}

void CertChainItem::setIssuer (
        Cert::CerItem* cerIssuer
)
{
    m_CerIssuer = cerIssuer;
    (void)m_CerSubject->verify(m_CerIssuer, &m_VerifyStatus);
}

void CertChainItem::setRoot (void)
{
    m_CertEntity = CertEntity::ROOT;
    m_CerIssuer = m_CerSubject;
    m_ValidationType = Cert::ValidationType::NONE;
    if (m_CerSubject->isSelfSigned()) {
        (void)m_CerSubject->verify(m_CerIssuer, &m_VerifyStatus);
    }
}

//  The CA itself signed the revocation data: its certificate of this path, a CA may have several ones of one key
static void prefer_issuer (
        Cert::CerItem* cerIssuer,
        Cert::CerItem*& cerSigner
)
{
    if (
        cerIssuer && cerSigner && (ba_cmp(cerIssuer->getSpki(), cerSigner->getSpki()) == 0) &&
        (ba_cmp(cerIssuer->getSubject(), cerSigner->getSubject()) == 0)
    ) {
        cerSigner = cerIssuer;
    }
}

void CertChainItem::setResultValidationByOcsp (
        const shared_ptr<ResultValidationByOcsp>& result
)
{
    m_ResultValidationByOcsp = result;
    if (result) {
        prefer_issuer(m_CerIssuer, result->cerResponder);
    }
}

void CertChainItem::setResultValidationByCrl (
        const ResultValidationByCrl& result
)
{
    m_ResultValidationByCrl = result;
    prefer_issuer(m_CerIssuer, m_ResultValidationByCrl.cerIssuer);
}

uint64_t CertChainItem::getRevocationTime (void) const
{
    if (m_ValidationType == Cert::ValidationType::CRL) {
        const bool is_revoked = (m_ResultValidationByCrl.certStatus == CertStatus::REVOKED);
        const Crl::RevokedCertItem& entry = is_revoked ? m_ResultValidationByCrl.revokedCertItem : m_ResultValidationByCrl.revokedLater;
        return ((is_revoked || m_ResultValidationByCrl.hasRevokedLater) && entry.isFinal()) ? entry.revocationDate : 0;
    }
    return ((m_ValidationType == Cert::ValidationType::OCSP) && isRevokedFinally()) ? m_ResultValidationByOcsp->singleResponseInfo.msRevocationTime : 0;
}

uint64_t CertChainItem::getStatusDataEnd (
        const uint32_t freshness
) const
{
    if (m_ValidationType == Cert::ValidationType::CRL) {
        return m_ResultValidationByCrl.crlItem ? m_ResultValidationByCrl.crlItem->getNextUpdate() : 0;
    }
    if (m_ValidationType != Cert::ValidationType::OCSP) return 0;
    const Ocsp::OcspHelper::SingleResponseInfo& single_resp = m_ResultValidationByOcsp->singleResponseInfo;
    return (single_resp.msNextUpdate > 0) ? single_resp.msNextUpdate : (single_resp.msThisUpdate + (uint64_t)freshness * 1000);
}

bool CertChainItem::isStatusDataFresh (
        const uint64_t msTime,
        const Freshness& freshness
) const
{
    if ((m_ValidationType == Cert::ValidationType::CRL) && m_ResultValidationByCrl.crlItem) {
        const Crl::CrlItem* crl_item = m_ResultValidationByCrl.crlItem;
        //  The certificate of an OCSP responder: a CRL in force at the time is enough. An expired CRL does not get here:
        //  validateByCrl() refuses it before
        if ((m_CertEntity == CertEntity::OCSP) && (crl_item->getNextUpdate() > msTime)) return true;
        return UapkiNS::CertValidator::isStatusDataFresh(crl_item->getThisUpdate(), crl_item->getNextUpdate(), msTime, freshness);
    }
    if (m_ValidationType == Cert::ValidationType::OCSP) {
        const Ocsp::OcspHelper::SingleResponseInfo& single_resp = m_ResultValidationByOcsp->singleResponseInfo;
        return UapkiNS::CertValidator::isStatusDataFresh(single_resp.msThisUpdate, single_resp.msNextUpdate, msTime, freshness);
    }
    return true;
}

TsaKeyTrust tsaKeyTrust (
        const CertChainItem& tsaItem,
        uint64_t* msRevocationTime
)
{
    if (tsaItem.getKeyCompromiseTime() > 0) {
        if (msRevocationTime) {
            *msRevocationTime = tsaItem.getKeyCompromiseTime();
        }
        return TsaKeyTrust::COMPROMISED;
    }

    bool is_revoked = false;
    uint64_t ms_revoked = 0;
    CrlReason reason = CrlReason::UNDEFINED;
    switch (tsaItem.getValidationType()) {
    case Cert::ValidationType::CRL: {
        const ResultValidationByCrl& by_crl = tsaItem.getResultValidationByCrl();
        if (by_crl.certStatus == CertStatus::REVOKED) {
            is_revoked = true;
            ms_revoked = by_crl.revokedCertItem.revocationDate;
            reason = by_crl.revokedCertItem.crlReason;
        }
        else if (by_crl.hasRevokedLater) {
            is_revoked = true;
            ms_revoked = by_crl.revokedLater.revocationDate;
            reason = by_crl.revokedLater.crlReason;
        }
        break;
    }
    case Cert::ValidationType::OCSP: {
        const ResultValidationByOcsp& by_ocsp = tsaItem.getResultValidationByOcsp();
        if (
            (by_ocsp.statusSignature == SignatureVerifyStatus::VALID) &&
            (by_ocsp.singleResponseInfo.certStatus == CertStatus::REVOKED)
        ) {
            is_revoked = true;
            ms_revoked = by_ocsp.singleResponseInfo.msRevocationTime;
            reason = by_ocsp.singleResponseInfo.revocationReason;
        }
        break;
    }
    default:
        break;
    }
    if (msRevocationTime) {
        *msRevocationTime = ms_revoked;
    }
    if (!is_revoked) return TsaKeyTrust::OK;

    switch (reason) {
    case CrlReason::KEY_COMPROMISE:
    case CrlReason::CA_COMPROMISE:
    case CrlReason::AA_COMPROMISE:
        return TsaKeyTrust::COMPROMISED;
    case CrlReason::UNDEFINED:
        return TsaKeyTrust::REASON_NOT_GIVEN;
    default:
        return TsaKeyTrust::OK;
    }
}

void CertChainItem::setTrustAnchor (void)
{
    m_CerIssuer = m_CerSubject;
    m_ValidationType = Cert::ValidationType::NONE;
    m_Trusted = true;
}

Cert::VerifyStatus CertChainItem::getVerifyStatus (void) const
{
    if (!m_CerSubject) return Cert::VerifyStatus::UNDEFINED;
    //  The end of the path that is not self-signed (a trust anchor of a trusted list): no signature is verified with its
    //  own key (RFC 5280, 6.1); whether it is trusted is told by isTrusted()
    if ((m_CerIssuer == m_CerSubject) && !m_CerSubject->isSelfSigned()) return Cert::VerifyStatus::VALID;
    return m_VerifyStatus;
}

void CertChainItem::setValidationType (
        const Cert::ValidationType validationType
)
{
    m_ValidationType = validationType;
}


ExpectedCertItem::ExpectedCertItem (
        const CertEntity iCertEntity
)
    : m_CertEntity(iCertEntity)
    , m_IdType(IdType::UNDEFINED)
{
}

int ExpectedCertItem::copyFrom (
        const ExpectedCertItem* item
)
{
    if (!item) return RET_UAPKI_INVALID_PARAMETER;

    m_CertEntity = item->getCertEntity();
    m_IdType = item->getIdType();
    if (item->getKeyId()) {
        if (!m_KeyId.set(ba_copy_with_alloc(item->getKeyId(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }
    if (item->getIssuerName()) {
        if (!m_IssuerName.set(ba_copy_with_alloc(item->getIssuerName(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }
    if (item->getSerialNumber()) {
        if (!m_SerialNumber.set(ba_copy_with_alloc(item->getSerialNumber(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }

    return RET_OK;
}

int ExpectedCertItem::setResponderId (
        const bool isKeyId,
        const ByteArray* baResponderId
)
{
    if (!baResponderId) return RET_UAPKI_INVALID_PARAMETER;

    SmartBA& rsba_dst = (isKeyId) ? m_KeyId : m_IssuerName;
    if (!rsba_dst.set(ba_copy_with_alloc(baResponderId, 0, 0))) return RET_UAPKI_GENERAL_ERROR;

    m_IdType = IdType::ORS_IDTYPE;

    return RET_OK;
}

int ExpectedCertItem::setSignerIdentifier (
        const ByteArray* baKeyIdOrSN,
        const ByteArray* baIssuerName
)
{
    if (!baKeyIdOrSN) return RET_UAPKI_INVALID_PARAMETER;

    if (!baIssuerName) {
        if (!m_KeyId.set(ba_copy_with_alloc(baKeyIdOrSN, 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }
    else {
        if (
            !m_SerialNumber.set(ba_copy_with_alloc(baKeyIdOrSN, 0, 0)) ||
            !m_IssuerName.set(ba_copy_with_alloc(baIssuerName, 0, 0))
        ) return RET_UAPKI_GENERAL_ERROR;
    }

    m_IdType = IdType::CER_IDTYPE;

    return RET_OK;
}



ExpectedCrlItem::ExpectedCrlItem (void)
    : m_ThisUpdate(0)
    , m_NextUpdate(0)
{
}

int ExpectedCrlItem::copyFrom (
        const ExpectedCrlItem* item
)
{
    if (!item) return RET_UAPKI_INVALID_PARAMETER;

    if (item->getAuthorityKeyId()) {
        if (!m_AuthorityKeyId.set(ba_copy_with_alloc(item->getAuthorityKeyId(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }
    if (item->getName()) {
        if (!m_Name.set(ba_copy_with_alloc(item->getName(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }
    m_Url = item->getUrl();
    m_ThisUpdate = item->getThisUpdate();
    m_NextUpdate = item->getNextUpdate();
    if (item->getCrlNumber()) {
        if (!m_CrlNumber.set(ba_copy_with_alloc(item->getCrlNumber(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }

    return RET_OK;
}

int ExpectedCrlItem::set (
        const Cert::CerItem* cerSubject,
        const Crl::CrlItem* crlFull
)
{
    if (!cerSubject) return RET_UAPKI_INVALID_PARAMETER;

    if (!m_AuthorityKeyId.set(ba_copy_with_alloc(cerSubject->getAuthorityKeyId(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    if (!m_Name.set(ba_copy_with_alloc(cerSubject->getIssuer(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;

    const Cert::CerItem::Uris& uris = cerSubject->getUris();
    const vector<string>& uris_crl = (crlFull) ? uris.deltaCrl : uris.fullCrl;
    if (crlFull) {
        m_ThisUpdate = crlFull->getThisUpdate();
        m_NextUpdate = crlFull->getNextUpdate();
        if (!m_CrlNumber.set(ba_copy_with_alloc(crlFull->getCrlNumber(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    }
    m_Url = Util::joinStrings(uris_crl);

    return RET_OK;
}


CertValidator::CertValidator (void)
    : m_LibConfig(nullptr)
    , m_CerStore(nullptr)
    , m_CrlStore(nullptr)
    , m_ValidationType(Cert::ValidationType::UNDEFINED)
    , m_CheckTrustedRoot(false)
    , m_CaRemovesExpiredCerts(false)
    , m_DeltaCrlRequired(true)
    , m_RevocationMinThisUpdate(0)
    , m_FreshnessTime(0)
    , m_Freshness{ false, LibraryConfig::OcspParams::MAX_FRESHNESS_DEFAULT }
    , m_IsStatusKnown(false)
    , m_OnlyKnownData(false)
{
}

CertValidator::~CertValidator (void)
{
    for (auto it : m_CertChain) {
        delete it;
    }
    for (auto it : m_ObtainedCerts) {
        delete it;
    }

    for (auto it : m_ExpectedCerts) {
        delete it;
    }
    for (auto it : m_ExpectedCrls) {
        delete it;
    }
}

bool CertValidator::init (
        CertValidator& iCertValidator
)
{
    m_LibConfig = iCertValidator.getLibConfig();
    m_CerStore = iCertValidator.getCerStore();
    m_CrlStore = iCertValidator.getCrlStore();
    m_ValidationType = iCertValidator.getValidationType();
    m_CheckTrustedRoot = iCertValidator.getCheckTrustedRoot();
    m_CaRemovesExpiredCerts = iCertValidator.getCaRemovesExpiredCerts();
    m_RevocationMinThisUpdate = iCertValidator.getRevocationMinThisUpdate();
    m_FreshnessTime = iCertValidator.m_FreshnessTime;
    m_Freshness = iCertValidator.m_Freshness;

    return (m_LibConfig && m_CerStore && m_CrlStore);
}

bool CertValidator::init (
        CertValidator* iCertValidator
)
{
    if (iCertValidator) {
        m_LibConfig = iCertValidator->getLibConfig();
        m_CerStore = iCertValidator->getCerStore();
        m_CrlStore = iCertValidator->getCrlStore();
        m_ValidationType = iCertValidator->getValidationType();
        m_CheckTrustedRoot = iCertValidator->getCheckTrustedRoot();
        m_CaRemovesExpiredCerts = iCertValidator->getCaRemovesExpiredCerts();
        m_RevocationMinThisUpdate = iCertValidator->getRevocationMinThisUpdate();
        m_FreshnessTime = iCertValidator->m_FreshnessTime;
        m_Freshness = iCertValidator->m_Freshness;
    }

    return (m_LibConfig && m_CerStore && m_CrlStore);
}

bool CertValidator::init (
        LibraryConfig* iLibConfig,
        Cert::CerStore* iCerStore,
        Crl::CrlStore* iCrlStore
)
{
    m_LibConfig = iLibConfig;
    m_CerStore = iCerStore;
    m_CrlStore = iCrlStore;
    if (!m_LibConfig || !m_CerStore || !m_CrlStore) return false;
    m_Freshness = { false, m_LibConfig->getOcsp().maxFreshness };

    //  Every method that builds a certification path starts here: a trusted list whose time has come is asked for first
    updateTrustLists(*m_CerStore, m_LibConfig->getHttp());
    return true;
}

void CertValidator::setValidationType (
        const Cert::ValidationType validationType
)
{
    m_ValidationType = validationType;
}

void CertValidator::setCheckTrustedRoot (
        const bool checkTrustedRoot
)
{
    m_CheckTrustedRoot = checkTrustedRoot;
}

void CertValidator::setCaRemovesExpiredCerts (
        const bool caRemovesExpiredCerts
)
{
    m_CaRemovesExpiredCerts = caRemovesExpiredCerts;
}

int CertValidator::addChainItem (
        vector<CertChainItem*>& chainItems,
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        CertChainItem** chainItem,
        bool& isNewItem
)
{
    for (const auto& it : chainItems) {
        if (cerItem->equalCertId(it->getSubjectCertId())) {
            *chainItem = it;
            isNewItem = false;
            return RET_OK;
        }
    }

    CertChainItem* new_item = new CertChainItem(certEntity, cerItem);
    *chainItem = new_item;
    if (!new_item) return RET_UAPKI_GENERAL_ERROR;
    //  No revocation status is looked for (the chain above it is checked as usual, EN 319 412-1 5.2.1 NOTE 2)
    if (isStatusNotChecked(certEntity, cerItem)) {
        new_item->setValidationType(Cert::ValidationType::NONE);
    }

    isNewItem = true;
    chainItems.push_back(new_item);
    return new_item->decodeName();
}

//  The issuers of a certificate: CA, not more intermediate certificates than pathLenConstraint, the name and policy
//  constraints. certs - the certificate and its issuers one after another; hasAnchor - the last one is the trust anchor (or
//  a self-signed root)
static ChainConstraint checkIssuers (
        const vector<const Cert::CerItem*>& certs,
        const bool hasAnchor
)
{
    size_t cnt_intermediates = 0;
    for (size_t i = 1; i < certs.size(); i++) {
        const Cert::CerItem* cer_issuer = certs[i];
        //  As OpenSSL check_ca(): an intermediate CA has basicConstraints cA, a root without basicConstraints
        //  is accepted with keyCertSign (legacy); keyCertSign itself is checked with the signature (CerItem::verify)
        //  A CA certificate (not a trust anchor) without ocsp-nocheck and noRevAvail
        if (
            (cer_issuer->hasOcspNoCheckExtension() || cer_issuer->hasNoRevAvailExtension()) &&
            !cer_issuer->isTrustAnchorCandidate()
        ) {
            return ChainConstraint::FORBIDDEN_EXTENSION;
        }
        if (!cer_issuer->getCertExtKeyUsage().isCa()) {
            const bool legacy_root = cer_issuer->isSelfSigned() &&
                !cer_issuer->getCertExtKeyUsage().isCaExtnPresent() &&
                cer_issuer->keyUsageByBit(KeyUsage_keyCertSign);
            if (!legacy_root) return ChainConstraint::ISSUER_NOT_CA;
        }
        const int path_len = cer_issuer->getCertExtKeyUsage().pathLen();
        if ((path_len >= 0) && (cnt_intermediates > (size_t)path_len)) return ChainConstraint::PATH_LENGTH;

        //  A self-issued certificate (key rollover) does not count, RFC 5280, 6.1.4 (l)
        if (!sameName(cer_issuer->getSubject(), cer_issuer->getIssuer())) {
            cnt_intermediates++;
        }
    }

    //  The path of RFC 5280, 6.1: from the trust anchor, which is not a part of it, to the certificate
    vector<const Cert::CerItem*> path(certs.rbegin(), certs.rend());
    if (hasAnchor && !path.empty()) {
        path.erase(path.begin());
    }
    switch (checkPathConstraints(path)) {
    case PathConstraint::NAMES:     return ChainConstraint::NAME_CONSTRAINTS;
    case PathConstraint::POLICIES:  return ChainConstraint::POLICY_CONSTRAINTS;
    default:                        return ChainConstraint::NONE;
    }
}

bool CertValidator::isValidPath (
        const Cert::CerItem* cerItem,
        const vector<Cert::CerItem*>& issuers,
        const uint64_t msTrustTime,
        const uint64_t msValidTime
) const
{
    vector<const Cert::CerItem*> certs(issuers.begin(), issuers.end());
    certs.insert(certs.begin(), cerItem);
    return std::all_of(issuers.begin(), issuers.end(), [this, msTrustTime, msValidTime](const Cert::CerItem* it) {
        return (it->isTrustedAt(msTrustTime) || (it->checkValidity(msValidTime) == RET_OK)) &&
            ((it->getKeyUsage() == 0) || it->keyUsageByBit(KeyUsage_keyCertSign)) && !isExcludedIssuer(it);
    }) && (checkIssuers(certs, true) == ChainConstraint::NONE);
}

int CertValidator::buildCertChain (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        vector<CertChainItem*>& chainItems,
        CertChainItem** subjectItem,
        const uint64_t msTrustTime,
        const uint64_t msValidTime
)
{
    if (!cerItem) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    const uint64_t trust_time = (msTrustTime > 0) ? msTrustTime : TimeUtil::mtimeNow();
    const ByteArray* ba_authkeyid_notfound = nullptr;
    vector<Cert::CerItem*> chain_certs;
    CertChainItem* added_cci = nullptr;
    bool is_newitem = false;

    ret = addChainItem(chainItems, certEntity, cerItem, &added_cci, is_newitem);
    if (ret != RET_OK) return ret;
    if (subjectItem) {
        *subjectItem = added_cci;
    }
    if (is_newitem) {
        added_cci->setTrustAt(cerItem->isTrustedAt(trust_time));
    }
    //  The certificate is trusted itself at the time: it is the trust anchor of its path, its issuers are not needed
    if (!cerItem->isSelfSigned() && cerItem->isTrustedAt(trust_time)) {
        added_cci->setTrustAnchor();
        return RET_OK;
    }

    //  Issuers by the authority key id, up to a trusted or a self-signed certificate. Each link verifies the signature
    //  of its issuer; whether the root is trusted is decided by the caller (checkTrustedRoot, VERIFY)
    int ret_chain = m_CerStore->getChainCerts(cerItem, chain_certs, &ba_authkeyid_notfound);
    {
        //  A path to a certificate trusted at the time is preferred, all its certificates valid then and its constraints met;
        //  next - any path to a trusted one; without such a path - the one already found, it tells what is missing
        const auto is_anchor = [trust_time](const Cert::CerItem& cerIssuer) -> bool { return cerIssuer.isTrustedAt(trust_time); };
        const uint64_t valid_time = (msValidTime > 0) ? msValidTime : trust_time;
        const auto is_valid = [this, cerItem, trust_time, valid_time](const vector<Cert::CerItem*>& issuers) -> bool { return isValidPath(cerItem, issuers, trust_time, valid_time); };
        const auto is_valid_now = [this, cerItem, trust_time](const vector<Cert::CerItem*>& issuers) -> bool { return isValidPath(cerItem, issuers, trust_time, trust_time); };
        const auto anchor = std::find_if(chain_certs.begin(), chain_certs.end(), [&is_anchor](const Cert::CerItem* it) { return is_anchor(*it); });
        const bool is_trusted = (anchor != chain_certs.end());
        if (
            !(is_trusted && is_valid(vector<Cert::CerItem*>(chain_certs.begin(), anchor + 1))) && (
                m_CerStore->findChainCerts(cerItem, is_anchor, is_valid, chain_certs) ||
                ((valid_time != trust_time) && m_CerStore->findChainCerts(cerItem, is_anchor, is_valid_now, chain_certs)) ||
                (!is_trusted && m_CerStore->findChainCerts(cerItem, is_anchor, nullptr, chain_certs))
            )
        ) {
            ret_chain = RET_OK;
        }
    }
    if ((ret_chain != RET_OK) && (ret_chain != RET_UAPKI_CERT_ISSUER_NOT_FOUND)) return ret_chain;

    for (const auto& it : chain_certs) {
        added_cci->setIssuer(it);
        ret = addChainItem(chainItems, CertEntity::INTERMEDIATE, it, &added_cci, is_newitem);
        if (ret != RET_OK) return ret;
        //  The path of a signer of revocation data has come to a certificate of the path already built: the rest of it is
        //  there, and another certificate of the same issuer does not take its place
        if (!is_newitem && added_cci->getIssuer()) return RET_OK;
        //  The chain ends at the first certificate trusted at the time: the trust anchor (RFC 5280, 6.1), whether
        //  it is self-signed or not. What is above it is not a part of the path
        const bool is_trusted = it->isTrustedAt(trust_time);
        if (is_newitem) {
            added_cci->setTrustAt(is_trusted);
        }
        else {
            added_cci->addTrust(is_trusted);
        }
        if (is_trusted) {
            added_cci->setRoot();
            return RET_OK;
        }
    }

    if (ret_chain == RET_OK) {
        if (added_cci->isSelfSigned()) {
            added_cci->setRoot();
        }
        return RET_OK;
    }

    //  The issuer of the last certificate is missing: it stays unverified, the issuer is expected. A certificate
    //  without the key identifier in authorityKeyIdentifier does not name its issuer by a key identifier
    if (!ba_authkeyid_notfound) return RET_UAPKI_CERT_ISSUER_NOT_FOUND;
    ret = addExpectedCertByKeyId(CertEntity::INTERMEDIATE, ba_authkeyid_notfound);
    return (ret == RET_OK) ? RET_UAPKI_CERT_ISSUER_NOT_FOUND : ret;
}

int CertValidator::verifyTrustedPath (
        Cert::CerItem* cerSubject,
        const uint64_t validateTime
)
{
    //  The trust is decided at the validation time (a certificate of a trusted list is trusted while its service
    //  is provided)
    vector<CertChainItem*> chain;
    int ret = buildCertChain(CertEntity::UNDEFINED, cerSubject, chain, nullptr, validateTime);
    if (ret == RET_OK) {
        for (const auto it : chain) {
            ret = it->getSubject()->verify(it->getIssuer());
            if (ret != RET_OK) break;
        }
    }
    if (ret == RET_OK) {
        //  The same constraints of the chain as for signing and VERIFY
        for (const auto it : chain) {
            if (checkChainConstraints(*it, chain, false) != ChainConstraint::NONE) {
                ret = RET_UAPKI_INVALID_KEY_USAGE;
                break;
            }
        }
    }
    if (ret == RET_OK) {
        const CertChainItem* root = chain.back();
        if ((root->getCertEntity() != CertEntity::ROOT) || !root->isTrusted()) {
            ret = RET_UAPKI_CERT_NOT_TRUSTED;
        }
    }
    for (auto it : chain) {
        delete it;
    }
    return ret;
}

//  A certificate is used (to sign, as the TSA of a time-stamp just obtained) only when its status is "good"
static int certStatusToError (
        const CertStatus certStatus
)
{
    switch (certStatus) {
    case CertStatus::GOOD:      return RET_OK;
    case CertStatus::REVOKED:   return RET_UAPKI_CERT_STATUS_REVOKED;
    default:                    return RET_UAPKI_CERT_STATUS_UNKNOWN;
    }
}

//  The chain is the certificate of the TSA alone, trusted by a trusted list: the service of qualified time-stamps
//  (TSA/QTST, National-TSA/QTST, MR-TSA/QTST) is granted at the time
static bool isTsaAnchor (
        const CertChainItem& chainRoot,
        const CertEntity certEntity,
        const Cert::CerItem* cerItem,
        const uint64_t msTime
)
{
    return (certEntity == CertEntity::TSP) &&
        (chainRoot.getSubject() == cerItem) &&
        chainRoot.isTrusted() &&
        cerItem->hasActiveTrustService("TSA/QTST", msTime);
}

int CertValidator::getStatus (
        Cert::CerItem* cerItem,
        const CertEntity certEntity,
        const uint64_t validateTime
)
{
    if (!cerItem) return RET_UAPKI_INVALID_PARAMETER;

    if (m_ValidationType <= Cert::ValidationType::NONE) {
        CertChainItem* entity = new CertChainItem(certEntity, cerItem);
        if (!entity) return RET_UAPKI_GENERAL_ERROR;
        m_CertChain.push_back(entity);
        return RET_OK;
    }

    int ret = RET_OK;
    vector<CertChainItem*> chain;
    vector<Cert::CerItem*> ocsp_signers, crl_signers;
    CertChainItem* root = nullptr;
    bool is_tsa_anchor = false;

    //  Build a chain of certs: [cerItem, its issuer, ..., root]
    ret = buildCertChain(certEntity, cerItem, chain, nullptr, validateTime);
    for (const auto it : chain) {
        //  The items are owned by m_CertChain
        m_CertChain.push_back(it);
    }
    DO(ret);
    root = chain.back();
    //  A TSA is its own trust anchor when a trusted list grants the time-stamping service at the time: the certificate
    //  of the service identifies it (ETSI TS 119 612, 5.5.3), the status is told by the list. Only for a TSA: the
    //  certificate of a signer always needs its issuer and its revocation status, even if it is trusted itself
    is_tsa_anchor = isTsaAnchor(*root, certEntity, cerItem, validateTime);
    if (!is_tsa_anchor && (root->getCertEntity() != CertEntity::ROOT)) {
        SET_ERROR(RET_UAPKI_CERT_ISSUER_NOT_FOUND);
    }

    //  Check signature in chain-certs (the verdicts are cached, see setIssuer() and setRoot())
    for (const auto it : chain) {
        DO(it->getSubject()->verify(it->getIssuer()));
    }

    //  The root must be trusted only if asked: who to trust is decided by the one who verifies a signature
    if (m_CheckTrustedRoot && !root->isTrusted()) {
        SET_ERROR(RET_UAPKI_CERT_NOT_TRUSTED);
    }

    //  check validity in chain-certs
    for (const auto it : chain) {
        DO(it->getSubject()->checkValidity(validateTime));
    }

    //  check status in chain-certs (the root has no status, nor a certificate without revocation check):
    //  the certificate is used only with the status "good" (validateByOcsp() and validateByCrl() report
    //  a status, the error is only that it is not obtained)
    for (const auto it : chain) {
        if ((it == root) || isStatusNotChecked(it->getCertEntity(), it->getSubject())) continue;
        //  The CA of a certificate may give its status only by CRL (usual for the certificates of CAs), as VERIFY
        const Cert::CerItem::Uris& uris = it->getSubject()->getUris();
        const bool is_only_crl = uris.ocsp.empty() && !uris.fullCrl.empty();
        DO(validateStatus(*it, validateTime, (m_ValidationType == Cert::ValidationType::OCSP) && !is_only_crl));
        if (it->getValidationType() == Cert::ValidationType::OCSP) {
            DO(addUniqueItem(ocsp_signers, it->getResultValidationByOcsp().cerResponder));
        }
        else {
            DO(addUniqueItem(crl_signers, it->getResultValidationByCrl().cerIssuer));
        }
    }

    //  check restrictions
    if (!checkCertUsage(certEntity, cerItem)) {
        SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
    }
    for (const auto it : chain) {
        if (checkChainConstraints(*it, chain, false) != ChainConstraint::NONE) {
            SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
        }
    }
    if (!is_tsa_anchor && !root->getSubject()->getCertExtKeyUsage().isCa()) {
        SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
    }

    //  check obtained certs: the status of a delegated OCSP responder (unless id-pkix-ocsp-nocheck)
    for (const auto it : ocsp_signers) {
        if (findItemByCertId(chain, it)) continue;
        DO(checkResponderStatus(it));
        DO(addUniqueItem(m_ObtainedCerts, CertEntity::OCSP, it));
    }
    for (const auto it : crl_signers) {
        if (findItemByCertId(chain, it)) continue;
        DO(addUniqueItem(m_ObtainedCerts, CertEntity::CRL, it));
    }

cleanup:
    return ret;
}

int CertValidator::validateStatus (
        CertChainItem& chainItem,
        const uint64_t validateTime,
        const bool byOcsp
)
{
    int ret = RET_OK;

    if (byOcsp) {
        //  The responder is checked in validateByOcsp(): authorized for the issuer (RFC 6960)
        DO(validateByOcsp(
            chainItem.getSubject(),
            chainItem.getIssuer(),
            chainItem.getResultValidationByOcsp()
        ));
        if (!chainItem.getResultValidationByOcsp().signedBySubject) {
            chainItem.setValidationType(Cert::ValidationType::OCSP);
            DO(certStatusToError(chainItem.getResultValidationByOcsp().singleResponseInfo.certStatus));
            return isRevokedByKnownCrl(chainItem.getSubject()) ? RET_UAPKI_CERT_STATUS_REVOKED : RET_OK;
        }
    }
    DO(validateByCrl(
        chainItem.getSubject(),
        validateTime,
        true,
        chainItem.getResultValidationByCrl()
    ));
    chainItem.setValidationType(Cert::ValidationType::CRL);
    DO(certStatusToError(chainItem.getResultValidationByCrl().certStatus));

cleanup:
    return ret;
}

int CertValidator::obtainFreshData (
        CertChainItem& chainItem,
        const bool byOcsp,
        const uint64_t msTime,
        const uint32_t freshness,
        const bool isObtained
)
{
    if ((freshness > 0) && chainItem.isStatusDataFresh(msTime, freshness)) return RET_OK;

    for (int repeated = isObtained ? 1 : 0; ; repeated++) {
        if (repeated > 0) {
            //  The clocks of a time-stamping service and of an OCSP responder may differ: with 0 a response issued no more
            //  than CLOCKS_DIFFERENCE_MS before the time is asked for again a second later, twice at most
            if (!byOcsp || (freshness > 0) || (repeated > 2) || !chainItem.isStatusDataFresh(msTime - CLOCKS_DIFFERENCE_MS, 0)) {
                return RET_UAPKI_CERT_STATUS_UNKNOWN;
            }
            TimeUtil::msSleep(1000);
        }
        //  An OCSP response is asked for; a CRL is downloaded unless the store has one that meets the freshness
        chainItem.setResultValidationByOcsp(std::make_shared<ResultValidationByOcsp>());
        chainItem.setResultValidationByCrl(ResultValidationByCrl());
        setRevocationMinThisUpdate(byOcsp ? REVOCATION_FROM_NETWORK : (msTime - (uint64_t)freshness * 1000 + ((freshness > 0) ? 1 : 0)));
        const int ret = validateStatus(chainItem, TimeUtil::mtimeNow(), byOcsp);
        setRevocationMinThisUpdate(0);
        if (ret != RET_OK) return ret;
        if (chainItem.isStatusDataFresh(msTime, freshness)) return RET_OK;
    }
}

int CertValidator::obtainFreshStatus (
        const uint64_t msTime,
        const uint32_t freshness
)
{
    int ret = RET_OK;
    vector<Cert::CerItem*> responders;

    //  The certificates getStatus() determined the status of, the same way: by OCSP or by CRL
    for (const auto it : m_CertChain) {
        const bool by_ocsp = (it->getValidationType() == Cert::ValidationType::OCSP);
        if (!by_ocsp && (it->getValidationType() != Cert::ValidationType::CRL)) continue;
        DO(obtainFreshData(*it, by_ocsp, msTime, freshness));
        if (it->getValidationType() == Cert::ValidationType::OCSP) {
            DO(addUniqueItem(responders, it->getResultValidationByOcsp().cerResponder));
        }
        else if (!findItemByCertId(m_CertChain, it->getResultValidationByCrl().cerIssuer)) {
            DO(addUniqueItem(m_ObtainedCerts, CertEntity::CRL, it->getResultValidationByCrl().cerIssuer));
        }
    }

    //  The certificates of the OCSP responders without id-pkix-ocsp-nocheck that are not services of a trusted list, as
    //  VERIFY: by OCSP if the certificate names its responder, else by CRL
    for (const auto it : responders) {
        if (findItemByCertId(m_CertChain, it) || (m_CertChain.front()->getIssuer() == it) || isStatusNotChecked(CertEntity::OCSP, it)) continue;
        DO(addUniqueItem(m_ObtainedCerts, CertEntity::OCSP, it));
        if (it->hasActiveTrustService("OCSP", TimeUtil::mtimeNow())) continue;

        const bool by_ocsp = !it->getUris().ocsp.empty();
        CertChainItem responder(CertEntity::OCSP, it);
        Cert::CerItem* cer_issuer = nullptr;
        bool is_selfsigned = false;
        DO(m_CerStore->getIssuerCert(it, &cer_issuer, is_selfsigned));
        responder.setIssuer(cer_issuer);
        if ((freshness > 0) || !by_ocsp) {
            //  What the caches have is used if it meets the freshness (a CRL in force at the time does)
            DO(validateStatus(responder, TimeUtil::mtimeNow(), by_ocsp));
            if (responder.isStatusDataFresh(msTime, freshness)) continue;
        }
        DO(obtainFreshData(responder, by_ocsp, msTime, freshness));
    }

cleanup:
    return ret;
}

int CertValidator::checkResponderStatus (
        Cert::CerItem* cerResponder
)
{
    if (isStatusNotChecked(CertEntity::OCSP, cerResponder) || cerResponder->getUris().ocsp.empty()) return RET_OK;
    //  An OCSP service of a trusted list: its status is the one the list gives, as VERIFY
    if (cerResponder->hasActiveTrustService("OCSP", TimeUtil::mtimeNow())) return RET_OK;

    int ret = RET_OK;
    Cert::CerItem* cer_issuer = nullptr;
    bool is_selfsigned = false;
    ResultValidationByOcsp result_validation;

    DO(m_CerStore->getIssuerCert(cerResponder, &cer_issuer, is_selfsigned));
    DO(validateByOcsp(cerResponder, cer_issuer, result_validation));
    //  A response of a responder that is not proven good proves nothing. The responder of its own certificate tells nothing
    //  about it: there is nobody else to ask, as for a responder without an OCSP address
    if ((result_validation.singleResponseInfo.certStatus != CertStatus::GOOD) && !result_validation.signedBySubject) {
        SET_ERROR(RET_UAPKI_OCSP_RESPONSE_VERIFY_FAILED);
    }

cleanup:
    return ret;
}

void CertValidator::dropStatusData (void)
{
    for (const auto it : m_CertChain) {
        it->setResultValidationByOcsp(std::make_shared<ResultValidationByOcsp>());
        it->setResultValidationByCrl(ResultValidationByCrl());
    }
}

int CertValidator::obtainTsaAnchorStatus (
        Cert::CerItem* cerTsa,
        bool& isObtained
)
{
    isObtained = true;
    if (!cerTsa) return RET_UAPKI_INVALID_PARAMETER;
    if (m_ValidationType != Cert::ValidationType::OCSP) return RET_OK;

    CertChainItem* tsa_item = nullptr;
    for (const auto it : m_CertChain) {
        if (it->getSubject() == cerTsa) {
            tsa_item = it;
            break;
        }
    }
    //  Not an anchor: its status is already determined by getStatus()
    if (!tsa_item || (tsa_item->getIssuer() != cerTsa) || cerTsa->isSelfSigned()) return RET_OK;

    isObtained = false;
    Cert::CerItem* cer_issuer = nullptr;
    bool is_selfsigned = false;
    if (
        (m_CerStore->getIssuerCert(cerTsa, &cer_issuer, is_selfsigned) != RET_OK) ||
        !cer_issuer ||
        !m_CerStore->isSignedBy(*cerTsa, *cer_issuer)
    ) return RET_OK;

    int ret = addUniqueItem(m_ObtainedCerts, CertEntity::INTERMEDIATE, cer_issuer);
    if (ret != RET_OK) return ret;

    ResultValidationByOcsp& by_ocsp = tsa_item->getResultValidationByOcsp();
    if (validateByOcsp(cerTsa, cer_issuer, by_ocsp) == RET_OK) {
        const CertStatus cert_status = by_ocsp.singleResponseInfo.certStatus;
        //  The answer is obtained and it is "revoked": such a time-stamp is not used (RFC 3161, 4)
        if (cert_status == CertStatus::REVOKED) return RET_UAPKI_CERT_STATUS_REVOKED;
        isObtained = (cert_status == CertStatus::GOOD) &&
            (!by_ocsp.cerResponder || (checkResponderStatus(by_ocsp.cerResponder) == RET_OK));
    }
    if (isObtained) {
        //  The response goes to the signature: obtainFreshStatus() judges it as the status data of any other certificate
        tsa_item->setIssuer(cer_issuer);
        tsa_item->setValidationType(Cert::ValidationType::OCSP);
        return addUniqueItem(m_ObtainedCerts, CertEntity::OCSP, by_ocsp.cerResponder);
    }

    //  Nothing of a response that proves nothing gets into the signature
    by_ocsp.basicOcspResponse.clear();
    by_ocsp.ocspIdentifier.clear();
    by_ocsp.ocspResponse.clear();
    return RET_OK;
}

int CertValidator::getCertByIssuerAndSN (
        const CertEntity certEntity,
        const ByteArray* baIssuerAndSN,
        Cert::CerItem** cerItem
)
{
    const int ret = m_CerStore->getCertByIssuerAndSN(baIssuerAndSN, cerItem);
    if (ret == RET_UAPKI_CERT_NOT_FOUND) {
        if (addExpectedCertByIssuerAndSN(certEntity, baIssuerAndSN) != RET_OK) return RET_UAPKI_GENERAL_ERROR;
    }
    return ret;
}

int CertValidator::getCertByKeyId (
        const CertEntity certEntity,
        const ByteArray* baKeyId,
        Cert::CerItem** cerItem
)
{
    const int ret = m_CerStore->getCertByKeyId(baKeyId, cerItem);
    if (ret == RET_UAPKI_CERT_NOT_FOUND) {
        if (addExpectedCertByKeyId(certEntity, baKeyId) != RET_OK) return RET_UAPKI_GENERAL_ERROR;
    }
    return ret;
}

int CertValidator::getCertBySID (
        const CertEntity certEntity,
        const ByteArray* baSID,
        Cert::CerItem** cerItem
)
{
    const int ret = m_CerStore->getCertBySID(baSID, cerItem);
    if (ret == RET_UAPKI_CERT_NOT_FOUND) {
        if (addExpectedCertBySID(certEntity, baSID) != RET_OK) return RET_UAPKI_GENERAL_ERROR;
    }
    return ret;
}

int CertValidator::getIssuerCert (
        Cert::CerItem* cerSubject,
        Cert::CerItem** cerIssuer,
        bool& isSelfSigned
)
{
    const int ret = m_CerStore->getIssuerCert(cerSubject, cerIssuer, isSelfSigned);
    if (ret == RET_UAPKI_CERT_ISSUER_NOT_FOUND) {
        if (addExpectedCertByKeyId(CertEntity::CA, cerSubject->getAuthorityKeyId()) != RET_OK) return RET_UAPKI_GENERAL_ERROR;
    }
    return ret;
}

int CertValidator::validateByCrl (
        Cert::CerItem* cerSubject,
        const uint64_t validateTime,
        const bool needUpdateCert,
        ResultValidationByCrl& resultValidation,
        JSON_Object* joResult,
        const bool onlyKnown,
        const bool isResponder
)
{
    if (!cerSubject) return RET_UAPKI_INVALID_PARAMETER;

    lock_guard<mutex> lock(cerSubject->getStatusMutex());

    int ret = RET_OK;
    Crl::CrlItem* crl_item = nullptr;
    Crl::CrlItem* crl_full = nullptr;
    CertStatus cert_status = CertStatus::UNDEFINED;
    vector<const Crl::RevokedCertItem*> revoked_items;

    if (joResult) {
        DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(resultValidation.certStatus)));
        DO_JSON(json_object_set_value(joResult, "full", json_value_init_object()));
    }
    ret = getCrls(cerSubject, validateTime, onlyKnown, isResponder, resultValidation, joResult);
    if (ret == RET_OK) {
        DO(resultValidation.crlFull->revokedCerts(cerSubject, revoked_items));
        //  The entries of a delta CRL that is not newer than the full one are in the full one
        if (ba_cmp(resultValidation.crlItem->getCrlNumber(), resultValidation.crlFull->getCrlNumber()) > 0) {
            DO(resultValidation.crlItem->revokedCerts(cerSubject, revoked_items));
        }
    }
    if (
        std::none_of(revoked_items.begin(), revoked_items.end(), [](const Crl::RevokedCertItem* it) { return it->isFinal(); }) &&
        findRevocation(cerSubject, resultValidation, revoked_items)
    ) {
        ret = RET_OK;
        if (joResult) {
            DO(json_object_set_base64(json_object_get_object(joResult, "full"), "crlId", resultValidation.crlFull->getCrlId()));
        }
    }
    crl_full = resultValidation.crlFull;
    crl_item = resultValidation.crlItem;
    resultValidation.issuedAfterExpiration = false;
    DO(ret);

    DEBUG_OUTCON(for (auto& it : revoked_items) {
        printf("revocationDate: %lld  crlReason: %i  invalidityDate: %lld\n", it->revocationDate, it->crlReason, it->invalidityDate);
    });
    (void)Crl::findRevokedCert(
        revoked_items,
        validateTime,
        resultValidation.certStatus,
        resultValidation.revokedCertItem
    );
    cert_status = resultValidation.certStatus;
    //  Good at the time, revoked later: the entry is kept (the time-stamps of a TSA, see tsaKeyTrust())
    resultValidation.hasRevokedLater = false;
    if (resultValidation.certStatus == CertStatus::GOOD) {
        for (const auto& it : Crl::entriesInForce(revoked_items)) {
            if ((it->crlReason == CrlReason::REMOVE_FROM_CRL) || (it->revocationDate <= validateTime)) continue;
            //  the entry of a compromise, or without a reason, is the one that matters
            const bool is_bad = (it->crlReason == CrlReason::UNDEFINED) || (it->crlReason == CrlReason::UNSPECIFIED) ||
                (it->crlReason == CrlReason::KEY_COMPROMISE) || (it->crlReason == CrlReason::CA_COMPROMISE) ||
                (it->crlReason == CrlReason::AA_COMPROMISE);
            if (!resultValidation.hasRevokedLater || is_bad) {
                resultValidation.revokedLater = *it;
                resultValidation.hasRevokedLater = true;
            }
            if (is_bad) break;
        }
    }
    //  Not in a CRL (full or delta) issued after the certificate expired: not proven not revoked
    if (
        (resultValidation.certStatus == CertStatus::GOOD) && !resultValidation.hasRevokedLater && (
            !revocationCoversCert(cerSubject, crl_full->getThisUpdate(), crl_full->getExpiredCertsOnCrl(), m_CaRemovesExpiredCerts,
                resultValidation.cerIssuer->expiredCertsSince(crl_full->getThisUpdate())) ||
            !revocationCoversCert(cerSubject, crl_item->getThisUpdate(), crl_item->getExpiredCertsOnCrl(), m_CaRemovesExpiredCerts,
                resultValidation.cerIssuer->expiredCertsSince(crl_item->getThisUpdate()))
        )
    ) {
        resultValidation.certStatus = CertStatus::UNDEFINED;
        resultValidation.issuedAfterExpiration = true;
    }

    if (joResult) {
        DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(resultValidation.certStatus)));
        if (resultValidation.certStatus == CertStatus::REVOKED) {
            DO_JSON(json_object_set_string(joResult, "revocationReason", Crl::crlReasonToStr(resultValidation.revokedCertItem.crlReason)));
            if (resultValidation.revokedCertItem.revocationDate > 0) {
                const string s_time = TimeUtil::mtimeToFtime(resultValidation.revokedCertItem.revocationDate);
                DO_JSON(json_object_set_string(joResult, "revocationTime", s_time.c_str()));
            }
        }
    }

    if (needUpdateCert) {
        cerSubject->getCertStatusByCrl().set(
            cert_status,
            crl_item->getNextUpdate(),
            crl_item->getCrlId()
        );
    }

cleanup:
    for (auto& it : revoked_items) {
        delete it;
    }
    revoked_items.clear();

    switch (ret) {
    case RET_UAPKI_OFFLINE_MODE:
    case RET_UAPKI_CRL_NOT_DOWNLOADED:
    case RET_UAPKI_CRL_NOT_FOUND:
        (void)addExpectedCrl(cerSubject, crl_full);
        break;
    default: break;
    }
    return ret;
}

int CertValidator::validateByOcsp (
        Cert::CerItem* cerSubject,
        Cert::CerItem* cerIssuer,
        ResultValidationByOcsp& resultValidation,
        JSON_Object* joResult
)
{
    if (!cerSubject) return RET_UAPKI_INVALID_PARAMETER;

    lock_guard<mutex> lock(cerSubject->getStatusMutex());

    int ret = RET_OK;
    const LibraryConfig::OcspParams& ocsp_params = m_LibConfig->getOcsp();
    Cert::CertStatusInfo& certstatusinfo_by_ocsp = cerSubject->getCertStatusByOcsp();
    Ocsp::OcspHelper ocsp_helper;
    SmartBA sba_issuerpublickey, sba_ocsprequest, sba_ocspresponse;
    const ByteArray* pba_ocspresponse = nullptr;

    if (joResult) {
        DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(UapkiNS::CertStatus::UNDEFINED)));
    }

    if (m_LibConfig->getOffline()) {
        SET_ERROR(RET_UAPKI_OFFLINE_MODE);
    }

    //  A cached response issued before the required time (AUGMENT_CMS: revocationFreshness), or one that does not meet the
    //  freshness of the validation policy, is obtained again
    if (
        !certstatusinfo_by_ocsp.isExpired(TimeUtil::mtimeNow()) &&
        (
            ((m_RevocationMinThisUpdate > 0) && (certstatusinfo_by_ocsp.thisUpdate < m_RevocationMinThisUpdate)) ||
            ((m_FreshnessTime > 0) && !isStatusDataFresh(certstatusinfo_by_ocsp.thisUpdate, certstatusinfo_by_ocsp.nextUpdate, m_FreshnessTime, m_Freshness))
        )
    ) {
        certstatusinfo_by_ocsp.needUpdate = true;
    }
    if (!m_ExcludedSigners.empty()) {
        certstatusinfo_by_ocsp.needUpdate = true;
    }
    if (certstatusinfo_by_ocsp.needUpdate) {
        vector<string> shuffled_uris;

        if (m_OnlyKnownData) {
            SET_ERROR(RET_UAPKI_OFFLINE_MODE);
        }
        if (cerSubject->getUris().ocsp.empty()) {
            SET_ERROR(RET_UAPKI_OCSP_URL_NOT_PRESENT);
        }

        DO(ocsp_helper.init());
        if (!cerIssuer) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        DO(publicKeyFromSpki(cerIssuer->getSpki(), &sba_issuerpublickey));
        DO(ocsp_helper.addIssuerAndSN(
            cerSubject->getOcspHashAlgo(),
            cerIssuer->getSubject(),
            sba_issuerpublickey.get(),
            cerSubject->getSerialNumber(),
            cerSubject->isSerialNumberNegative()
        ));
        if (ocsp_params.nonceLen > 0) {
            DO(ocsp_helper.genNonce(ocsp_params.nonceLen));
        }
        DO(ocsp_helper.encodeRequest());
        (void)sba_ocsprequest.set(ocsp_helper.getRequestEncoded(true));

        //  All the OCSP responders of the certificate: the next one if a responder does not respond, refuses
        //  (responseStatus not successful) or answers not an OCSP response
        shuffled_uris = HttpHelper::randomURIs(cerSubject->getUris().ocsp);
        int err_last = RET_UAPKI_OCSP_NOT_RESPONDING;
        for (auto& it : shuffled_uris) {
            sba_ocspresponse.clear();
            if (isFailedRequest(it) || (m_IsStatusKnown && m_CrlStore->isUnreachable(it))) {
                ret = err_last;
                continue;
            }
            ret = HttpHelper::post(
                m_LibConfig->getHttp(),
                it,
                HttpHelper::CONTENT_TYPE_OCSP_REQUEST,
                sba_ocsprequest.get(),
                &sba_ocspresponse
            );
            if (ret != RET_OK) {
                setFailedRequest(it);
                m_CrlStore->setUnreachable(it);
                err_last = ret;
                continue;
            }
            DEBUG_OUTCON(printf("validateByOcsp(), url: '%s', size: %zu\n", it.c_str(), sba_ocspresponse.size()));
            Ocsp::OcspHelper ocsp_probe;
            if (ocsp_probe.parseResponse(sba_ocspresponse.get()) != RET_OK) {
                err_last = RET_UAPKI_OCSP_RESPONSE_INVALID;
            }
            else if (ocsp_probe.getResponseStatus() != Ocsp::ResponseStatus::SUCCESSFUL) {
                err_last = RET_UAPKI_OCSP_RESPONSE_NOT_SUCCESSFUL;
            }
            else {
                ret = RET_OK;
                break;
            }
            ret = err_last;
        }
        if (ret != RET_OK) {
            ret = err_last;
        }
        if (ret != RET_OK) {
            SET_ERROR(ret);
        }
        else if (sba_ocspresponse.empty()) {
            SET_ERROR(RET_UAPKI_OCSP_RESPONSE_INVALID);
        }
    }

    pba_ocspresponse = certstatusinfo_by_ocsp.needUpdate ? sba_ocspresponse.get() : certstatusinfo_by_ocsp.baResult;
    ret = ocsp_helper.parseResponse(pba_ocspresponse);
    if (joResult) {
        DO_JSON(json_object_set_string(joResult, "responseStatus", Ocsp::responseStatusToStr(ocsp_helper.getResponseStatus())));
    }

    if (ret == RET_OK) {
        if (ocsp_helper.getResponseStatus() == Ocsp::ResponseStatus::SUCCESSFUL) {
            DO(processResponseData(
                ocsp_helper,
                cerSubject->getSerialNumber(),
                cerSubject->isSerialNumberNegative(),
                cerIssuer,
                resultValidation,
                nullptr,
                joResult
            ));

            (void)resultValidation.basicOcspResponse.set(ocsp_helper.getBasicOcspResponseEncoded(true));
            DO(ocsp_helper.getOcspIdentifier(&resultValidation.ocspIdentifier));
            if (!resultValidation.ocspResponse.set(ba_copy_with_alloc(pba_ocspresponse, 0, 0))) {
                SET_ERROR(RET_UAPKI_GENERAL_ERROR);
            }

            resultValidation.signedBySubject = isSignedBySubject(resultValidation, cerSubject, cerIssuer);
            if (resultValidation.signedBySubject || isExcludedSigner(resultValidation.cerResponder)) {
                resultValidation.singleResponseInfo.certStatus = CertStatus::UNDEFINED;
                if (joResult) {
                    DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(CertStatus::UNDEFINED)));
                }
            }

            const uint64_t time_now = TimeUtil::mtimeNow();
            const Ocsp::OcspHelper::SingleResponseInfo& single_resp = resultValidation.singleResponseInfo;
            //  A response from the server that is not fresh now (no later nextUpdate, thisUpdate older than
            //  maxFreshness) is rejected
            if (certstatusinfo_by_ocsp.needUpdate && !ocsp_params.isFresh(single_resp.msThisUpdate, single_resp.msNextUpdate, time_now)) {
                SET_ERROR(RET_UAPKI_OCSP_RESPONSE_INVALID);
            }
            //  Cached only while it may be used from the cache (a response older than cacheTime is not cached)
            if (
                certstatusinfo_by_ocsp.needUpdate &&
                (ocsp_params.cacheValidTime(single_resp.msThisUpdate, single_resp.msNextUpdate) > time_now)
            ) {
                DO(certstatusinfo_by_ocsp.set(
                    resultValidation.singleResponseInfo.certStatus,
                    ocsp_params.cacheValidTime(
                        resultValidation.singleResponseInfo.msThisUpdate,
                        resultValidation.singleResponseInfo.msNextUpdate
                    ),
                    sba_ocspresponse.get(),
                    resultValidation.singleResponseInfo.msThisUpdate,
                    resultValidation.singleResponseInfo.msNextUpdate
                ));
            }
            //  "Good" by a response issued after the certificate expired: not proven (the cache keeps the response)
            resultValidation.issuedAfterExpiration = (
                (single_resp.certStatus == CertStatus::GOOD) &&
                !revocationCoversCert(cerSubject, single_resp.msThisUpdate, single_resp.msArchiveCutoff, m_CaRemovesExpiredCerts,
                    expiredCertsSinceByList(resultValidation.cerResponder, cerIssuer, single_resp.msThisUpdate))
            );
            if (resultValidation.issuedAfterExpiration) {
                resultValidation.singleResponseInfo.certStatus = CertStatus::UNDEFINED;
                if (joResult) {
                    DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(CertStatus::UNDEFINED)));
                }
            }
        }
        else {
            SET_ERROR(RET_UAPKI_OCSP_RESPONSE_NOT_SUCCESSFUL);
        }
    }

cleanup:
    return ret;
}

bool isSignedBySubject (
        const ResultValidationByOcsp& resultValidation,
        const Cert::CerItem* cerSubject,
        const Cert::CerItem* cerIssuer
)
{
    return resultValidation.cerResponder && cerSubject && cerIssuer &&
        (resultValidation.singleResponseInfo.certStatus == CertStatus::GOOD) &&
        (ba_cmp(resultValidation.cerResponder->getSpki(), cerSubject->getSpki()) == 0) &&
        (ba_cmp(resultValidation.cerResponder->getSpki(), cerIssuer->getSpki()) != 0);
}

bool isStatusDataFresh (
        const uint64_t msThisUpdate,
        const uint64_t msNextUpdate,
        const uint64_t msTime,
        const Freshness& freshness
)
{
    //  Data whose nextUpdate is not later than the time is not used, whatever the freshness
    if ((msNextUpdate > 0) && (msNextUpdate <= msTime)) return false;
    if (!freshness.isGiven && (msNextUpdate > 0)) return true;
    if (freshness.seconds == 0) return (msThisUpdate >= msTime);
    return (msThisUpdate + (uint64_t)freshness.seconds * 1000 > msTime);
}

uint64_t freshnessTime (
        const uint64_t msSignatureTimeStamp,
        const uint32_t freshness
)
{
    //  A time of whole seconds is not waited for: what is issued in that second is issued not earlier
    if ((freshness > 0) || (msSignatureTimeStamp % 1000 == 0)) return msSignatureTimeStamp;

    const uint64_t ms_next = (msSignatureTimeStamp / 1000 + 1) * 1000;
    for (uint32_t ms_waited = 0; (ms_waited < 1000) && (TimeUtil::mtimeNow() < ms_next); ms_waited += 20) {
        TimeUtil::msSleep(20);
    }
    return ms_next;
}

int CertValidator::addExpectedCert (
        const CertEntity certEntity,
        Cert::CerItem* cerItem
)
{
    ExpectedCertItem* expcert_item = new ExpectedCertItem(certEntity);
    if (!expcert_item) return RET_UAPKI_GENERAL_ERROR;

    m_ExpectedCerts.push_back(expcert_item);
    return expcert_item->setSignerIdentifier(cerItem->getSerialNumber(), cerItem->getIssuer());
}

int CertValidator::addExpectedCertByIssuerAndSN (
        const CertEntity certEntity,
        const ByteArray* baIssuerAndSN
)
{
    SmartBA sba_issuername, sba_serialnumber;
    const int ret = Cert::parseIssuerAndSN(baIssuerAndSN, &sba_issuername, &sba_serialnumber);
    if (ret != RET_OK) return ret;

    for (const auto& it : m_ExpectedCerts) {
        if (
            (ba_cmp(sba_issuername.get(), it->getIssuerName()) == 0) &&
            (ba_cmp(sba_serialnumber.get(), it->getSerialNumber()) == 0)
        ) return RET_OK;
    }

    ExpectedCertItem* expcert_item = new ExpectedCertItem(certEntity);
    if (!expcert_item) return RET_UAPKI_GENERAL_ERROR;

    m_ExpectedCerts.push_back(expcert_item);
    return expcert_item->setSignerIdentifier(sba_serialnumber.get(), sba_issuername.get());
}

int CertValidator::addExpectedCertByKeyId (
        const CertEntity certEntity,
        const ByteArray* baKeyId
)
{
    for (const auto& it : m_ExpectedCerts) {
        if (ba_cmp(baKeyId, it->getKeyId()) == 0) return RET_OK;
    }

    ExpectedCertItem* expcert_item = new ExpectedCertItem(certEntity);
    if (!expcert_item) return RET_UAPKI_GENERAL_ERROR;

    m_ExpectedCerts.push_back(expcert_item);
    return expcert_item->setSignerIdentifier(baKeyId, nullptr);
}

int CertValidator::addExpectedCertBySID (
        const CertEntity certEntity,
        const ByteArray* baSID
)
{
    SmartBA sba_keyid, sba_name, sba_serialnumber;
    const int ret = Cert::parseSID(baSID, &sba_name, &sba_serialnumber, &sba_keyid);
    if (ret != RET_OK) return ret;

    const bool is_keyid = (sba_keyid.size() > 0);
    for (const auto& it : m_ExpectedCerts) {
        if (is_keyid) {
            if (ba_cmp(sba_keyid.get(), it->getKeyId()) == 0) return RET_OK;
        }
        else {
            if (
                (ba_cmp(sba_name.get(), it->getIssuerName()) == 0) &&
                (ba_cmp(sba_serialnumber.get(), it->getSerialNumber()) == 0)
            ) return RET_OK;
        }
    }

    ExpectedCertItem* expcert_item = new ExpectedCertItem(certEntity);
    if (!expcert_item) return RET_UAPKI_GENERAL_ERROR;

    m_ExpectedCerts.push_back(expcert_item);
    return expcert_item->setSignerIdentifier((is_keyid) ? sba_keyid.get() : sba_serialnumber.get(), sba_name.get());
}

int CertValidator::addExpectedCerts (
        const vector<ExpectedCertItem*>& expectedCerts
)
{
    for (const auto it : expectedCerts) {
        ExpectedCertItem* expcert_item = new ExpectedCertItem(CertEntity::UNDEFINED);
        if (!expcert_item) return RET_UAPKI_GENERAL_ERROR;

        m_ExpectedCerts.push_back(expcert_item);
        if (expcert_item->copyFrom(it) != RET_OK) return RET_UAPKI_GENERAL_ERROR;
    }

    return RET_OK;
}

int CertValidator::addExpectedCrl (
        Cert::CerItem* cerSubject,
        Crl::CrlItem* crlFull
)
{
    if (!cerSubject) return RET_UAPKI_INVALID_PARAMETER;

    for (const auto& it : m_ExpectedCrls) {
        if (ba_cmp(cerSubject->getAuthorityKeyId(), it->getAuthorityKeyId()) == 0) return RET_OK;
    }

    ExpectedCrlItem* expcrl_item = new ExpectedCrlItem();
    if (!expcrl_item) return RET_UAPKI_GENERAL_ERROR;

    m_ExpectedCrls.push_back(expcrl_item);
    return expcrl_item->set(cerSubject, crlFull);
}

void CertValidator::removeExpectedCrls (
        const std::function<bool(const ExpectedCrlItem&)>& isNotNeeded
)
{
    vector<ExpectedCrlItem*> items;
    for (const auto& it : m_ExpectedCrls) {
        if (isNotNeeded(*it)) delete it;
        else items.push_back(it);
    }
    m_ExpectedCrls = items;
}

int CertValidator::addExpectedCrls (
        const vector<ExpectedCrlItem*>& expectedCrls
)
{
    for (const auto it : expectedCrls) {
        ExpectedCrlItem* expcrl_item = new ExpectedCrlItem();
        if (!expcrl_item) return RET_UAPKI_GENERAL_ERROR;

        m_ExpectedCrls.push_back(expcrl_item);
        if (expcrl_item->copyFrom(it) != RET_OK) return RET_UAPKI_GENERAL_ERROR;
    }

    return RET_OK;
}

int CertValidator::addExpectedOcspCert (
        const bool isKeyId,
        const ByteArray* baResponderId
)
{
    for (const auto& it : m_ExpectedCerts) {
        if (ba_cmp(baResponderId, isKeyId ? it->getKeyId() : it->getIssuerName()) == 0) return RET_OK;
    }

    ExpectedCertItem* expcert_item = new ExpectedCertItem(CertEntity::OCSP);
    if (!expcert_item) return RET_UAPKI_GENERAL_ERROR;

    m_ExpectedCerts.push_back(expcert_item);
    return expcert_item->setResponderId(isKeyId, baResponderId);
}

int CertValidator::expectedCertsToJson (
        JSON_Object* joResult,
        const char* keyName
)
{
    if (m_ExpectedCerts.empty()) return RET_OK;

    int ret = RET_OK;
    JSON_Array* ja_expcertitems = nullptr;
    size_t idx = 0;

    DO_JSON(json_object_set_value(joResult, keyName, json_value_init_array()));
    ja_expcertitems = json_object_get_array(joResult, keyName);

    for (const auto& it : m_ExpectedCerts) {
        DO_JSON(json_array_append_value(ja_expcertitems, json_value_init_object()));
        DO(expectedCertItemToJson(json_array_get_object(ja_expcertitems, idx++), *it));
    }

cleanup:
    return ret;
}

int CertValidator::expectedCrlsToJson (
        JSON_Object* joResult,
        const char* keyName
)
{
    if (m_ExpectedCrls.empty()) return RET_OK;

    int ret = RET_OK;
    JSON_Array* ja_expcrlitems = nullptr;
    size_t idx = 0;

    DO_JSON(json_object_set_value(joResult, keyName, json_value_init_array()));
    ja_expcrlitems = json_object_get_array(joResult, keyName);

    for (const auto& it : m_ExpectedCrls) {
        DO_JSON(json_array_append_value(ja_expcrlitems, json_value_init_object()));
        DO(expectedCrlItemToJson(json_array_get_object(ja_expcrlitems, idx++), *it));
    }

cleanup:
    return ret;
}

static bool tells_of_hold (
        Crl::CrlItem& crlItem,
        const Cert::CerItem* cerSubject
)
{
    vector<const Crl::RevokedCertItem*> entries;
    const bool rv = (crlItem.revokedCerts(cerSubject, entries) == RET_OK) && !entries.empty() &&
        (entries.back()->crlReason == CrlReason::CERTIFICATE_HOLD);
    for (const auto& it : entries) {
        delete it;
    }
    return rv;
}

int CertValidator::findKnownCrl (
        const CrlQuery& query,
        const bool isOwn,
        Crl::CrlItem** crlItem,
        Cert::CerItem** cerCrlSigner
)
{
    int rv_error = RET_UAPKI_CRL_NOT_FOUND;
    Crl::CrlItem* crl_notverified = nullptr;
    const uint64_t time_now = TimeUtil::mtimeNow();

    *crlItem = nullptr;
    for (const auto& it : m_CrlStore->getCrls(query.cerSubject, query.crlFull ? Crl::Type::DELTA : Crl::Type::FULL, isOwn)) {
        //  RFC 5280, 5.2.4 and 6.3.3 (c): a delta CRL is signed with the key of the full one
        if (query.crlFull && (ba_cmp(it->getAuthorityKeyId(), query.crlFull->getAuthorityKeyId()) != 0)) continue;
        if (query.baMinNumber && (ba_cmp(it->getCrlNumber(), query.baMinNumber) < 0)) continue;
        if (
            (it->getNextUpdate() < query.validateTime) ||
            //  Issued before the required time: downloaded again (AUGMENT_CMS: revocationFreshness)
            ((m_RevocationMinThisUpdate > 0) && (it->getThisUpdate() < m_RevocationMinThisUpdate)) ||
            //  Does not meet the freshness the validation policy gives and its nextUpdate is reached - a newer one
            //  is issued by now (a CRL of the signature is not expired at the time the signature is validated for).
            //  For the certificate of an OCSP responder a CRL in force at that time is enough
            (
                !isCrlFresh(*it) && (it->getNextUpdate() <= time_now) &&
                !(query.isResponder && (it->getNextUpdate() > m_FreshnessTime))
            )
        ) {
            if (rv_error == RET_UAPKI_CRL_NOT_FOUND) rv_error = RET_UAPKI_CRL_EXPIRED;
            //  The latest issued data is used (ETSI EN 319 102-1, 5.2.6.4, step 4): an older CRL that is still in force does not know what this one tells -
            //  a newer one is to be downloaded; without the network it does not prove that a hold is over
            Cert::CerItem* cer_newest = nullptr;
            if (
                !*crlItem && (query.onlyNewest || tells_of_hold(*it, query.cerSubject)) &&
                (verifyCrlSigner(*it, query.cerSubject, *m_CerStore, &cer_newest) == RET_OK) && !isExcludedSigner(cer_newest)
            ) return RET_UAPKI_CRL_EXPIRED;
            continue;
        }

        //  The signer and the signature (also of a cached CRL: it may come from ADD_CRL)
        Cert::CerItem* cer_signer = nullptr;
        const int ret = verifyCrlSigner(*it, query.cerSubject, *m_CerStore, &cer_signer);
        if (ret != RET_OK) {
            if (!crl_notverified) {
                crl_notverified = it;
                rv_error = ret;
            }
            continue;
        }
        if (isExcludedSigner(cer_signer)) continue;

        //  The newest one is taken, but better one that tells about the certificate: a CRL issued after the certificate expired
        //  may not have it any more, a delta CRL may be for a newer full one
        const bool is_better = query.crlFull
            ? (ba_cmp(it->getDeltaCrl(), query.crlFull->getCrlNumber()) <= 0)
            : revocationCoversCert(query.cerSubject, it->getThisUpdate(), it->getExpiredCertsOnCrl(), m_CaRemovesExpiredCerts,
                cer_signer->expiredCertsSince(it->getThisUpdate()));
        if (!*crlItem || is_better) {
            *crlItem = it;
            *cerCrlSigner = cer_signer;
        }
        if (is_better) break;
    }
    if (*crlItem) return RET_OK;

    *crlItem = crl_notverified;
    return rv_error;
}

bool CertValidator::isCrlFresh (
        const Crl::CrlItem& crl
) const
{
    return !m_Freshness.isGiven || (m_FreshnessTime == 0) ||
        isStatusDataFresh(crl.getThisUpdate(), crl.getNextUpdate(), m_FreshnessTime, m_Freshness);
}

int CertValidator::downloadCrl (
        const CrlQuery& query,
        const vector<string>& uris,
        Crl::CrlItem** crlItem,
        Cert::CerItem** cerCrlSigner
)
{
    //  All the distribution points of the certificate: the next one if a point does not respond, gives
    //  not a CRL of the issuer of this certificate or an expired one
    int rv_error = RET_UAPKI_CRL_NOT_DOWNLOADED;
    for (const auto& it : HttpHelper::randomURIs(uris)) {
        SmartBA sba_crl;
        Crl::CrlItem* crl_item = nullptr;
        bool is_unique = false;

        if (isFailedRequest(it) || (query.hasFallback && m_CrlStore->isUnreachable(it))) continue;
        //  The address did not respond to the request that was served while this one waited for its turn
        if (m_CrlStore->getUnreachableTime(it) > query.msQueued) {
            setFailedRequest(it);
            continue;
        }
        //  Of this key of the CA: a new key may have the same address
        const string s_keyid = Util::baToHex(query.cerSubject->getAuthorityKeyId());
        const bool is_known = m_CrlStore->findDownloaded(it, [this, &query, &s_keyid](const Crl::CrlItem& crl) {
            return crl.isObtainedFor(s_keyid) && (crl.getNextUpdate() > std::max(query.validateTime, TimeUtil::mtimeNow())) &&
                (crl.getThisUpdate() >= m_RevocationMinThisUpdate) && isCrlFresh(crl) &&
                (!query.baMinNumber || (ba_cmp(crl.getCrlNumber(), query.baMinNumber) >= 0));
        }, &sba_crl);
        if (!is_known && (HttpHelper::get(m_LibConfig->getHttp(), it, &sba_crl) != RET_OK)) {
            setFailedRequest(it);
            m_CrlStore->setUnreachable(it);
            rv_error = RET_UAPKI_CRL_NOT_DOWNLOADED;
            continue;
        }
        DEBUG_OUTCON(printf("CertValidator::downloadCrl(), url: '%s', size: %zu\n", it.c_str(), sba_crl.size()));

        //  The same way into the cache as ADD_CRL, plus: signed by the issuer of this certificate
        int ret = addCrlToStore(*m_CrlStore, *m_CerStore, sba_crl.get(), true, query.cerSubject, is_unique, &crl_item);
        if (ret == RET_OK) {
            m_CrlStore->setObtainedFor(crl_item, query.cerSubject, it);
            ret = verifyCrlSigner(*crl_item, query.cerSubject, *m_CerStore, cerCrlSigner);
        }
        if ((ret == RET_OK) && isExcludedSigner(*cerCrlSigner)) {
            ret = RET_UAPKI_CRL_NOT_FOUND;
        }
        if ((ret == RET_OK) && (crl_item->getNextUpdate() < query.validateTime)) {
            ret = RET_UAPKI_CRL_EXPIRED;
        }
        if ((ret == RET_OK) && query.baMinNumber && (ba_cmp(crl_item->getCrlNumber(), query.baMinNumber) < 0)) {
            ret = RET_UAPKI_CRL_NOT_FOUND;
        }
        if (ret == RET_OK) {
            *crlItem = crl_item;
            return RET_OK;
        }
        rv_error = ret;
    }
    return rv_error;
}

int CertValidator::getCrl (
        const CrlQuery& query,
        Crl::CrlItem** crlItem,
        Cert::CerItem** cerCrlSigner,
        bool& isOtherKey,
        JSON_Object* joResult
)
{
    const Cert::CerItem::Uris& uris = query.cerSubject->getUris();
    //  RFC 5280, 6.3.3 (a)(2): "either the certificate or the CRL contains the freshest CRL extension"
    const vector<string>& uris_crl = !query.crlFull ? uris.fullCrl : (uris.deltaCrl.empty() ? query.crlFull->getUris().deltaCrl : uris.deltaCrl);
    const bool is_offline = query.onlyKnown || m_OnlyKnownData || m_LibConfig->getOffline();
    Crl::CrlItem* crl_item = nullptr;

    isOtherKey = false;
    if (joResult) {
        (void)json_object_set_string(joResult, "url", Util::joinStrings(uris_crl).c_str());
    }

    CrlQuery query_newest = query;
    query_newest.onlyNewest = !is_offline && !uris_crl.empty();
    int ret = findKnownCrl(query_newest, true, &crl_item, cerCrlSigner);
    if ((ret != RET_OK) && query_newest.onlyNewest) {
        //  Download coordination is separate from the item and store locks.
        //  Recheck after acquiring it: another request may have refreshed the CRL.
        query_newest.msQueued = TimeUtil::mtimeNow();
        lock_guard<mutex> lock(m_CrlStore->getDownloadMutex(query.cerSubject->getAuthorityKeyId()));
        ret = findKnownCrl(query_newest, true, &crl_item, cerCrlSigner);
        if (ret != RET_OK) {
            Crl::CrlItem* crl_known = nullptr;
            query_newest.hasFallback = m_IsStatusKnown || (findKnownCrl(query, true, &crl_known, cerCrlSigner) == RET_OK) ||
                (findKnownCrl(query, false, &crl_known, cerCrlSigner) == RET_OK);
            ret = downloadCrl(query_newest, uris_crl, &crl_item, cerCrlSigner);
        }
        if (ret != RET_OK) {
            Crl::CrlItem* crl_older = nullptr;
            if (findKnownCrl(query, true, &crl_older, cerCrlSigner) == RET_OK) {
                crl_item = crl_older;
                ret = RET_OK;
            }
        }
    }
    if (ret != RET_OK) {
        //  The last resort: a CRL signed with another key of the issuer
        Crl::CrlItem* crl_other = nullptr;
        const int ret_other = findKnownCrl(query, false, &crl_other, cerCrlSigner);
        isOtherKey = (ret_other == RET_OK);
        if (isOtherKey || ((ret == RET_UAPKI_CRL_NOT_FOUND) && crl_other)) {
            ret = ret_other;
            crl_item = crl_other;
        }
    }
    //  Without an address a CRL is not obtained, but one that is known (of the signature, of the cache) tells the status
    if (uris_crl.empty() && ((ret == RET_UAPKI_CRL_NOT_FOUND) || ((ret == RET_UAPKI_CRL_EXPIRED) && !is_offline))) {
        ret = RET_UAPKI_CRL_URL_NOT_PRESENT;
    }

    if (joResult && crl_item) {
        (void)json_object_set_base64(joResult, "crlId", crl_item->getCrlId());
        (void)json_object_set_string(joResult, "statusSignature", Cert::verifyStatusToStr(crl_item->getStatusSign()));
    }
    if (ret == RET_OK) {
        *crlItem = crl_item;
    }
    else if ((ret == RET_UAPKI_CERT_NOT_FOUND) && crl_item) {
        (void)addExpectedCertByKeyId(CertEntity::CRL, crl_item->getAuthorityKeyId());
    }
    return ret;
}

int CertValidator::getCrls (
        const Cert::CerItem* cerSubject,
        const uint64_t validateTime,
        const bool onlyKnown,
        const bool isResponder,
        ResultValidationByCrl& resultValidation,
        JSON_Object* joResult
)
{
    CrlQuery query = { cerSubject, validateTime, nullptr, nullptr, onlyKnown, false, false, 0, isResponder };
    Cert::CerItem* cer_deltasigner = nullptr;
    Crl::CrlItem* crl_delta = nullptr;
    JSON_Object* jo_full = joResult ? json_object_get_object(joResult, "full") : nullptr;
    JSON_Object* jo_delta = nullptr;
    bool is_otherkey = false;

    resultValidation.crlFull = nullptr;
    resultValidation.crlItem = nullptr;
    int ret = getCrl(query, &resultValidation.crlFull, &resultValidation.cerIssuer, resultValidation.isOtherKey, jo_full);
    resultValidation.crlItem = resultValidation.crlFull;
    if (
        (ret != RET_OK) || !m_CrlStore->useDeltaCrl() ||
        (cerSubject->getUris().deltaCrl.empty() && resultValidation.crlFull->getUris().deltaCrl.empty())
    ) return ret;

    if (joResult) {
        if (json_object_set_value(joResult, "delta", json_value_init_object()) != JSONSuccess) return RET_UAPKI_JSON_FAILURE;
        jo_delta = json_object_get_object(joResult, "delta");
    }
    query.crlFull = resultValidation.crlFull;
    ret = getCrl(query, &crl_delta, &cer_deltasigner, is_otherkey, jo_delta);
    if (ret != RET_OK) {
        //  A full CRL issued after the validation time tells everything about it. An older one that is in force tells the status
        //  to the one who verifies, with a remark (setDeltaCrlRequired)
        if (resultValidation.crlFull->getThisUpdate() >= validateTime) return RET_OK;
        const bool is_required = m_DeltaCrlRequired && !cerSubject->getUris().deltaCrl.empty();
        resultValidation.isDeltaMissing = !is_required;
        return is_required ? ret : RET_OK;
    }

    //  RFC 5280, 5.2.4 (c): the number of the full CRL is not less than the base number of the delta CRL. It is less - a newer
    //  full CRL is issued already
    if (ba_cmp(crl_delta->getDeltaCrl(), resultValidation.crlFull->getCrlNumber()) > 0) {
        query.crlFull = nullptr;
        query.baMinNumber = crl_delta->getDeltaCrl();
        ret = getCrl(query, &resultValidation.crlFull, &resultValidation.cerIssuer, resultValidation.isOtherKey, jo_full);
        if (ret != RET_OK) return ret;
    }
    resultValidation.crlItem = crl_delta;
    return RET_OK;
}

bool CertValidator::statusByCrl (
        const Cert::CerItem* cerSubject,
        Crl::CrlItem& crlItem,
        ResultValidationByCrl& resultValidation
)
{
    vector<const Crl::RevokedCertItem*> revoked_items;
    resultValidation.crlFull = &crlItem;
    resultValidation.crlItem = &crlItem;
    const bool is_verified = (verifyCrlSigner(crlItem, cerSubject, *m_CerStore, &resultValidation.cerIssuer) == RET_OK) &&
        !isExcludedSigner(resultValidation.cerIssuer) && (crlItem.revokedCerts(cerSubject, revoked_items) == RET_OK);
    (void)Crl::findRevokedCert(revoked_items, TimeUtil::mtimeNow(), resultValidation.certStatus, resultValidation.revokedCertItem);
    for (const auto& it : revoked_items) {
        delete it;
    }
    return is_verified && (
        (resultValidation.certStatus == CertStatus::REVOKED) ||
        revocationCoversCert(cerSubject, crlItem.getThisUpdate(), crlItem.getExpiredCertsOnCrl(), m_CaRemovesExpiredCerts,
            resultValidation.cerIssuer->expiredCertsSince(crlItem.getThisUpdate()))
    );
}

bool CertValidator::isRevokedByKnownCrl (
        const Cert::CerItem* cerSubject
)
{
    ResultValidationByCrl result_valbycrl;
    vector<const Crl::RevokedCertItem*> revoked_items;
    const bool is_revoked = findRevocation(cerSubject, result_valbycrl, revoked_items);
    for (const auto& it : revoked_items) {
        delete it;
    }
    return is_revoked;
}

bool CertValidator::findRevocation (
        const Cert::CerItem* cerSubject,
        ResultValidationByCrl& resultValidation,
        vector<const Crl::RevokedCertItem*>& revokedItems
)
{
    //  The CRL the status is taken from: a hold counts when it is told by newer data (EN 319 102-1, 5.2.6.4, step 4)
    const uint64_t ms_used = resultValidation.crlItem ? resultValidation.crlItem->getThisUpdate() : 0;
    vector<Crl::CrlItem*> crl_items;
    for (const auto& type : { Crl::Type::FULL, Crl::Type::DELTA }) {
        if ((type == Crl::Type::DELTA) && !m_CrlStore->useDeltaCrl()) continue;
        for (const bool is_own : { true, false }) {
            const vector<Crl::CrlItem*> items = m_CrlStore->getCrls(cerSubject, type, is_own);
            crl_items.insert(crl_items.end(), items.begin(), items.end());
        }
    }
    std::stable_sort(crl_items.begin(), crl_items.end(), [](const Crl::CrlItem* a, const Crl::CrlItem* b) {
        return (a->getThisUpdate() > b->getThisUpdate());
    });

    const bool is_expired = (cerSubject->getNotAfter() < TimeUtil::mtimeNow());
    for (auto it = crl_items.begin(); it != crl_items.end(); it++) {
        vector<const Crl::RevokedCertItem*> entries;
        Cert::CerItem* cer_signer = nullptr;
        const bool is_read = ((*it)->revokedCerts(cerSubject, entries) == RET_OK) && !entries.empty();
        const bool is_final = is_read && std::any_of(entries.begin(), entries.end(), [](const Crl::RevokedCertItem* entry) { return entry->isFinal(); });
        const bool is_hold = is_read && !is_final && (ms_used > 0) && ((*it)->getThisUpdate() > ms_used) &&
            (entries.back()->crlReason == CrlReason::CERTIFICATE_HOLD);
        bool is_revoked = (is_final || is_hold) &&
            (verifyCrlSigner(**it, cerSubject, *m_CerStore, &cer_signer) == RET_OK) && !isExcludedSigner(cer_signer);
        //  A newer CRL of the series is there and tells about a certificate that is not expired
        if (is_revoked && (is_hold || !is_expired)) {
            is_revoked = std::none_of(crl_items.begin(), it, [&](Crl::CrlItem* newer) {
                Cert::CerItem* cer_newer = nullptr;
                return (newer->getThisUpdate() > (*it)->getThisUpdate()) && newer->sameSeries(**it) &&
                    (verifyCrlSigner(*newer, cerSubject, *m_CerStore, &cer_newer) == RET_OK) && !isExcludedSigner(cer_newer);
            });
        }
        if (is_revoked) {
            revokedItems.swap(entries);
            resultValidation.crlFull = *it;
            resultValidation.crlItem = *it;
            resultValidation.cerIssuer = cer_signer;
            resultValidation.isOtherKey = false;
        }
        for (const auto& entry : entries) {
            delete entry;
        }
        if (is_revoked) return true;
    }
    return false;
}

int CertValidator::publicKeyFromSpki (
        const ByteArray* baSpki,
        ByteArray** baPublicKey
)
{
    const uint8_t* buf = ba_get_buf_const(baSpki);
    size_t len = ba_get_len(baSpki);
    uint32_t tag = 0;
    size_t hlen = 0, vlen = 0;

    if (!buf || !Util::decodeAsn1Header(buf, len, tag, hlen, vlen) || (tag != 0x30) || (hlen + vlen > len)) return RET_UAPKI_INVALID_STRUCT;
    buf += hlen;
    len = vlen;
    //  algorithm
    if (!Util::decodeAsn1Header(buf, len, tag, hlen, vlen) || (tag != 0x30) || (hlen + vlen > len)) return RET_UAPKI_INVALID_STRUCT;
    buf += hlen + vlen;
    len -= hlen + vlen;
    //  subjectPublicKey
    if (!Util::decodeAsn1Header(buf, len, tag, hlen, vlen) || (tag != 0x03) || (vlen < 1) || (hlen + vlen > len)) return RET_UAPKI_INVALID_STRUCT;

    *baPublicKey = ba_alloc_from_uint8(buf + hlen + 1, vlen - 1);
    return (*baPublicKey) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

int CertValidator::crlSigners (
        Crl::CrlItem& crlItem,
        Cert::CerStore& cerStore,
        vector<Cert::CerItem*>& cerSigners,
        const uint64_t documentId
)
{
    //  There may be several certificates with the key id and the name of the CRL issuer, also ones that only pretend to be it
    vector<Cert::CerItem*> cer_items;
    cerStore.getCertsByKeyId(crlItem.getAuthorityKeyId(), cer_items, documentId);
    Cert::sortIssuers(cer_items);

    int ret = cer_items.empty() ? RET_UAPKI_CERT_NOT_FOUND : RET_UAPKI_CRL_NOT_FOUND;
    for (const auto& it : cer_items) {
        if (!sameName(crlItem.getIssuer(), it->getSubject())) continue;
        if (!checkCertUsage(CertEntity::CRL, it)) {
            if (ret == RET_UAPKI_CRL_NOT_FOUND) ret = RET_UAPKI_INVALID_KEY_USAGE;
            continue;
        }
        const int ret_verify = cerStore.verifyOnce(crlItem.getFingerprint(), *it, [&crlItem, it]() { return crlItem.verify(it); });
        if (ret_verify == RET_OK) {
            //  The result may be the one of another object of this CRL: the status of the signature is of this object too
            crlItem.setSignVerified();
            cerSigners.push_back(it);
        }
        else ret = ret_verify;
    }
    return cerSigners.empty() ? ret : RET_OK;
}

//  RFC 5280, 6.1.4 (k): the certificates of a path are of CAs; a trust anchor is one by the decision to trust it
static bool is_ca_path (
        const vector<Cert::CerItem*>& issuers
)
{
    return std::all_of(issuers.begin(), issuers.end(), [](const Cert::CerItem* it) {
        return it->getCertExtKeyUsage().isCa() || it->isTrustAnchorCandidate();
    });
}

//  The root of the path of a certificate in the store, every link verified; nullptr if there is no such path or the
//  search of the path to a trust anchor was stopped by its limit
static const Cert::CerItem* find_path_root (
        Cert::CerStore& cerStore,
        const Cert::CerItem* cerItem
)
{
    //  The path ends at a trusted certificate, as in buildCertChain(). The certificate itself is the
    //  anchor of its path only when it is a trusted CA (a signer of CRLs of its own certificates); a trusted
    //  end-entity certificate (a TSA or an OCSP responder of a trusted list) has the path of its issuer
    //  Whether a CRL signer has the path of the certificate does not depend on the time: a certificate that may be
    //  a trust anchor (of INIT or of a trusted list, whatever its service is now) ends the path
    if (cerItem->isTrustAnchorCandidate() && cerItem->getCertExtKeyUsage().isCa()) return cerItem;

    vector<Cert::CerItem*> path;
    bool is_stopped = false;
    const auto is_selfsigned = [&cerStore](const Cert::CerItem& it) { return it.isSelfSigned() && cerStore.isSignedBy(it, it); };
    if (cerStore.findChainCerts(cerItem, [](const Cert::CerItem& it) { return it.isTrustAnchorCandidate(); }, is_ca_path, path, &is_stopped)) return path.back();
    //  Whether the certificate has a trust anchor is not known: another root is not taken for it
    if (is_stopped) return nullptr;
    if (cerStore.findChainCerts(cerItem, is_selfsigned, is_ca_path, path)) return path.back();
    return is_selfsigned(*cerItem) ? cerItem : nullptr;
}

//  The same root: in the store of a document it is looked for once
static const Cert::CerItem* path_root (
        Cert::CerStore& cerStore,
        const Cert::CerItem* cerItem
)
{
    return cerStore.pathOnce(cerItem, nullptr, [&cerStore, cerItem]() { return find_path_root(cerStore, cerItem); });
}

bool hasTrustAnchor (
        Cert::CerStore& cerStore,
        const Cert::CerItem* cerItem
)
{
    const Cert::CerItem* root = path_root(cerStore, cerItem);
    return root && root->isTrustAnchorCandidate();
}

int CertValidator::verifyCrlSigner (
        Crl::CrlItem& crlItem,
        const Cert::CerItem* cerSubject,
        Cert::CerStore& cerStore,
        Cert::CerItem** cerCrlSigner
)
{
    //  RFC 5280 without indirect CRLs: the CRL issuer is the issuer of the certificate (its name)
    if (!sameName(crlItem.getIssuer(), cerSubject->getIssuer())) return RET_UAPKI_CRL_NOT_FOUND;

    //  The signer: the certificate with the key id and the name of the CRL issuer, cRLSign, the signature
    vector<Cert::CerItem*> cer_signers;
    const int ret = crlSigners(crlItem, cerStore, cer_signers, cerSubject->getDocumentId());
    if (ret != RET_OK) return ret;
    *cerCrlSigner = cer_signers[0];

    //  The very key that signed the certificate - not just a certificate with the same key id
    for (const auto& it : cer_signers) {
        if (!isExcludedSigner(it) && cerStore.isSignedBy(*cerSubject, *it)) {
            *cerCrlSigner = it;
            return RET_OK;
        }
    }

    //  A delegated CRL signer (RFC 5280, 6.3.3 f): another key of the same issuer - the same name and
    //  cRLSign (checked above), valid when the CRL was issued, its path leading to the same root
    const Cert::CerItem* root_subject = path_root(cerStore, cerSubject);
    if (!root_subject) return RET_UAPKI_CRL_NOT_FOUND;
    //  A CA may have certificates of several roots
    const auto has_path = [&cerStore](const Cert::CerItem* cerItem, const Cert::CerItem* cerRoot) {
        return cerRoot && (cerStore.pathOnce(cerItem, cerRoot, [&cerStore, cerItem, cerRoot]() -> const Cert::CerItem* {
            vector<Cert::CerItem*> path;
            return cerStore.findChainCerts(cerItem, [cerRoot](const Cert::CerItem& it) { return &it == cerRoot; }, is_ca_path, path) ? cerRoot : nullptr;
        }) != nullptr);
    };
    for (const auto& it : cer_signers) {
        if (isExcludedSigner(it) || (it->checkValidity(crlItem.getThisUpdate()) != RET_OK)) continue;
        const Cert::CerItem* root_signer = path_root(cerStore, it);
        //  The trust anchor of the CRL issuer is the one of the certificate (RFC 5280, 6.3.3 f): when the certificate has
        //  a trust anchor, a root that is not one does not make another key a key of its issuer
        const bool is_same_trust = !root_subject->isTrustAnchorCandidate() || (root_signer && root_signer->isTrustAnchorCandidate());
        if ((root_subject == root_signer) || has_path(it, root_subject) || (is_same_trust && has_path(cerSubject, root_signer))) {
            *cerCrlSigner = it;
            return RET_OK;
        }
    }
    return RET_UAPKI_CRL_NOT_FOUND;
}

int CertValidator::addCrlToStore (
        Crl::CrlStore& crlStore,
        Cert::CerStore& cerStore,
        const ByteArray* baEncoded,
        const bool permanent,
        const Cert::CerItem* cerSubject,
        bool& isUnique,
        Crl::CrlItem** crlItem
)
{
    int ret = RET_OK;
    Crl::CrlItem* parsed_crl = nullptr;
    Cert::CerItem* cer_signer = nullptr;
    SmartBA sba_parsed;

    //  Checked before it is stored: a stored CRL makes the older ones obsolete
    if (!sba_parsed.set(ba_copy_with_alloc(baEncoded, 0, 0))) return RET_UAPKI_GENERAL_ERROR;
    ret = Crl::parseCrl(sba_parsed.get(), &parsed_crl);
    if (ret != RET_OK) return ret;
    (void)sba_parsed.pop();     //  owned by parsed_crl

    if (cerSubject) {
        //  Downloaded for this certificate: of its segment and signed for its issuer
        ret = parsed_crl->coversCert(cerSubject)
            ? verifyCrlSigner(*parsed_crl, cerSubject, cerStore, &cer_signer)
            : RET_UAPKI_CRL_NOT_FOUND;
    }
    else {
        //  The application may give a CRL (ADD_CRL) of a CA that is only in the documents verified before
        vector<Cert::CerItem*> cer_signers;
        ret = crlSigners(*parsed_crl, cerStore, cer_signers, Cert::CerStore::ANY_DOCUMENT);
        cer_signer = cer_signers.empty() ? nullptr : cer_signers[0];
    }
    delete parsed_crl;
    if (ret != RET_OK) return ret;

    const bool is_known = (cer_signer->getDocumentId() == 0) || hasTrustAnchor(cerStore, cer_signer);
    return crlStore.addCrl(baEncoded, permanent, is_known, isUnique, crlItem);
}

int CertValidator::processResponseData (
        Ocsp::OcspHelper& ocspHelper,
        const ByteArray* baSerialNumber,
        const bool isNegative,
        Cert::CerItem* cerIssuer,
        ResultValidationByOcsp& resultValidation,
        std::vector<Cert::CerItem*>* addedCerts,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    size_t idx_certid = 0;
    const ByteArray* ba_certid = nullptr;
    VectorBA vba_encodedcerts;
    vector<Cert::CerStore::AddedCerItem> added_ceritems;
    SmartBA sba_publickey;
    string s_time;

    if (!baSerialNumber) return RET_UAPKI_INVALID_PARAMETER;

    if (joResult) {
        DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(CertStatus::UNDEFINED)));
    }

    DO(ocspHelper.getCerts(vba_encodedcerts));
    if (!vba_encodedcerts.empty()) {
        DO(m_CerStore->addCerts(
            Cert::NOT_TRUSTED,
            Cert::NOT_PERMANENT,
            vba_encodedcerts,
            added_ceritems
        ));
        for (auto& it : added_ceritems) {
            if (it.cerItem) {
                if (addedCerts) {
                    addedCerts->push_back(it.cerItem);
                }
                if (it.cerItem->equalSerialNumber(baSerialNumber)) {
                    ba_certid = it.cerItem->getCertId();
                }
            }
        }
    }

    if (joResult) {
        DO_JSON(json_object_set_value(joResult, "certIds", json_value_init_array()));
        JSON_Array* ja_certids = json_object_get_array(joResult, "certIds");
        for (auto& it : added_ceritems) {
            if (it.cerItem) {
                DO(json_array_append_base64(ja_certids, it.cerItem->getCertId()));
            }
        }

        if (ba_certid) {
            DO_JSON(json_object_set_base64(joResult, "certId", ba_certid));
        }

        s_time = TimeUtil::mtimeToFtime(ocspHelper.getProducedAt());
        DO_JSON(json_object_set_string(joResult, "producedAt", s_time.c_str()));
    }

    DO(ocspHelper.scanSingleResponses());
    //  The response may hold several certificates: only the one about this certificate of this issuer
    //  counts. Without the issuer certificate (CERT_STATUS_BY_OCSP by hashes) - by the serial number
    if (cerIssuer) {
        (void)publicKeyFromSpki(cerIssuer->getSpki(), &sba_publickey);
        DO(ocspHelper.findSingleResponse(
            cerIssuer->getSubject(),
            cerIssuer->getKeyId(),
            sba_publickey.get(),
            baSerialNumber,
            isNegative,
            idx_certid
        ));
    }
    else {
        SmartBA sba_serialnumber;
        DO(ocspHelper.getSerialNumberFromCertId(idx_certid, &sba_serialnumber));
        if (ba_cmp(sba_serialnumber.get(), baSerialNumber) != 0) {
            SET_ERROR(RET_UAPKI_OCSP_RESPONSE_INVALID);
        }
    }
    resultValidation.singleResponseInfo = ocspHelper.getSingleResponseInfo(idx_certid);
    resultValidation.msProducedAt = ocspHelper.getProducedAt();
    resultValidation.signHashAlgo = ocspHelper.getSignatureHashAlgo();

    if (joResult) {
        auto& res_singlerespinfo = resultValidation.singleResponseInfo;
        DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(res_singlerespinfo.certStatus)));

        s_time = TimeUtil::mtimeToFtime(res_singlerespinfo.msThisUpdate);
        DO_JSON(json_object_set_string(joResult, "thisUpdate", s_time.c_str()));

        if (res_singlerespinfo.msNextUpdate > 0) {
            s_time = TimeUtil::mtimeToFtime(res_singlerespinfo.msNextUpdate);
            DO_JSON(json_object_set_string(joResult, "nextUpdate", s_time.c_str()));
        }

        if (res_singlerespinfo.certStatus == UapkiNS::CertStatus::REVOKED) {
            DO_JSON(json_object_set_string(joResult, "revocationReason", Crl::crlReasonToStr(res_singlerespinfo.revocationReason)));
            s_time = TimeUtil::mtimeToFtime(res_singlerespinfo.msRevocationTime);
            DO_JSON(json_object_set_string(joResult, "revocationTime", s_time.c_str()));
        }
    }

    DO(ocspHelper.checkNonce());
    DO(verifyResponseData(ocspHelper, cerIssuer, resultValidation, joResult));

cleanup:
    return ret;
}

int CertValidator::verifyResponseData (
        Ocsp::OcspHelper& ocspHelper,
        Cert::CerItem* cerIssuer,
        ResultValidationByOcsp& resultValidation,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    SignatureVerifyStatus status_sign = SignatureVerifyStatus::UNDEFINED;

    resultValidation.statusSignature = SignatureVerifyStatus::UNDEFINED;
    resultValidation.cerResponder = nullptr;
    //  The result may be filled again (the status is looked for once more)
    resultValidation.baResponderId.clear();
    DO(ocspHelper.getResponderId(resultValidation.responderIdType, &resultValidation.baResponderId));
    if (joResult) {
        DO(responderIdToJson(joResult, resultValidation.responderIdType, resultValidation.baResponderId.get()));
    }
    {
        //  The name, or the key, may belong to several certificates: a responder certificate is issued again with the same
        //  subject and a new key, or for the same key. The responder is the one whose key verifies the response - first those
        //  valid when it was produced, the latest of them first; none verifies it - the first of them (the signature is INVALID)
        const ByteArray* ba_responderid = resultValidation.baResponderId.get();
        vector<Cert::CerItem*> cer_responders;
        if (resultValidation.responderIdType == Ocsp::ResponderIdType::BY_NAME) {
            m_CerStore->getCertsBySubject(ba_responderid, cer_responders);
        }
        else {
            m_CerStore->getCertsByKeyId(ba_responderid, cer_responders);
            //  RFC 6960, 4.2.1: KeyHash is SHA-1 of the public key; the key identifier of the certificate may be made another way
            if (cer_responders.empty()) {
                m_CerStore->getCertsIf([ba_responderid](const Cert::CerItem& it) -> bool {
                    SmartBA sba_publickey, sba_hash;
                    return (publicKeyFromSpki(it.getSpki(), &sba_publickey) == RET_OK) &&
                        (::hash(HASH_ALG_SHA1, sba_publickey.get(), &sba_hash) == RET_OK) &&
                        (ba_cmp(sba_hash.get(), ba_responderid) == 0);
                }, cer_responders);
            }
        }
        ret = cer_responders.empty() ? RET_UAPKI_CERT_NOT_FOUND : RET_OK;
        if (ret == RET_OK) {
            //  Anybody can make certificates with this name or key identifier: those of the response are tried first
            VectorBA vba_embedded;
            (void)ocspHelper.getCerts(vba_embedded);
            set<const Cert::CerItem*> embedded;
            for (const auto& it : cer_responders) {
                if (std::any_of(vba_embedded.begin(), vba_embedded.end(), [it](const ByteArray* baEncoded) { return (ba_cmp(baEncoded, it->getEncoded()) == 0); })) {
                    embedded.insert(it);
                }
            }
            const uint64_t ms_produced = resultValidation.msProducedAt;
            const auto valid_when_produced = [ms_produced](const Cert::CerItem* cerItem) {
                return (cerItem->getNotBefore() <= ms_produced) && (ms_produced <= cerItem->getNotAfter());
            };
            std::stable_sort(cer_responders.begin(), cer_responders.end(),
                [&valid_when_produced, &embedded](const Cert::CerItem* a, const Cert::CerItem* b) {
                    const bool a_valid = valid_when_produced(a), b_valid = valid_when_produced(b);
                    if (a_valid != b_valid) return a_valid;
                    const bool a_embedded = (embedded.count(a) > 0), b_embedded = (embedded.count(b) > 0);
                    if (a_embedded != b_embedded) return a_embedded;
                    if ((a->getDocumentId() == 0) != (b->getDocumentId() == 0)) return (a->getDocumentId() == 0);
                    return a->getNotBefore() > b->getNotBefore();
                }
            );
            //  Of the ones whose key verifies the response - the one that is authorized
            SmartBA sba_responseid;
            DO(ocspHelper.getSignedDataId(&sba_responseid));
            resultValidation.cerResponder = nullptr;
            for (const auto& it : cer_responders) {
                const int ret_verify = m_CerStore->verifyOnce(sba_responseid.get(), *it, [&ocspHelper, it]() {
                    SignatureVerifyStatus status_candidate = SignatureVerifyStatus::UNDEFINED;
                    return ocspHelper.verifyTbsResponseData(it->getSpki(), status_candidate);
                });
                if (ret_verify != RET_OK) continue;
                if (!resultValidation.cerResponder) resultValidation.cerResponder = it;
                bool by_trustlist = false;
                if (!cerIssuer || (authorizeOcspResponder(it, cerIssuer, resultValidation.msProducedAt, by_trustlist) == RET_OK)) {
                    resultValidation.cerResponder = it;
                    break;
                }
            }
            if (!resultValidation.cerResponder) resultValidation.cerResponder = cer_responders[0];
        }
    }
    if (ret == RET_UAPKI_CERT_NOT_FOUND) {
        resultValidation.statusSignature = SignatureVerifyStatus::INDETERMINATE;
        const int ret2 = addExpectedOcspCert(
            (resultValidation.responderIdType != Ocsp::ResponderIdType::BY_NAME),
            resultValidation.baResponderId.get()
        );
        SET_ERROR((ret2 == RET_OK) ? ret : ret2);
    }
    DO(ret);

    ret = ocspHelper.verifyTbsResponseData(resultValidation.cerResponder->getSpki(), status_sign);
    resultValidation.responderByTrustList = false;
    resultValidation.responderNotAuthorized = false;
    if ((ret == RET_OK) && cerIssuer) {
        //  A valid signature counts only from a responder authorized for certificates of this issuer
        ret = authorizeOcspResponder(
            resultValidation.cerResponder,
            cerIssuer,
            resultValidation.msProducedAt,
            resultValidation.responderByTrustList
        );
        if (ret != RET_OK) {
            resultValidation.responderNotAuthorized = (status_sign == SignatureVerifyStatus::VALID);
            status_sign = SignatureVerifyStatus::INVALID;
        }
    }
    else if (ret == RET_VERIFY_FAILED) {
        ret = RET_UAPKI_OCSP_RESPONSE_VERIFY_FAILED;
    }
    else {
        ret = RET_UAPKI_OCSP_RESPONSE_VERIFY_ERROR;
    }
    resultValidation.statusSignature = status_sign;
    if (joResult) {
        DO_JSON(json_object_set_string(joResult, "statusSignature", verifyStatusToStr(status_sign)));
    }

cleanup:
    return ret;
}

int CertValidator::authorizeOcspResponder (
        Cert::CerItem* cerResponder,
        Cert::CerItem* cerIssuer,
        const uint64_t producedAt,
        bool& byTrustList
)
{
    byTrustList = false;
    if (!cerResponder || !cerIssuer) return RET_UAPKI_INVALID_PARAMETER;

    //  RFC 6960, 4.2.2.2: the issuer of the certificate itself, or its delegate with the extended key
    //  usage id-kp-OCSPSigning, recognized "only if the delegation certificate and the certificate being
    //  checked for revocation were signed by the same key" - not by another key of the same CA.
    //  The issuer is recognized by its key, not by its name and serial number: a certificate with them and
    //  another key is not the issuer
    if (ba_cmp(cerResponder->getSpki(), cerIssuer->getSpki()) == 0) {
        return RET_OK;
    }

    //  A delegate of the CA: recognized by the key of the CA. Only a responder that is not such a delegate is
    //  looked for in a trusted list (byTrustList tells the one who validates what the trust rests on)
    int ret_delegate = RET_OK;
    if (!checkCertUsage(CertEntity::OCSP, cerResponder)) {
        ret_delegate = RET_UAPKI_INVALID_KEY_USAGE;
    }
    else if (
        !sameName(cerResponder->getIssuer(), cerIssuer->getSubject()) ||
        !m_CerStore->isSignedBy(*cerResponder, *cerIssuer)
    ) {
        ret_delegate = RET_UAPKI_CERT_CHAIN_NOT_FOUND;
    }
    else {
        return (producedAt > 0) ? cerResponder->checkValidity(producedAt) : RET_OK;
    }

    //  RFC 6960, 4.2.2.2, 1: "Matches a local configuration of OCSP signing authority for the certificate in
    //  question" - a trusted list. A responder with no path to the key of the CA is listed as a service of its
    //  own (ETSI TS 119 612, 5.5.1.1: such services "shall be listed separately"); the list does not tell
    //  the CA it answers for, so the set of CAs it is trusted for is the CA services of the same TSP
    //  INIT trustListOcspResponders=false: not taken (the clients "are not required to recognize" such a responder)
    if (
        (!m_LibConfig || m_LibConfig->getTrustListOcspResponders()) &&
        responderListedForCa(cerResponder, cerIssuer, producedAt)
    ) {
        if (producedAt > 0) {
            const int ret = cerResponder->checkValidity(producedAt);
            if (ret != RET_OK) return ret;
        }
        byTrustList = true;
        return RET_OK;
    }

    return ret_delegate;
}

//  The CA services of trusted lists a certificate chains to: of the certificate itself, else of the first of its
//  issuers that has them (an issuing CA under a listed root); cerCa - the certificate of the services
static std::shared_ptr<const Cert::TrustServices> listed_ca_services (
        Cert::CerStore* cerStore,
        Cert::CerItem* cerItem,
        Cert::CerItem*& cerCa
)
{
    static const size_t MAX_DEPTH = 8;
    cerCa = nullptr;
    Cert::CerItem* cer_current = cerItem;
    for (size_t depth = 0; cer_current && (depth < MAX_DEPTH); depth++) {
        const std::shared_ptr<const Cert::TrustServices> services = cer_current->getTrustServices();
        if (services) {
            for (const auto& it : *services) {
                if (it.isCa()) {
                    cerCa = cer_current;
                    return services;
                }
            }
        }
        Cert::CerItem* cer_next = nullptr;
        bool is_selfsigned = false;
        if ((cerStore->getIssuerCert(cer_current, &cer_next, is_selfsigned) != RET_OK) || is_selfsigned) break;
        cer_current = cer_next;
    }
    return std::shared_ptr<const Cert::TrustServices>();
}

//  The organization of the certificate agrees with the TSP of the service: the organizationIdentifier of its
//  subject (ETSI EN 319 412-1, 5.1.4: "NTRUA-36865753") equals the registration identifier of TSPTradeName
//  (ETSI TS 119 612, 5.4.2). Not compared when one of them is absent
static bool organization_of_tsp (
        const Cert::CerItem* cerItem,
        const Cert::TrustService& service
)
{
    if (service.tspId.empty()) return true;
    string s_orgid;
    if (rdnameFromName(cerItem->getCert()->tbsCertificate.subject, OID_X520_OrganizationIdentifier, s_orgid) != RET_OK) {
        return false;
    }
    return s_orgid.empty() || (s_orgid == service.tspId);
}

bool CertValidator::responderListedForCa (
        const Cert::CerItem* cerResponder,
        Cert::CerItem* cerIssuer,
        const uint64_t msTime
)
{
    const std::shared_ptr<const Cert::TrustServices> responder_services = cerResponder->getTrustServices();
    if (!responder_services) return false;

    //  The CA of the certificate in question as a service of a trusted list
    Cert::CerItem* cer_ca = nullptr;
    const std::shared_ptr<const Cert::TrustServices> ca_services = listed_ca_services(m_CerStore, cerIssuer, cer_ca);
    if (!ca_services) return false;

    //  The issuer of the responder certificate is a CA service of the same TSP: a responder in the list but
    //  certified by somebody else is not taken
    Cert::CerItem* cer_respissuer = nullptr;
    bool is_selfsigned = false;
    if (
        (m_CerStore->getIssuerCert(const_cast<Cert::CerItem*>(cerResponder), &cer_respissuer, is_selfsigned) != RET_OK) ||
        is_selfsigned || !cer_respissuer
    ) {
        return false;
    }
    const std::shared_ptr<const Cert::TrustServices> respissuer_services = cer_respissuer->getTrustServices();
    if (!respissuer_services) return false;

    const uint64_t ms_time = (msTime > 0) ? msTime : TimeUtil::mtimeNow();
    for (const auto& it_resp : *responder_services) {
        //  "Certstatus/OCSP", "Certstatus/OCSP/QC", "National-Certstatus/OCSP": provided at the time
        if (it_resp.type.find("Certstatus/OCSP") == string::npos) continue;
        const Cert::TrustService::Period* period = it_resp.periodAt(ms_time);
        if (!period || !Cert::TrustService::isActiveStatus(period->status)) continue;
        //  The certificates are of the organization the list names: a service listed under a wrong TSP is not taken
        if (!organization_of_tsp(cerResponder, it_resp)) continue;

        bool for_ca = false, certified_by_tsp = false;
        for (const auto& it_ca : *ca_services) {
            for_ca |= it_ca.isCa() && it_ca.sameProvider(it_resp) && organization_of_tsp(cer_ca, it_ca);
        }
        for (const auto& it_issuer : *respissuer_services) {
            certified_by_tsp |= it_issuer.isCa() && it_issuer.sameProvider(it_resp) &&
                organization_of_tsp(cer_respissuer, it_issuer);
        }
        if (for_ca && certified_by_tsp) return true;
    }
    return false;
}

int CertValidator::verifySignatureSignerInfo (
        const CertEntity certEntity,
        Pkcs7::SignedDataParser::SignerInfo& signerInfo,
        Cert::CerItem** cerSigner
)
{
    int ret = RET_OK;
    switch (signerInfo.getSidType()) {
    case Pkcs7::SignerIdentifierType::ISSUER_AND_SN:
    case Pkcs7::SignerIdentifierType::SUBJECT_KEYID:
        ret = getCertBySID(certEntity, signerInfo.getSidEncoded(), cerSigner);
        break;
    default:
        ret = RET_UAPKI_INVALID_STRUCT;
    }

    if (ret == RET_OK) {
        ret = Verify::verifySignature(
            signerInfo.getSignatureAlgorithm().algorithm.c_str(),
            signerInfo.getSignedAttrsEncoded(),
            false,
            (*cerSigner)->getSpki(),
            signerInfo.getSignature(),
            signerInfo.getDigestAlgorithm().algorithm.c_str(),
            signerInfo.getSignatureAlgorithm().baParameters
        );
    }

    return ret;
}


int addUniqueItem (
        vector<Cert::CerItem*>& chainItems,
        Cert::CerItem* cerItem
)
{
    if (!cerItem) return RET_UAPKI_INVALID_PARAMETER;

    if (!findItemByCertId(chainItems, cerItem)) {
        chainItems.push_back(cerItem);
    }

    return RET_OK;
}

int addUniqueItem (
        vector<CertChainItem*>& chainItems,
        const CertEntity certEntity,
        Cert::CerItem* cerItem
)
{
    if (!cerItem) return RET_OK;

    for (const auto it : chainItems) {
        if (cerItem->equalCertId(it->getSubjectCertId())) {
            return RET_OK;
        }
    }

    CertChainItem* entity = new CertChainItem(certEntity, cerItem);
    if (!entity) return RET_UAPKI_GENERAL_ERROR;

    chainItems.push_back(entity);

    return RET_OK;
}

bool isStatusNotChecked (
        const CertEntity certEntity,
        const Cert::CerItem* cerItem
)
{
    if (!cerItem) return false;
    if (cerItem->isNoRevocationCheck()) return true;
    return cerItem->getCertExtKeyUsage().isOcspNoCheck() &&
        ((certEntity == CertEntity::OCSP) || (certEntity == CertEntity::UNDEFINED));
}

ChainConstraint checkChainConstraints (
        const CertChainItem& chainItem,
        const vector<CertChainItem*>& chain,
        const bool checkCriticalExtensions
)
{
    const Cert::CerItem* cer_subject = chainItem.getSubject();
    if (!cer_subject) return ChainConstraint::NONE;

    //  A trust anchor is not a part of the path (RFC 5280, 6.1)
    if (
        checkCriticalExtensions &&
        cer_subject->hasUnknownCriticalExtension() &&
        !((chainItem.getCertEntity() == CertEntity::ROOT) && chainItem.isTrusted())
    ) {
        return ChainConstraint::UNKNOWN_CRITICAL_EXTENSION;
    }

    if (
        cer_subject->isNoRevAvailMisused() &&
        !((chainItem.getCertEntity() == CertEntity::ROOT) && chainItem.isTrusted())
    ) {
        return ChainConstraint::FORBIDDEN_EXTENSION;
    }

    switch (chainItem.getCertEntity()) {
    case CertEntity::SIGNER:
        if (cer_subject->hasOcspNoCheckExtension()) {
            return ChainConstraint::FORBIDDEN_EXTENSION;
        }
        //  Without keyUsage the key is not restricted
        if (
            (cer_subject->getKeyUsage() != 0) &&
            !cer_subject->keyUsageByBit(KeyUsage_digitalSignature) &&
            !cer_subject->keyUsageByBit(KeyUsage_nonRepudiation)
        ) {
            return ChainConstraint::SIGNER_KEY_USAGE;
        }
        break;
    case CertEntity::TSP:
        if (cer_subject->hasOcspNoCheckExtension()) {
            return ChainConstraint::FORBIDDEN_EXTENSION;
        }
        if (!cer_subject->getCertExtKeyUsage().isTsp() || !cer_subject->keyUsageAllowsSigning()) {
            return ChainConstraint::TSP_KEY_PURPOSE;
        }
        break;
    case CertEntity::UNDEFINED:     //  VERIFY_CERT: the certificate itself
    case CertEntity::CRL:
        if (
            cer_subject->hasOcspNoCheckExtension() &&
            !cer_subject->getCertExtKeyUsage().isOcsp() &&
            !cer_subject->isTrustAnchorCandidate()
        ) {
            return ChainConstraint::FORBIDDEN_EXTENSION;
        }
        break;
    default:
        break;
    }

    //  The issuers above an end entity: CA, and not more intermediate certificates below than pathLenConstraint
    switch (chainItem.getCertEntity()) {
    case CertEntity::UNDEFINED:     //  VERIFY_CERT: the certificate itself
    case CertEntity::SIGNER:
    case CertEntity::TSP:
    case CertEntity::OCSP:
    case CertEntity::CRL:
        break;
    default:
        return ChainConstraint::NONE;
    }
    vector<const Cert::CerItem*> certs;
    bool has_anchor = false;
    const Cert::CerItem* cer_current = cer_subject;
    while (cer_current && !has_anchor && (certs.size() < chain.size())) {
        const auto item = std::find_if(chain.begin(), chain.end(), [cer_current](const CertChainItem* it) { return (it->getSubject() == cer_current); });
        if (item == chain.end()) break;
        certs.push_back(cer_current);
        has_anchor = ((*item)->getIssuer() == cer_current);
        cer_current = (*item)->getIssuer();
    }
    return checkIssuers(certs, has_anchor);
}

bool revocationCoversCert (
        const Cert::CerItem* cerSubject,
        const uint64_t msThisUpdate,
        const uint64_t msExpiredCertsSince,
        const bool caRemovesExpiredCerts,
        const uint64_t msListedSince
)
{
    if (!cerSubject) return false;

    uint64_t known_since = msThisUpdate;
    if (msExpiredCertsSince > 0) {
        //  A date not before thisUpdate says nothing more (as EU DSS)
        if (msExpiredCertsSince < known_since) {
            known_since = msExpiredCertsSince;
        }
    }
    else if (!caRemovesExpiredCerts) {
        return true;
    }
    else if ((msListedSince > 0) && (msListedSince < known_since)) {
        known_since = msListedSince;
    }
    return (cerSubject->getNotAfter() >= known_since);
}

uint64_t expiredCertsSinceByList (
        const Cert::CerItem* cerResponder,
        const Cert::CerItem* cerIssuer,
        const uint64_t msThisUpdate
)
{
    const Cert::CerItem* cer_service = (cerResponder && cerResponder->getTrustServices()) ? cerResponder : cerIssuer;
    return cer_service ? cer_service->expiredCertsSince(msThisUpdate) : 0;
}

const char* chainConstraintToStr (
        const ChainConstraint chainConstraint
)
{
    switch (chainConstraint) {
    case ChainConstraint::ISSUER_NOT_CA:
        return "THE ISSUER CERTIFICATE IS NOT A CA CERTIFICATE";
    case ChainConstraint::PATH_LENGTH:
        return "THE PATH LENGTH CONSTRAINT OF A CA CERTIFICATE IS EXCEEDED";
    case ChainConstraint::SIGNER_KEY_USAGE:
        return "THE KEY USAGE OF THE SIGNER CERTIFICATE DOES NOT ALLOW SIGNING";
    case ChainConstraint::TSP_KEY_PURPOSE:
        return "THE TSA CERTIFICATE HAS NO TIME-STAMPING KEY PURPOSE";
    case ChainConstraint::UNKNOWN_CRITICAL_EXTENSION:
        return "THE CERTIFICATE HAS AN UNSUPPORTED CRITICAL EXTENSION";
    case ChainConstraint::FORBIDDEN_EXTENSION:
        return "THE CERTIFICATE HAS A FORBIDDEN EXTENSION (OCSP-NOCHECK OR NOREVAVAIL)";
    case ChainConstraint::NAME_CONSTRAINTS:
        return "A NAME OF THE CERTIFICATE IS OUTSIDE THE NAME CONSTRAINTS OF A CA";
    case ChainConstraint::POLICY_CONSTRAINTS:
        return "THE CERTIFICATE POLICIES DO NOT MEET THE POLICY CONSTRAINTS OF A CA";
    case ChainConstraint::SIGNER_KEY_PURPOSE:
        return "THE KEY PURPOSE OF THE SIGNER CERTIFICATE IS TIME-STAMPING OR OCSP SIGNING";
    default:
        return "";
    }
}

bool checkCertUsage (
        const CertEntity certEntity,
        const Cert::CerItem* cerItem
)
{
    if (!cerItem) return false;

    bool ok = false;
    switch (certEntity) {
    case CertEntity::SIGNER:
        ok = cerItem->keyUsageByBit(KeyUsage_digitalSignature) || cerItem->keyUsageByBit(KeyUsage_nonRepudiation);
        break;
    case CertEntity::CRL:
        //  RFC 5280, 6.3.3 (f): "If a key usage extension is present ... verify that the cRLSign bit is set"
        ok = (cerItem->getKeyUsage() == 0) ? cerItem->getCertExtKeyUsage().isCa() : cerItem->keyUsageByBit(KeyUsage_crlSign);
        break;
    case CertEntity::OCSP:
        ok = cerItem->getCertExtKeyUsage().isOcsp() && cerItem->keyUsageAllowsSigning();
        break;
    case CertEntity::TSP:
        ok = cerItem->getCertExtKeyUsage().isTsp() && cerItem->keyUsageAllowsSigning();
        break;
    case CertEntity::CA:
    case CertEntity::ROOT:
        ok = cerItem->getCertExtKeyUsage().isCa();
        break;
    default:
        break;
    }

    return ok;
}

bool checkSignerKeyPurpose (
        const Cert::CerItem* cerItem,
        const string& contentType
)
{
    if (!cerItem) return false;

    const Cert::CertExtKeyUsage& key_purposes = cerItem->getCertExtKeyUsage();
    if (key_purposes.isTsp() && (contentType == string(OID_PKCS9_TST_INFO))) return true;
    return !key_purposes.isTsp() && !key_purposes.isOcsp();
}

const char* certEntityToStr (
        const CertEntity certEntity
)
{
    static const char* CERT_ENTITY_STRINGS[10] = {
        "UNDEFINED",
        "SIGNER",
        "ORIGINATOR",
        "RECIPIENT",
        "INTERMEDIATE",
        "CRL",
        "OCSP",
        "TSP",
        "CA",
        "ROOT"
    };
    return CERT_ENTITY_STRINGS[((uint32_t)certEntity < 10) ? (uint32_t)certEntity : 0];
}   //  certEntityToStr

const char* dataSourceToStr (
        const DataSource dataSource
)
{
    static const char* CERT_SOURCE_STRINGS[3] = {
        "UNDEFINED",
        "SIGNATURE",
        "STORE"
    };
    return CERT_SOURCE_STRINGS[((uint32_t)dataSource < 3) ? (uint32_t)dataSource : 0];
}   //  dataSourceToStr

bool findItemByCertId (
        vector<Cert::CerItem*>& chainItems,
        Cert::CerItem* cerItem
)
{
    if (cerItem) {
        for (const auto it : chainItems) {
            if (cerItem->equalCertId(it->getCertId())) {
                return true;
            }
        }
    }

    return false;
}   //  findItemByCertId

bool findItemByCertId (
        vector<CertChainItem*>& chainItems,
        Cert::CerItem* cerItem
)
{
    if (cerItem) {
        for (const auto it : chainItems) {
            if (cerItem->equalCertId(it->getSubjectCertId())) {
                return true;
            }
        }
    }

    return false;
}   //  findItemByCertId

bool findItemByKeyId (
        vector<CertChainItem*>& chainItems,
        const ByteArray* baKeyId
)
{
    for (const auto it : chainItems) {
        if (ba_cmp(baKeyId, it->getSubjectKeyId()) == 0) {
            return true;
        }
    }

    return false;
}   //  findItemByKeyId

int expectedCertItemToJson (
        JSON_Object* joResult,
        const ExpectedCertItem& expectedCertItem
)
{
    int ret = RET_OK;

    DO_JSON(json_object_set_string(joResult, "entity", certEntityToStr(expectedCertItem.getCertEntity())));
    switch (expectedCertItem.getIdType()) {
    case ExpectedCertItem::IdType::CER_IDTYPE:
        if (!expectedCertItem.getKeyId()) {
            DO_JSON(json_object_set_value(joResult, "issuer", json_value_init_object()));
            DO(nameToJson(json_object_get_object(joResult, "issuer"), expectedCertItem.getIssuerName()));
            DO(json_object_set_hex(joResult, "serialNumber", expectedCertItem.getSerialNumber()));
            DO(json_object_set_base64(joResult, "issuerBytes", expectedCertItem.getIssuerName()));
        }
        else {
            DO(json_object_set_hex(joResult, "keyId", expectedCertItem.getKeyId()));
        }
        break;
    case ExpectedCertItem::IdType::ORS_IDTYPE:
        if (!expectedCertItem.getKeyId()) {
            DO_JSON(json_object_set_value(joResult, "responderId", json_value_init_object()));
            DO(nameToJson(json_object_get_object(joResult, "responderId"), expectedCertItem.getIssuerName()));
        }
        else {
            DO(json_object_set_hex(joResult, "responderId", expectedCertItem.getKeyId()));
        }
        break;
    default:
        break;
    }

cleanup:
    return ret;
}   //  expectedCertItemToJson

int expectedCrlItemToJson (
        JSON_Object* joResult,
        const ExpectedCrlItem& expectedCrlItem
)
{
    int ret = RET_OK;

    //  The issuer may have no key identifier (a certificate without authorityKeyIdentifier)
    if (expectedCrlItem.getAuthorityKeyId()) {
        DO(json_object_set_hex(joResult, "authorityKeyId", expectedCrlItem.getAuthorityKeyId()));
    }
    if (expectedCrlItem.getName()) {
        DO_JSON(json_object_set_value(joResult, "issuer", json_value_init_object()));
        DO(nameToJson(json_object_get_object(joResult, "issuer"), expectedCrlItem.getName()));
    }
    if (!expectedCrlItem.getUrl().empty()) {
        DO_JSON(json_object_set_string(joResult, "url", expectedCrlItem.getUrl().c_str()));
    }
    if (expectedCrlItem.isPresentFullCrl()) {
        DO_JSON(json_object_set_value(joResult, "full", json_value_init_object()));
        JSON_Object* jo_crlinfo = json_object_get_object(joResult, "full");
        DO_JSON(json_object_set_string(jo_crlinfo, "thisUpdate", TimeUtil::mtimeToFtime(expectedCrlItem.getThisUpdate()).c_str()));
        DO_JSON(json_object_set_string(jo_crlinfo, "nextUpdate", TimeUtil::mtimeToFtime(expectedCrlItem.getNextUpdate()).c_str()));
        DO(json_object_set_hex(jo_crlinfo, "crlNumber", expectedCrlItem.getCrlNumber()));
    }

cleanup:
    return ret;
}   //  expectedCrlItemToJson

int responderIdToJson (
        JSON_Object* joResult,
        const Ocsp::ResponderIdType responderIdType,
        const ByteArray* baResponderId
)
{
    int ret = RET_OK;
    Name_t* name = nullptr;

    switch (responderIdType) {
    case Ocsp::ResponderIdType::BY_NAME:
        CHECK_NOT_NULL(name = (Name_t*)asn_decode_ba_with_alloc(get_Name_desc(), baResponderId));
        DO_JSON(json_object_set_value(joResult, "responderId", json_value_init_object()));
        DO(nameToJson(json_object_get_object(joResult, "responderId"), *name));
        break;
    case Ocsp::ResponderIdType::BY_KEY:
        DO(json_object_set_hex(joResult, "responderId", baResponderId));
        break;
    default:
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

cleanup:
    asn_free(get_Name_desc(), name);
    return ret;
}   //  responderIdToJson


}   //  end namespace CertValidator

}   //  end namespace UapkiNS
