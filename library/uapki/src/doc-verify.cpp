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

#define FILE_MARKER "uapki/doc-verify.cpp"

#include "doc-verify.h"
#include <algorithm>
#include <iterator>
#include "cert-path-constraints.h"
#include "der-helper.h"
#include "archive-timestamp-v3.h"
#include "api-json-internal.h"
#include "attribute-helper.h"
#include "cert-validator.h"
#include "global-objects.h"
#include "hash.h"
#include "oid-utils.h"
#include "signature-format.h"
#include "signeddata-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "tsp-helper.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include "uapki-ns-verify.h"
#include <map>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


namespace UapkiNS {

namespace Doc {

namespace Verify {

static void revocation_info_choices (
    const VectorBA& revocationInfoChoices,
    VectorBA& crls,
    VectorBA& ocspVals
);

//  The hash algorithm of digestAlgorithm of a SignerInfo
static HashAlg digest_hash_alg (
        const AlgorithmIdentifier& digestAlgorithm
)
{
    return UapkiNS::Verify::digestHashAlgo(digestAlgorithm.algorithm.c_str(), digestAlgorithm.baParameters);
}


struct CollectVerifyStatus {
    bool    values[6];

    CollectVerifyStatus (void) {
        values[0] = values[1] = values[2] = values[3] = values[4] = values[5] = false;
    }

    bool isValid (void) {
        return (
            !values[(uint32_t)VerifyStatus::UNDEFINED] &&
            !values[(uint32_t)VerifyStatus::NOT_PRESENT] &&
            !values[(uint32_t)VerifyStatus::INDETERMINATE] &&
            !values[(uint32_t)VerifyStatus::FAILED] &&
            !values[(uint32_t)VerifyStatus::INVALID] &&
            values[(uint32_t)VerifyStatus::VALID]
        );
    }

    bool set (const VerifyStatus status) {
        values[(uint32_t)status] = true;
        return (status == VerifyStatus::VALID);
    }
};  //  end class CollectVerifyStatus



static const char* WARN_CERT_NOT_DECODED = "A CERTIFICATE OF THE SIGNATURE IS NOT DECODED AND IS NOT USED";
static const char* WARN_CRL_NOT_DECODED = "A CRL OF THE SIGNATURE IS NOT DECODED AND IS NOT USED";
static const char* WARN_OCSP_NOT_DECODED = "AN OCSP RESPONSE OF THE SIGNATURE IS NOT DECODED OR IS NOT SUCCESSFUL AND IS NOT USED";
static const char* WARN_ISSUED_AFTER_EXPIRATION = "THE REVOCATION DATA WAS ISSUED AFTER THE CERTIFICATE EXPIRED";
static const char* WARN_SIGNED_BY_SUBJECT = "THE OCSP RESPONSE IS SIGNED BY THE CERTIFICATE IT IS ABOUT AND PROVES NOTHING";
static const char* WARN_LIST_NEXT_UPDATE_PASSED = "THE NEXT UPDATE TIME OF THE TRUSTED LIST OF A TRUST ANCHOR IS PASSED";

//  The certificate is trusted by trusted lists, and the next update time of one of them is passed: the list was to be
//  issued again by that time (ETSI TS 119 612, 5.3.15)
static bool is_of_outdated_list (
        Cert::CerStore& cerStore,
        const Cert::CerItem& cerItem
)
{
    const shared_ptr<const Cert::TrustServices> services = cerItem.getTrustServices();
    if (cerItem.isTrustedInit() || !services) return false;

    const uint64_t ms_now = TimeUtil::mtimeNow();
    for (const auto& it_list : cerStore.getAcceptedTrustLists()) {
        if ((it_list.msNextUpdate == 0) || (it_list.msNextUpdate >= ms_now)) continue;
        for (const auto& it : *services) {
            if (it.listId == it_list.listId) return true;
        }
    }
    return false;
}


class ValidationStatusHelper {
    ValidationStatus&
                m_Status;
public:
    ValidationStatusHelper (ValidationStatus& iValidationStatus)
        : m_Status(iValidationStatus)
    {}

    bool isIndeterminate (void) const {
        return (m_Status == ValidationStatus::INDETERMINATE);
    }
    bool isTotalFailed (void) const {
        return (m_Status == ValidationStatus::TOTAL_FAILED);
    }
    bool isTotalValid (void) const {
        return (m_Status == ValidationStatus::TOTAL_VALID);
    }
    bool isUndefined (void) const {
        return (m_Status == ValidationStatus::UNDEFINED);
    }

    void setIndeterminate (void) {
        if (isTotalValid()) {
            m_Status = ValidationStatus::INDETERMINATE;
        }
    }
    void setByCertChainItem (
        const CertChainItem& certChainItem,
        const uint64_t bestSignatureTime
    )
    {
        if (certChainItem.getVerifyStatus() == Cert::VerifyStatus::VALID) {
            switch (certChainItem.getValidationType()) {
            case Cert::ValidationType::UNDEFINED:
                setIndeterminate();
                break;
            case Cert::ValidationType::CRL:
                setByCertStatus(certChainItem.getResultValidationByCrl().certStatus, certChainItem.getResultValidationByCrl().revokedCertItem.crlReason);
                break;
            case Cert::ValidationType::OCSP:
                //  An OCSP response with an invalid signature or from an unauthorized responder says nothing
                if (certChainItem.getResultValidationByOcsp().statusSignature == SignatureVerifyStatus::VALID) {
                    const Ocsp::OcspHelper::SingleResponseInfo& single_resp = certChainItem.getResultValidationByOcsp().singleResponseInfo;
                    //  Revoked after the best signature time: the certificate was valid when signed (as by a CRL at that time)
                    if (
                        (single_resp.certStatus == UapkiNS::CertStatus::REVOKED) && (bestSignatureTime > 0) &&
                        (single_resp.msRevocationTime > bestSignatureTime)
                    ) break;
                    setByCertStatus(single_resp.certStatus, single_resp.revocationReason);
                }
                else {
                    setIndeterminate();
                }
                break;
            default:
                //  Other cases (ValidationType::NONE and ValidationType::CHAIN) - no action
                break;
            }
        }
    }
    void setByCertStatus (
        const UapkiNS::CertStatus certStatus,
        const UapkiNS::CrlReason crlReason
    )
    {
        switch (certStatus) {
        case UapkiNS::CertStatus::GOOD:
            //  No action
            break;
        case UapkiNS::CertStatus::REVOKED:
            //  A certificate on hold may become valid again or be revoked: the result is known later (ETSI
            //  EN 319 102-1, 5.2.6.4, step 4 c): TRY_LATER)
            if (crlReason == UapkiNS::CrlReason::CERTIFICATE_HOLD) {
                setIndeterminate();
            }
            else {
                setTotalFailed();
            }
            break;
        default:
            //  "unknown": the OCSP responder does not know the certificate (RFC 6960, 2.2), it tells no status
            setIndeterminate();
            break;
        }
    }
    void setTotalFailed (void) {
        m_Status = ValidationStatus::TOTAL_FAILED;
    }

};  //  end class ValidationStatusHelper



AttrTimeStamp::AttrTimeStamp (void)
    : msGenTime(0)
    , cerSigner(nullptr)
    , statusDigest(DigestVerifyStatus::UNDEFINED)
    , statusSignature(SignatureVerifyStatus::UNDEFINED)
    , statusEssCert(DataVerifyStatus::UNDEFINED)
    , statusCertificate(DataVerifyStatus::UNDEFINED)
    , error(RET_OK)
    , parseFailed(false)
    , noHashIndex(false)
    , isV2(false)
    , attrIndex(0)
{}

AttrTimeStamp::~AttrTimeStamp (void)
{}

const ByteArray* AttrTimeStamp::getAtsHashIndexV3 (void) const
{
    for (const auto& it : signerInfo.getUnsignedAttrs()) {
        if (it.type == string(OID_ETSI_ATS_HASH_INDEX_V3)) {
            return it.baValues;
        }
    }
    return nullptr;
}

const ByteArray* AttrTimeStamp::getAtsHashIndex (
        Pkcs7::AtsV3::IndexType& indexType
) const
{
    for (const auto& it : signerInfo.getUnsignedAttrs()) {
        if (it.type == string(OID_ETSI_ATS_HASH_INDEX_V3)) {
            indexType = Pkcs7::AtsV3::IndexType::EN_319_122;
            return it.baValues;
        }
        if (it.type == string(OID_ETSI_ATS_HASH_INDEX)) {
            indexType = Pkcs7::AtsV3::IndexType::TS_101_733;
            return it.baValues;
        }
    }
    return nullptr;
}

bool AttrTimeStamp::isPresent (void) const
{
    return (
        !parseFailed &&
        !policy.empty() && 
        !hashAlgo.empty() &&
        (hashedMessage.size() > 0)
    );
}

bool AttrTimeStamp::isCryptoValid (void) const
{
    return isPresent() && (msGenTime > 0) &&
        (statusDigest == DigestVerifyStatus::VALID) &&
        (statusSignature == SignatureVerifyStatus::VALID) &&
        (statusEssCert == DataVerifyStatus::VALID);
}

bool AttrTimeStamp::isUsable (void) const
{
    return isCryptoValid() &&
        ((statusCertificate == DataVerifyStatus::VALID) || (statusCertificate == DataVerifyStatus::UNDEFINED));
}

int AttrTimeStamp::parse (
        const ByteArray* baEncoded
)
{
    int ret = tsTokenParser.parse(baEncoded);
    if (ret != RET_OK) return ret;

    encoded.clear();
    if (!encoded.set(ba_copy_with_alloc(baEncoded, 0, 0))) return RET_UAPKI_GENERAL_ERROR;

    Pkcs7::SignedDataParser& sdata_parser = tsTokenParser.getSignedDataParser();
    if (
        (!sdata_parser.getEncapContentInfo().baEncapContent) ||
        (sdata_parser.getCountSignerInfos() != 1)       //  only the signature of the TSA (RFC 3161, 2.4.2)
    ) return RET_UAPKI_INVALID_STRUCT;

    ret = sdata_parser.parseSignerInfo(0, signerInfo);
    if (ret != RET_OK) return ret;

    if (!sdata_parser.isContainDigestAlgorithm(signerInfo.getDigestAlgorithm())) return RET_UAPKI_INVALID_STRUCT;
    if (signerInfo.getContentType() != sdata_parser.getEncapContentInfo().contentType) return RET_UAPKI_INVALID_STRUCT;

    policy = tsTokenParser.getPolicyId();
    hashAlgo = tsTokenParser.getHashAlgo();
    (void)hashedMessage.set(tsTokenParser.getHashedMessage(true));
    msGenTime = tsTokenParser.getGenTime();
    return RET_OK;
}

int AttrTimeStamp::verifyTstInfo (void)
{
    SmartBA sba_hashtstinfo;
    const HashAlg hash_alg = digest_hash_alg(signerInfo.getDigestAlgorithm());

    if (hash_alg == HASH_ALG_UNDEFINED) {
        statusDigest = DigestVerifyStatus::FAILED;
        return RET_UAPKI_UNSUPPORTED_ALG;
    }

    const int ret = ::hash(hash_alg, tsTokenParser.getSignedDataParser().getEncapContentInfo().baEncapContent, &sba_hashtstinfo);
    if (ret != RET_OK) {
        statusDigest = DigestVerifyStatus::FAILED;
        return ret;
    }

    if (ba_cmp(signerInfo.getMessageDigest(), sba_hashtstinfo.get()) != 0) {
        statusDigest = DigestVerifyStatus::INVALID;
        return RET_UAPKI_INVALID_DIGEST;
    }

    return RET_OK;
}

int AttrTimeStamp::verifyDigest (
        ContentHasher& contentHasher,
        const bool isDigest
)
{
    int ret = verifyTstInfo();
    if (ret != RET_OK) return ret;
    HashAlg hash_alg = HASH_ALG_UNDEFINED;

    if (!contentHasher.isPresent()) {
        statusDigest = DigestVerifyStatus::INDETERMINATE;
        return RET_OK;
    }

    if (!isDigest) {
        hash_alg = hash_from_oid(hashAlgo.c_str());
        if (hash_alg == HASH_ALG_UNDEFINED) {
            statusDigest = DigestVerifyStatus::FAILED;
            return RET_UAPKI_UNSUPPORTED_ALG;
        }

        ret = contentHasher.digest(hash_alg);
        if (ret != RET_OK) {
            statusDigest = DigestVerifyStatus::FAILED;
            return ret;
        }

        statusDigest = (ba_cmp(hashedMessage.get(), contentHasher.getHashValue()) == 0)
            ? DigestVerifyStatus::VALID : DigestVerifyStatus::INVALID;
    }
    else {
        statusDigest = (ba_cmp(hashedMessage.get(), contentHasher.getContentBytes()) == 0)
            ? DigestVerifyStatus::VALID : DigestVerifyStatus::INVALID;
    }

    return (statusDigest == DigestVerifyStatus::VALID) ? RET_OK : RET_UAPKI_INVALID_DIGEST;
}


CadesXlInfo::CadesXlInfo (void)
    : isPresentCertRefs(false)
    , isPresentRevocRefs(false)
    , isPresentCertVals(false)
    , isPresentRevocVals(false)
    , statusCertRefs(DigestVerifyStatus::UNDEFINED)
    , statusRevocationRefs(DigestVerifyStatus::UNDEFINED)
{
}

int CadesXlInfo::parseCertValues (
        const ByteArray* baValues
)
{
    const int ret = AttributeHelper::decodeCertValues(baValues, certValues);
    isPresentCertVals = (ret == RET_OK);
    return ret;
}

int CadesXlInfo::parseCertificateRefs (
        const ByteArray* baValues
)
{
    const int ret = AttributeHelper::decodeCertificateRefs(baValues, certRefs);
    isPresentCertRefs = (ret == RET_OK);
    statusCertRefs = (isPresentCertRefs) ? DataVerifyStatus::INDETERMINATE : DataVerifyStatus::FAILED;
    return ret;
}

int CadesXlInfo::parseRevocationRefs (
        const ByteArray* baValues
)
{
    const int ret = revocationRefsParser.parse(baValues);
    isPresentRevocRefs = (ret == RET_OK);
    return ret;
}

int CadesXlInfo::parseRevocationValues (
        const ByteArray* baValues
)
{
    const int ret = revocationValuesParser.parse(baValues);
    isPresentRevocVals = (ret == RET_OK);
    return ret;
}

int CadesXlInfo::verifyCertRefs (
        Cert::CerStore* cerStore
)
{
    if (!isPresentCertRefs) return RET_OK;

    //  The references are matched by IssuerSerial (or the hash), not by index: certificate-values holds
    //  the certificates of the references and the signing certificate if not in SignedData.certificates
    //  (EN 319 122-1, A.1.1.2), signatures of earlier versions also reference the signing certificate

    statusesCertRefs.resize(certRefs.size());
    for (auto& it : statusesCertRefs) {
        it = DigestVerifyStatus::UNDEFINED;
    }

    //  An attribute that is not signed: a reference that cannot be checked (the hash algorithm, the form of the name, the certificate is not
    //  known) is INDETERMINATE and says nothing about the signature (ETSI EN 319 102-1, 5.1.3, 5.2.8.4.1)
    statusCertRefs = DigestVerifyStatus::VALID;
    for (size_t idx = 0; idx < certRefs.size(); idx++) {
        const OtherCertId& cert_ref = certRefs[idx];
        DigestVerifyStatus& status = statusesCertRefs[idx];
        status = DigestVerifyStatus::INDETERMINATE;

        const HashAlg hash_alg = hash_from_oid(cert_ref.hashAlgorithm.algorithm.c_str());
        if (hash_alg != HASH_ALG_UNDEFINED) {
            const bool has_issuer = cert_ref.issuerSerial.baIssuer && cert_ref.issuerSerial.baSerialNumber;
            vector<const ByteArray*> certs;
            if (!has_issuer) {
                for (const auto& it : certValues) certs.push_back(it);
            }
            else {
                //  Anybody can make a certificate with this issuer and serial number: the one with the hash is the referenced one
                SmartBA sba_issuer;
                if (Cert::issuerFromGeneralNames(cert_ref.issuerSerial.baIssuer, &sba_issuer) == RET_OK) {
                    vector<Cert::CerItem*> cer_items;
                    cerStore->getCertsIf([&cert_ref, &sba_issuer](const Cert::CerItem& it) {
                        return (ba_cmp(cert_ref.issuerSerial.baSerialNumber, it.getSerialNumber()) == 0) &&
                            UapkiNS::CertValidator::sameName(sba_issuer.get(), it.getIssuer());
                    }, cer_items);
                    for (const auto& it : cer_items) certs.push_back(it->getEncoded());
                }
            }
            const bool is_found = std::any_of(certs.begin(), certs.end(), [&cert_ref, hash_alg](const ByteArray* baCert) {
                SmartBA sba_hash;
                return (::hash(hash_alg, baCert, &sba_hash) == RET_OK) && (ba_cmp(cert_ref.baHashValue, sba_hash.get()) == 0);
            });
            if (is_found) status = DigestVerifyStatus::VALID;
            else if (has_issuer && !certs.empty()) status = DigestVerifyStatus::INVALID;
        }

        if ((status == DigestVerifyStatus::INVALID) || ((status != DigestVerifyStatus::VALID) && (statusCertRefs != DigestVerifyStatus::INVALID))) {
            statusCertRefs = status;
        }
    }
    return RET_OK;
}


VerifiedSignerInfo::VerifiedSignerInfo (void)
    : m_IsDigest(false)
    , m_GivenDigestAlgo(HASH_ALG_UNDEFINED)
    , m_LastError(RET_OK)
    , m_NotProcessed(false)
    , m_TsaTrustByPoe(false)
    , m_TimeStampOrderToleranceUs(0)
    , m_CerSigner(nullptr)
    , m_ValidationStatus(ValidationStatus::UNDEFINED)
    , m_StatusSignature(SignatureVerifyStatus::UNDEFINED)
    , m_StatusMessageDigest(DigestVerifyStatus::UNDEFINED)
    , m_SigningTime(0)
    , m_StatusEssCert(DataVerifyStatus::UNDEFINED)
    , m_IsAlgorithmsProtected(true)
    , m_IsTrustedNowFirst(false)
    , m_IsNewerDataNotObtained(false)
    , m_KnownTime(0)
    , m_SdataCertsEncoded(nullptr)
    , m_SdataCrlsEncoded(nullptr)
    , m_SdataParser(nullptr)
    , m_SdataRevocation(std::make_shared<SignedDataRevocation>())
    , m_Owner(nullptr)
    , m_TrustTime(0)
    , m_ProvenTime(0)
    , m_SignatureFormat(SignatureFormat::UNDEFINED)
    , m_IsValidSignatures(false)
    , m_IsValidDigests(false)
    , m_BestSignatureTime(0)
    , m_Xades(nullptr)
{}

VerifiedSignerInfo::~VerifiedSignerInfo (void)
{
    m_CerSigner = nullptr;
    for (auto& it : m_CertChainItems) {
        delete it;
    }
}

int VerifiedSignerInfo::init (
        LibraryConfig* iLibConfig,
        Cert::CerStore* iCerStore,
        Crl::CrlStore* iCrlStore,
        const bool isDigest
)
{
    m_IsDigest = isDigest;
    return CertValidator::init(iLibConfig, iCerStore, iCrlStore) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

int VerifiedSignerInfo::addCertChainItem (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        CertChainItem** certChainItem
)
{
    bool is_newitem;
    return addChainItem(m_CertChainItems, certEntity, cerItem, certChainItem, is_newitem);
}

int VerifiedSignerInfo::addCertChainItem (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        CertChainItem** certChainItem,
        bool& isNewItem
)
{
    return addChainItem(m_CertChainItems, certEntity, cerItem, certChainItem, isNewItem);
}

uint64_t VerifiedSignerInfo::getTimeOfStatusData (
        const CertEntity certEntity,
        const Cert::CerItem* cerItem
) const
{
    uint64_t rv_time = 0;
    for (const auto& it : m_CertChainItems) {
        if ((certEntity == CertEntity::OCSP) && (it->getValidationType() == Cert::ValidationType::OCSP)) {
            const ResultValidationByOcsp& result = it->getResultValidationByOcsp();
            if (result.cerResponder == cerItem) rv_time = std::max(rv_time, result.msProducedAt);
        }
        else if ((certEntity == CertEntity::CRL) && (it->getValidationType() == Cert::ValidationType::CRL)) {
            const ResultValidationByCrl& result = it->getResultValidationByCrl();
            if ((result.cerIssuer == cerItem) && result.crlItem) rv_time = std::max(rv_time, result.crlItem->getThisUpdate());
        }
    }
    return rv_time;
}

int VerifiedSignerInfo::addSignerOfStatusToChain (
        const CertEntity certEntity,
        Cert::CerItem* cerItem,
        const uint64_t validateTime
)
{
    //  The signer of a CRL or an OCSP response with its own chain: shown, its validity and the trust of
    //  its root count. Its own status: not checked with id-pkix-ocsp-nocheck (RFC 6960, 4.2.2.2.1),
    //  valassured-ST-certs or noRevAvail, else by CRL (validate_certs of VERIFY), as EU DSS
    const size_t first_new = m_CertChainItems.size();
    CertChainItem* added_cci = nullptr;
    bool is_newitem = false;

    int ret = addChainItem(m_CertChainItems, certEntity, cerItem, &added_cci, is_newitem);
    if ((ret != RET_OK) || !is_newitem) return ret;

    //  The path of the signer of revocation data - at the time the data was issued, it may be later than the signature (ETSI EN
    //  319 102-1, 5.2.6.4, step 4: the issuance date, not the validation time, is within the validity period)
    const uint64_t status_time = getTimeOfStatusData(certEntity, cerItem);
    const uint64_t path_time = (status_time > 0) ? status_time : validateTime;
    //  Trusted then, or at the time the data is used for: the service of the CA may have ended since
    const uint64_t trust_time = (!hasTrustedPath(cerItem, path_time) && hasTrustedPath(cerItem, validateTime)) ? validateTime : path_time;
    ret = CertValidator::buildCertChain(certEntity, cerItem, m_CertChainItems, nullptr, trust_time);
    if (ret == RET_UAPKI_CERT_ISSUER_NOT_FOUND) {
        m_LastError = ret;
        ret = RET_OK;
    }
    if (ret != RET_OK) return ret;

    for (size_t i = first_new; i < m_CertChainItems.size(); i++) {
        (void)m_CertChainItems[i]->checkValidityTime(path_time);
    }
    return RET_OK;
}

int VerifiedSignerInfo::addCrlCertsToChain (
        const uint64_t validateTime
)
{
    vector<Cert::CerItem*> crl_certs;
    for (const auto& it : m_CertChainItems) {
        if (it->getValidationType() == Cert::ValidationType::CRL) {
            (void)Cert::addCertIfUnique(crl_certs, it->getResultValidationByCrl().cerIssuer);
        }
    }

    for (const auto& it_cer : crl_certs) {
        const int ret = addSignerOfStatusToChain(CertEntity::CRL, it_cer, validateTime);
        if (ret != RET_OK) return ret;
    }
    return RET_OK;
}

int VerifiedSignerInfo::addOcspCertsToChain (
        const uint64_t validateTime
)
{
    vector<Cert::CerItem*> ocsp_certs;
    for (const auto& it : m_CertChainItems) {
        if (it->getValidationType() == Cert::ValidationType::OCSP) {
            (void)Cert::addCertIfUnique(ocsp_certs, it->getResultValidationByOcsp().cerResponder);
        }
    }

    for (const auto& it_cer : ocsp_certs) {
        const int ret = addSignerOfStatusToChain(CertEntity::OCSP, it_cer, validateTime);
        if (ret != RET_OK) return ret;
    }
    return RET_OK;
}

bool VerifiedSignerInfo::hasTrustedPath (
        const Cert::CerItem* cerItem,
        const uint64_t msTime
) const
{
    vector<Cert::CerItem*> path;
    return cerItem->isTrustedAt(msTime) ||
        getCerStore()->findChainCerts(cerItem, [msTime](const Cert::CerItem& it) { return it.isTrustedAt(msTime); }, nullptr, path);
}

int VerifiedSignerInfo::buildCertChain (void)
{
    if (!m_CerSigner) return RET_OK;

    //  The trust is decided at a time (a certificate of a trusted list is trusted in a period): the path of the signer -
    //  at the best signature time (it is set by validateSignFormat() from the time-stamps already validated; without a
    //  usable one it is the validation time), the path of a TSA - see initForTimeStamp()
    const uint64_t time_now = TimeUtil::mtimeNow();
    const bool is_now = m_IsTrustedNowFirst && hasTrustedPath(m_CerSigner, time_now);
    //  The trust anchor may be the one of today, the certificates of the path are to be valid when the signature existed
    const int ret = CertValidator::buildCertChain(
        m_Owner ? CertEntity::TSP : CertEntity::SIGNER,
        m_CerSigner,
        m_CertChainItems,
        nullptr,
        is_now ? time_now : (m_Owner ? m_TrustTime : m_BestSignatureTime),
        m_BestSignatureTime
    );
    if (ret == RET_UAPKI_CERT_ISSUER_NOT_FOUND) {
        m_LastError = ret;
        return RET_OK;
    }
    return ret;
}

bool VerifiedSignerInfo::pathHasTrustAnchor (void) const
{
    for (const auto& it : m_CertChainItems) {
        if (it->isTrusted()) return true;
        if (it->getVerifyStatus() != Cert::VerifyStatus::VALID) return false;
    }
    return false;
}

int VerifiedSignerInfo::initForTimeStamp (
        const VerifiedSignerInfo& owner,
        const AttrTimeStamp& attrTS,
        const uint64_t msLater
)
{
    const int ret = init(owner.getLibConfig(), owner.getCerStore(), owner.getCrlStore(), false);
    if (ret != RET_OK) return ret;

    setDeltaCrlRequired(false);
    setCaRemovesExpiredCerts(owner.getCaRemovesExpiredCerts());
    setRevocationMinThisUpdate(owner.getRevocationMinThisUpdate());
    setFreshness(owner.getFreshness());
    m_TsaTrustByPoe = owner.m_TsaTrustByPoe;
    m_IsTrustedNowFirst = owner.m_IsTrustedNowFirst;
    m_KnownTime = owner.m_KnownTime;

    m_Owner = &owner;
    shareFailedRequests(owner);
    m_CerSigner = attrTS.cerSigner;
    m_StatusSignature = SignatureVerifyStatus::VALID;
    m_StatusMessageDigest = DigestVerifyStatus::VALID;
    m_ValidationStatus = ValidationStatus::TOTAL_VALID;
    m_BestSignatureTime = attrTS.msGenTime;
    m_ProvenTime = msLater;
    //  The time the TSA must be trusted at. By default - the time of the time-stamp: that its key was not compromised is
    //  told by the revocation status of its certificate (RFC 3161, 4; isTsaKeyTrusted()). By proof of existence (the
    //  validation policy; ETSI EN 319 102-1): a time-stamp does not prove its own time, the TSA must be trusted at the
    //  time of a later valid time-stamp that covers it (an archive time-stamp over the signature time-stamp), and
    //  without one - at the validation time (0: now)
    m_TrustTime = m_TsaTrustByPoe ? msLater : attrTS.msGenTime;
    return RET_OK;
}

bool VerifiedSignerInfo::isMadeBefore (
        const AttrTimeStamp& archiveTS,
        const AttrTimeStamp& attrTS
)
{
    static const uint64_t MS_CLOCK_DIFFERENCE = 60000;
    return (archiveTS.msGenTime + MS_CLOCK_DIFFERENCE < attrTS.msGenTime);
}

uint64_t VerifiedSignerInfo::timeOfLaterTimeStamp (
        const AttrTimeStamp& attrTS
) const
{
    uint64_t rv_time = 0;
    for (const auto& it : m_ArchiveTSs) {
        //  Only the ones whose TSA is validated already: they are validated from the newest to the oldest
        if (!it->isUsable() || (it->statusCertificate != DataVerifyStatus::VALID) || isMadeBefore(*it, attrTS)) continue;
        if (((rv_time == 0) || (it->msGenTime < rv_time)) && isCoveredBy(attrTS, *it)) rv_time = it->msGenTime;
    }
    return rv_time;
}

bool VerifiedSignerInfo::isCoveredBy (
        const AttrTimeStamp& attrTS,
        const AttrTimeStamp& archiveTS
) const
{
    if (&attrTS == &archiveTS) return false;
    return archiveTimeStampCovers(archiveTS, attrTS.encoded.get());
}

bool VerifiedSignerInfo::hasData (
        const ByteArray* baData
) const
{
    vector<const VectorBA*> lists = {
        &m_CadesXlInfo.certValues, &m_SdataRevocation->ocspVals, &m_TsOcspVals, &m_CadesXlInfo.revocationValuesParser.getOcspVals()
    };
    if (m_SdataCertsEncoded) lists.push_back(m_SdataCertsEncoded);
    for (const auto* stamps : { &m_ContentTSs, &m_SignatureTSs, &m_ArchiveTSs }) {
        for (const auto& it : *stamps) {
            if (!it->parseFailed) lists.push_back(&it->tsTokenParser.getSignedDataParser().getCerts());
        }
    }
    for (const auto& it_list : lists) {
        for (const auto& it : *it_list) {
            if (ba_cmp(it, baData) == 0) return true;
        }
    }
    if (m_Xades) {
        for (const auto& it : m_Xades->certValues) {
            if (ba_cmp(it->encoded.get(), baData) == 0) return true;
        }
    }
    return hasCrl(baData);
}

bool VerifiedSignerInfo::hasCrl (
        const ByteArray* baCrl
) const
{
    const VectorBA* const lists[] = { &m_CadesXlInfo.revocationValuesParser.getCrlVals(), &m_SdataRevocation->crls, &m_TsCrls };
    for (const VectorBA* crls : lists) {
        for (const auto& it : *crls) {
            if (ba_cmp(it, baCrl) == 0) return true;
        }
    }
    return false;
}

bool VerifiedSignerInfo::isOfTsa (
        const CertChainItem& chainItem
) const
{
    return (chainItem.getCertEntity() == CertEntity::TSP) || (
        m_Owner && !chainItem.isTrusted() &&
        ((chainItem.getCertEntity() == CertEntity::INTERMEDIATE) || (chainItem.getCertEntity() == CertEntity::CA))
    );
}

bool VerifiedSignerInfo::isTsaKeyTrusted (
        const CertChainItem& chainItem
) const
{
    uint64_t ms_revoked = 0;
    return (UapkiNS::CertValidator::tsaKeyTrust(chainItem, &ms_revoked) == UapkiNS::CertValidator::TsaKeyTrust::OK) ||
        ((m_ProvenTime > 0) && (m_ProvenTime < ms_revoked));
}

void VerifiedSignerInfo::setTimeStampStatus (
        AttrTimeStamp& attrTS
) const
{
    if (isTotalValid()) {
        attrTS.statusCertificate = DataVerifyStatus::VALID;
        return;
    }

    attrTS.statusCertificate = (m_ValidationStatus == ValidationStatus::TOTAL_FAILED) ? DataVerifyStatus::INVALID : DataVerifyStatus::INDETERMINATE;
    attrTS.reasons = m_ChainWarnings;
    if (m_CertChainItems.empty()) return;
    const CertChainItem& tsa_item = *m_CertChainItems.front();
    if (tsa_item.getCertStatus() == UapkiNS::CertStatus::REVOKED) {
        attrTS.reasons.insert(attrTS.reasons.begin(), "THE TSA CERTIFICATE IS REVOKED");
    }
    else if (attrTS.reasons.empty()) {
        attrTS.reasons.push_back((tsa_item.getVerifyStatus() == Cert::VerifyStatus::VALID)
            ? "THE STATUS OF THE TSA CERTIFICATE IS NOT DETERMINED" : "THE PATH OF THE TSA CERTIFICATE IS NOT VERIFIED");
    }
    attrTS.error = m_LastError;
}

//  The best of the time-stamps of a kind: a usable one, then a right one, one that is parsed; of the usable ones - by
//  their times
static const AttrTimeStamp& select_time_stamp (
        const vector<shared_ptr<AttrTimeStamp>>& timeStamps,
        const bool isLatest
)
{
    static const AttrTimeStamp ABSENT;
    const auto rank = [](const AttrTimeStamp& ts) -> int {
        return ts.isUsable() ? 3 : (ts.isCryptoValid() ? 2 : (ts.isPresent() ? 1 : 0));
    };
    const AttrTimeStamp* rv_ts = nullptr;
    for (const auto& it : timeStamps) {
        if (
            !rv_ts || (rank(*it) > rank(*rv_ts)) || (
                (rank(*it) == 3) && (rank(*rv_ts) == 3) &&
                (isLatest ? (it->msGenTime > rv_ts->msGenTime) : (it->msGenTime < rv_ts->msGenTime))
            )
        ) {
            rv_ts = it.get();
        }
    }
    return rv_ts ? *rv_ts : ABSENT;
}

const AttrTimeStamp& VerifiedSignerInfo::getContentTS (void) const
{
    return select_time_stamp(m_ContentTSs, true);
}

const AttrTimeStamp& VerifiedSignerInfo::getSignatureTS (void) const
{
    return select_time_stamp(m_SignatureTSs, false);
}

const AttrTimeStamp& VerifiedSignerInfo::getArchiveTS (void) const
{
    return m_ArchiveTSs.empty() ? select_time_stamp(m_ArchiveTSs, false) : *m_ArchiveTSs.front();
}

//  The validations of the TSAs of the time-stamps
static vector<const VerifiedSignerInfo*> tsa_infos (
        const VerifiedSignerInfo& verifiedInfo,
        const bool onlyUsed
)
{
    vector<const VerifiedSignerInfo*> rv_infos;
    for (const auto* stamps : { &verifiedInfo.getContentTSs(), &verifiedInfo.getSignatureTSs(), &verifiedInfo.getArchiveTSs() }) {
        for (const auto& it : *stamps) {
            if (it->tsaInfo && (!onlyUsed || it->isUsable())) rv_infos.push_back(it->tsaInfo.get());
        }
    }
    return rv_infos;
}

vector<CertChainItem*> VerifiedSignerInfo::getUsedChainItems (void) const
{
    vector<CertChainItem*> rv_items = m_CertChainItems;
    for (const auto& it : tsa_infos(*this, true)) {
        rv_items.insert(rv_items.end(), it->m_CertChainItems.begin(), it->m_CertChainItems.end());
    }
    return rv_items;
}

vector<CertChainItem*> VerifiedSignerInfo::getUniqueChainItems (void) const
{
    vector<CertChainItem*> rv_items = m_CertChainItems;
    for (const auto& it : tsa_infos(*this, false)) {
        for (const auto& it_item : it->m_CertChainItems) {
            const Cert::CerItem* cer_subject = it_item->getSubject();
            if (std::none_of(rv_items.begin(), rv_items.end(), [cer_subject](const CertChainItem* item) { return (item->getSubject() == cer_subject); })) {
                rv_items.push_back(it_item);
            }
        }
    }
    return rv_items;
}

uint64_t VerifiedSignerInfo::getTimeOfChainItem (
        const CertChainItem* chainItem
) const
{
    for (const auto& it : tsa_infos(*this, false)) {
        const vector<CertChainItem*>& items = it->m_CertChainItems;
        if (std::find(items.begin(), items.end(), chainItem) != items.end()) return it->m_BestSignatureTime;
    }
    return m_BestSignatureTime;
}

//  An unused time-stamp is as if absent; its error is the one of the verification only when the signature is not valid
void VerifiedSignerInfo::setErrorOfTimeStamps (void)
{
    if (isTotalValid()) return;
    for (const auto* stamps : { &m_ContentTSs, &m_SignatureTSs, &m_ArchiveTSs }) {
        const bool any_usable = std::any_of(stamps->begin(), stamps->end(), [](const shared_ptr<AttrTimeStamp>& it) { return it->isUsable(); });
        for (const auto& it : *stamps) {
            if (!any_usable && (m_LastError == RET_OK)) m_LastError = it->error;
        }
    }
}

void VerifiedSignerInfo::dropTimeStamps (void)
{
    for (const auto* stamps : { &m_ContentTSs, &m_SignatureTSs, &m_ArchiveTSs }) {
        for (const auto& it : *stamps) {
            it->statusCertificate = DataVerifyStatus::INDETERMINATE;
        }
    }
}

vector<const UapkiNS::CertValidator::ExpectedCertItem*> VerifiedSignerInfo::getAllExpectedCerts (void) const
{
    vector<const UapkiNS::CertValidator::ExpectedCertItem*> rv_items(getExpectedCerts().begin(), getExpectedCerts().end());
    for (const auto& it : tsa_infos(*this, false)) {
        for (const auto* it_item : it->getExpectedCerts()) {
            const bool is_known = std::any_of(rv_items.begin(), rv_items.end(), [it_item](const UapkiNS::CertValidator::ExpectedCertItem* item) {
                return (ba_cmp(item->getKeyId(), it_item->getKeyId()) == 0) && (ba_cmp(item->getIssuerName(), it_item->getIssuerName()) == 0) &&
                    (ba_cmp(item->getSerialNumber(), it_item->getSerialNumber()) == 0);
            });
            if (!is_known) rv_items.push_back(it_item);
        }
    }
    return rv_items;
}

vector<const UapkiNS::CertValidator::ExpectedCrlItem*> VerifiedSignerInfo::getAllExpectedCrls (void) const
{
    vector<const UapkiNS::CertValidator::ExpectedCrlItem*> rv_items(getExpectedCrls().begin(), getExpectedCrls().end());
    for (const auto& it : tsa_infos(*this, false)) {
        for (const auto* it_item : it->getExpectedCrls()) {
            const bool is_known = std::any_of(rv_items.begin(), rv_items.end(), [it_item](const UapkiNS::CertValidator::ExpectedCrlItem* item) {
                return (ba_cmp(item->getAuthorityKeyId(), it_item->getAuthorityKeyId()) == 0);
            });
            if (!is_known) rv_items.push_back(it_item);
        }
    }
    return rv_items;
}

int VerifiedSignerInfo::crlValuesToStore (void)
{
    //  Not to the disk; a CRL whose signer is not known or not valid is not used
    vector<const ByteArray*> crl_vals;
    for (const auto& it : m_CadesXlInfo.revocationValuesParser.getCrlVals()) {
        crl_vals.push_back(it);
    }
    for (const auto& it : m_TsCrls) {
        crl_vals.push_back(it);
    }
    const auto add_crl = [this](const ByteArray* baCrl) {
        bool is_unique = false;
        Crl::CrlItem* crl_item = nullptr;
        return addCrlToStore(*getCrlStore(), *getCerStore(), baCrl, false, nullptr, is_unique, &crl_item);
    };
    for (const auto& it : crl_vals) {
        if (add_crl(it) == RET_UAPKI_INVALID_STRUCT) addWarning(WARN_CRL_NOT_DECODED);
    }
    //  The CRLs of the document are the same for all its signatures
    if (!m_SdataRevocation->isStored) {
        for (const auto& it : m_SdataRevocation->crls) {
            if (add_crl(it) == RET_UAPKI_INVALID_STRUCT) m_SdataRevocation->hasNotDecodedCrl = true;
        }
        m_SdataRevocation->isStored = true;
    }
    if (m_SdataRevocation->hasNotDecodedCrl) addWarning(WARN_CRL_NOT_DECODED);
    return RET_OK;
}

void VerifiedSignerInfo::setSignedDataRevocation (
        const std::shared_ptr<SignedDataRevocation>& sdataRevocation
)
{
    m_SdataRevocation = sdataRevocation;
    m_IndexHashes.certs = sdataRevocation->certHashes;
    m_IndexHashes.crls = sdataRevocation->crlHashes;
}

//  OCSPResponse { responseStatus successful, responseBytes { id-pkix-ocsp-basic, BasicOCSPResponse } } in DER
ByteArray* ocspResponseFromBasic (
        const ByteArray* baBasicOcspResponse
)
{
    static const uint8_t OID_BASIC[] = { 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };
    auto tl = [](const uint8_t tag, const size_t len) {
        vector<uint8_t> v = { tag };
        if (len < 0x80) {
            v.push_back((uint8_t)len);
        }
        else {
            vector<uint8_t> n;
            for (size_t l = len; l > 0; l >>= 8) n.insert(n.begin(), (uint8_t)(l & 0xFF));
            v.push_back((uint8_t)(0x80 | n.size()));
            v.insert(v.end(), n.begin(), n.end());
        }
        return v;
    };
    const size_t len_basic = ba_get_len(baBasicOcspResponse);
    vector<uint8_t> octets = tl(0x04, len_basic);
    octets.insert(octets.end(), ba_get_buf_const(baBasicOcspResponse), ba_get_buf_const(baBasicOcspResponse) + len_basic);
    vector<uint8_t> resp_bytes = tl(0x30, sizeof(OID_BASIC) + octets.size());
    resp_bytes.insert(resp_bytes.end(), OID_BASIC, OID_BASIC + sizeof(OID_BASIC));
    resp_bytes.insert(resp_bytes.end(), octets.begin(), octets.end());
    vector<uint8_t> explicit0 = tl(0xA0, resp_bytes.size());
    explicit0.insert(explicit0.end(), resp_bytes.begin(), resp_bytes.end());
    vector<uint8_t> body = { 0x0A, 0x01, 0x00 };
    body.insert(body.end(), explicit0.begin(), explicit0.end());
    vector<uint8_t> ocsp_response = tl(0x30, body.size());
    ocsp_response.insert(ocsp_response.end(), body.begin(), body.end());
    return ba_alloc_from_uint8(ocsp_response.data(), ocsp_response.size());
}

//  The hash of data by OtherHash (encoded): 1 - equal, 0 - not equal, -1 - unable to check
static int other_hash_equal (
        const ByteArray* baOtherHash,
        const ByteArray* baData
)
{
    OtherHash other_hash;
    if (AttributeHelper::decodeOtherHash(baOtherHash, other_hash) != RET_OK) return -1;
    const HashAlg hash_alg = hash_from_oid(other_hash.hashAlgorithm.algorithm.c_str());
    if (hash_alg == HASH_ALG_UNDEFINED) return -1;
    SmartBA sba_hash;
    if (::hash(hash_alg, baData, &sba_hash) != RET_OK) return -1;
    return (ba_cmp(other_hash.baHashValue, sba_hash.get()) == 0) ? 1 : 0;
}

int VerifiedSignerInfo::verifyRevocationRefs (void)
{
    //  The references against the revocation values of the signature itself (its integrity): a reference
    //  to data the signature does not have is not checked, one that points to other data is INVALID
    CadesXlInfo& xl_info = m_CadesXlInfo;
    if (!xl_info.isPresentRevocRefs) return RET_OK;

    xl_info.statusRevocationRefs = DigestVerifyStatus::VALID;
    vector<Crl::CrlItem*> crl_items;
    vector<const ByteArray*> crl_vals;
    for (const auto& it : xl_info.revocationValuesParser.getCrlVals()) {
        crl_vals.push_back(it);
    }
    for (const auto& it : m_SdataRevocation->crls) {
        crl_vals.push_back(it);
    }
    for (const auto& it : crl_vals) {
        //  parseCrl() gives the encoded CRL to the item: a copy, the CRLs of the signature stay its own
        Crl::CrlItem* crl_item = nullptr;
        SmartBA sba_copy;
        if (sba_copy.set(ba_copy_with_alloc(it, 0, 0)) && (Crl::parseCrl(sba_copy.get(), &crl_item) == RET_OK)) {
            (void)sba_copy.pop();
            crl_items.push_back(crl_item);
        }
    }
    vector<const ByteArray*> ocsp_vals;
    for (const auto& it : xl_info.revocationValuesParser.getOcspVals()) {
        ocsp_vals.push_back(it);
    }
    for (const auto& it : m_SdataRevocation->ocspVals) {
        ocsp_vals.push_back(it);
    }

    for (size_t idx = 0; idx < xl_info.revocationRefsParser.getCountCrlOcspRefs(); idx++) {
        AttributeHelper::RevocationRefsParser::CrlOcspRef crlocsp_ref;
        if (xl_info.revocationRefsParser.parseCrlOcspRef(idx, crlocsp_ref) != RET_OK) {
            xl_info.statusRevocationRefs = DigestVerifyStatus::FAILED;
            break;
        }

        //  CRLs by crlIdentifier (issuer, issuedTime, crlNumber); not unique (segments): one of them has to match
        for (const auto& it_ref : crlocsp_ref.getCrlIds()) {
            if (!it_ref.isPresentId() || !it_ref.isPresentHash()) continue;
            bool found = false, matched = false;
            for (const auto& it_crl : crl_items) {
                if (ba_cmp(it_crl->getCrlIdentifier(), it_ref.baId) != 0) continue;
                found = true;
                if (other_hash_equal(it_ref.baHash, it_crl->getEncoded()) != 0) {
                    matched = true;
                    break;
                }
            }
            if (found && !matched) {
                xl_info.statusRevocationRefs = DigestVerifyStatus::INVALID;
            }
        }

        //  OCSP responses by ocspIdentifier (responderID, producedAt), the hash is of OCSPResponse;
        //  not unique (one responder answers for several certificates at once): one of them has to match
        for (const auto& it_ref : crlocsp_ref.getOcspIds()) {
            if (!it_ref.isPresentId() || !it_ref.isPresentHash()) continue;
            bool found = false, matched = false;
            for (const auto& it_ocspval : ocsp_vals) {
                Ocsp::OcspHelper ocsp_helper;
                SmartBA sba_ocspid, sba_ocspresp;
                if (
                    (ocsp_helper.parseBasicOcspResponse(it_ocspval) != RET_OK) ||
                    (ocsp_helper.getOcspIdentifier(&sba_ocspid) != RET_OK) ||
                    (ba_cmp(sba_ocspid.get(), it_ref.baId) != 0)
                ) continue;
                found = true;
                //  The hash of OCSPResponse or of BasicOCSPResponse (EN 319 122-1, A.1.2.1 and 5.4.2.1)
                if (other_hash_equal(it_ref.baHash, it_ocspval) == 1) {
                    matched = true;
                    break;
                }
                if (!sba_ocspresp.set(ocspResponseFromBasic(it_ocspval))) continue;
                if (other_hash_equal(it_ref.baHash, sba_ocspresp.get()) != 0) {
                    matched = true;
                    break;
                }
            }
            if (found && !matched) {
                xl_info.statusRevocationRefs = DigestVerifyStatus::INVALID;
            }
        }
    }

    for (auto& it : crl_items) {
        delete it;
    }
    return RET_OK;
}

int VerifiedSignerInfo::certValuesToStore (void)
{
    vector<Cert::CerStore::AddedCerItem> added_ceritems;
    const int ret = getCerStore()->addCerts(
        Cert::NOT_TRUSTED,
        Cert::NOT_PERMANENT,
        m_CadesXlInfo.certValues,
        added_ceritems
    );
    if (ret != RET_OK) return ret;

    for (const auto& it : added_ceritems) {
        if (it.cerItem) {
            m_ListAddedCerts.certValues.push_back(it.cerItem);
            m_ListAddedCerts.fromSignature.push_back(it.cerItem);
        }
        else {
            addWarning(WARN_CERT_NOT_DECODED);
        }
    }
    return RET_OK;
}

//  The revocation data of the signature: revocationValues, SignedData.crls, the validation data of the TSUs
static bool contains_encoded (
        const vector<const ByteArray*>& values,
        const ByteArray* baEncoded
)
{
    if (!baEncoded) return false;
    for (const auto& it : values) {
        if (ba_cmp(it, baEncoded) == 0) return true;
    }
    return false;
}

//  The signature has a CRL for the certificate the CRL crlUsed gave the status of: crlUsed itself or another CRL of
//  the same issuer, type and scope that is not expired at validateTime. The level of a signature is by its own data:
//  the status may have been taken by a newer CRL of the CRL cache
static bool has_crl_as (
        const vector<const ByteArray*>& values,
        const Crl::CrlItem* crlUsed,
        const uint64_t validateTime
)
{
    if (!crlUsed) return false;
    if (contains_encoded(values, crlUsed->getEncoded())) return true;

    bool rv = false;
    for (const auto& it : values) {
        //  parseCrl() gives the encoded CRL to the item: a copy, the CRLs of the signature stay its own
        Crl::CrlItem* crl_item = nullptr;
        SmartBA sba_copy;
        if (!sba_copy.set(ba_copy_with_alloc(it, 0, 0)) || (Crl::parseCrl(sba_copy.get(), &crl_item) != RET_OK)) continue;
        (void)sba_copy.pop();
        rv = (crl_item->getType() == crlUsed->getType()) &&
            (ba_cmp(crl_item->getIssuer(), crlUsed->getIssuer()) == 0) &&
            (ba_cmp(crl_item->getAuthorityKeyId(), crlUsed->getAuthorityKeyId()) == 0) &&
            (crl_item->getIdp().encoded == crlUsed->getIdp().encoded) &&
            (crl_item->getNextUpdate() >= validateTime);
        delete crl_item;
        if (rv) break;
    }
    return rv;
}

bool VerifiedSignerInfo::hasCompleteValidationData (
        const bool onlySignerPath
) const
{
    //  onlySignerPath - CAdES-XL, CAdES-A (TS 101 733, 6.2.2, 6.3.4): the revocation references and values are of
    //  the signing certificate and of each CA certificate of its path; else every certificate of the chains,
    //  with the TSUs, the OCSP responders and the CRL signers (CAdES-B-LT, B-LTA: EN 319 122-1, table 1)
    vector<const Cert::CerItem*> signer_path;
    if (onlySignerPath) {
        const CertChainItem* item = nullptr;
        for (const auto& it : m_CertChainItems) {
            if (it->getCertEntity() == CertEntity::SIGNER) {
                item = it;
                break;
            }
        }
        bool is_ended = false;
        for (size_t guard = 0; item && (guard <= m_CertChainItems.size()); guard++) {
            signer_path.push_back(item->getSubject());
            const Cert::CerItem* cer_issuer = item->getIssuer();
            is_ended = (item->getCertEntity() == CertEntity::ROOT) || (cer_issuer == item->getSubject());
            if (is_ended || !cer_issuer) break;
            const CertChainItem* item_issuer = nullptr;
            for (const auto& it : m_CertChainItems) {
                if (it->getSubject() == cer_issuer) {
                    item_issuer = it;
                    break;
                }
            }
            item = item_issuer;
        }
        //  The path of the signer is not built up to its root
        if (!is_ended) return false;
    }
    else {
        if (!getExpectedCerts().empty() || !getExpectedCrls().empty()) return false;
        //  Of every time-stamp, also of one that is not used (EN 319 132-1, 6.3 x); EN 319 122-1, 5.5.3)
        for (const auto& it : tsa_infos(*this, false)) {
            if (!it->hasCompleteValidationData(false)) return false;
        }
    }

    vector<const ByteArray*> crl_vals;
    for (const auto& it : dataOwner().m_CadesXlInfo.revocationValuesParser.getCrlVals()) {
        crl_vals.push_back(it);
    }
    for (const auto& it : dataOwner().m_SdataRevocation->crls) {
        crl_vals.push_back(it);
    }
    for (const auto& it : dataOwner().m_TsCrls) {
        crl_vals.push_back(it);
    }

    for (const auto& it : m_CertChainItems) {
        //  The trust anchor is not in the validation data (from the trusted list), an expired certificate
        //  makes the result INDETERMINATE or TOTAL-FAILED (validateStatusCerts)
        if ((it->getCertEntity() == CertEntity::ROOT) || it->isExpired()) continue;
        if (
            onlySignerPath &&
            (std::find(signer_path.begin(), signer_path.end(), it->getSubject()) == signer_path.end())
        ) continue;
        //  A signer of newer data that is used instead of the one of the signature
        const bool is_ofnewer = ((it->getCertEntity() == CertEntity::OCSP) || (it->getCertEntity() == CertEntity::CRL)) &&
            std::none_of(m_CertChainItems.begin(), m_CertChainItems.end(), [it](const CertChainItem* item) {
                return item->isStatusBy(it->getSubject()) && !item->isStatusInSignature();
            });
        if (is_ofnewer) continue;
        if (it->getDataSource() != DataSource::SIGNATURE) return false;
        if (it->isStatusInSignature()) continue;
        switch (it->getValidationType()) {
        case Cert::ValidationType::NONE:
            //  id-pkix-ocsp-nocheck: no revocation data needed
            break;
        case Cert::ValidationType::OCSP:
            if (it->getResultValidationByOcsp().dataSource != DataSource::SIGNATURE) return false;
            break;
        case Cert::ValidationType::CRL: {
            const ResultValidationByCrl& result = it->getResultValidationByCrl();
            if (!has_crl_as(crl_vals, result.crlItem, m_BestSignatureTime)) return false;
            if (result.crlFull && !has_crl_as(crl_vals, result.crlFull, m_BestSignatureTime)) return false;
            break;
        }
        default:
            return false;
        }
    }
    return true;
}

void VerifiedSignerInfo::lowerSignFormatByValidationData (void)
{
    switch (m_SignatureFormat) {
    case SignatureFormat::CADES_B_LT:
    case SignatureFormat::CADES_B_LTA:
        if (!hasCompleteValidationData(false)) {
            m_SignatureFormat = SignatureFormat::CADES_T;
        }
        break;
    case SignatureFormat::CADES_XL:
    case SignatureFormat::CADES_A:
        if (!hasCompleteValidationData(true)) {
            m_SignatureFormat = m_CadesXlInfo.isPresentCadesC() ? SignatureFormat::CADES_C : SignatureFormat::CADES_T;
        }
        break;
    default:
        break;
    }
}

void VerifiedSignerInfo::determineSignFormat (void)
{
    //  Each level by its own attributes: T - signature time-stamp (content time-stamp is optional),
    //  C - complete references, XL - revocation values: the attributes certValues and revocationValues (TS 101 733),
    //  B-LT - the revocation data in SignedData.crls only (EN 319 122-1), A - archive time-stamp,
    //  B-LTA - archive-time-stamp-v3 with ats-hash-index-v3 on B-LT (EN 319 122-1)
    if (m_SignatureFormat == SignatureFormat::CADES_BES) {
        if (getSignatureTS().isPresent()) {
            m_SignatureFormat = SignatureFormat::CADES_T;
            if (m_CadesXlInfo.isPresentCadesC()) {
                m_SignatureFormat = SignatureFormat::CADES_C;
            }
            if (hasRevocationValues()) {
                m_SignatureFormat = hasCadesXlAttributes() ? SignatureFormat::CADES_XL : SignatureFormat::CADES_B_LT;
            }
            if (getArchiveTS().isPresent()) {
                m_SignatureFormat = (m_Xades || (!hasCadesXlAttributes() && getArchiveTS().getAtsHashIndexV3()))
                    ? SignatureFormat::CADES_B_LTA : SignatureFormat::CADES_A;
            }
        }
    }
}

const char* VerifiedSignerInfo::getValidationStatus (void) const {
    return validationStatusToStr(m_ValidationStatus);
}

vector<string> VerifiedSignerInfo::getWarningMessages (void) const
{
    vector<string> rv_warns;

    if (m_SignatureFormat <= SignatureFormat::CADES_BES) {
        if (m_SigningTime == 0) {
            rv_warns.push_back("THE SIGNING TIME IS NOT PRESENT");
        }
    }

    for (const auto& it : m_ChainWarnings) {
        rv_warns.push_back(it);
    }

    //  A trust anchor - of the signer or of the TSA of a time-stamp that is used - is of a trusted list that is out of
    //  date: the result stands (ETSI TS 119 615, PRO-4.2.4-10), the warning tells of it
    for (const auto& it : getUsedChainItems()) {
        if (it->isTrusted() && is_of_outdated_list(*getCerStore(), *it->getSubject())) {
            rv_warns.push_back(WARN_LIST_NEXT_UPDATE_PASSED);
            break;
        }
    }

    return rv_warns;
}

int VerifiedSignerInfo::parseAttributes (void)
{
    int ret = parseSignedAttrs(m_SignerInfo.getSignedAttrs());
    if (ret != RET_OK) return ret;

    ret = parseUnsignedAttrs(m_SignerInfo.getUnsignedAttrs());
    return ret;
}

void VerifiedSignerInfo::addWarning (
        const string& warning
)
{
    if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), warning) == m_ChainWarnings.end()) {
        m_ChainWarnings.push_back(warning);
    }
}

//  An OCSP response of the signature
struct VerifiedSignerInfo::OcspValue {
    struct Result {
        int     error;
        std::shared_ptr<ResultValidationByOcsp>
                result;
    };
    const ByteArray*
                baBasicResponse;
    std::shared_ptr<Ocsp::OcspHelper>
                helper;
    size_t      index;      //  of the answer found by findOcspValues()
    //  What it says about a certificate (of an issuer): verified once, every time-stamp of one TSA needs it
    std::map<pair<const Cert::CerItem*, const Cert::CerItem*>, Result>
                results;
};

int VerifiedSignerInfo::setRevocationValuesForChain (
        const uint64_t validateTime
)
{
    //  Parsed once for the signature and the TSAs of all its time-stamps
    const VerifiedSignerInfo& owner = dataOwner();
    if (!owner.m_OcspValues) {
        owner.m_OcspValues = std::make_shared<vector<OcspValue>>();
        const auto parse = [](const ByteArray* baBasicResponse) {
            const std::shared_ptr<Ocsp::OcspHelper> helper = std::make_shared<Ocsp::OcspHelper>();
            const bool ok = (helper->parseBasicOcspResponse(baBasicResponse) == RET_OK) && (helper->scanSingleResponses() == RET_OK);
            return ok ? helper : nullptr;
        };
        const auto add = [&owner](const ByteArray* baBasicResponse, const std::shared_ptr<Ocsp::OcspHelper>& helper) {
            if (helper) owner.m_OcspValues->push_back({ baBasicResponse, helper, 0, {} });
        };
        SignedDataRevocation& sdata = *owner.m_SdataRevocation;
        for (size_t i = sdata.ocspHelpers.size(); i < sdata.ocspVals.size(); i++) {
            sdata.ocspHelpers.push_back(parse(sdata.ocspVals[i]));
        }
        for (const auto& it : owner.m_CadesXlInfo.revocationValuesParser.getOcspVals()) add(it, parse(it));
        for (size_t i = 0; i < sdata.ocspVals.size(); i++) add(sdata.ocspVals[i], sdata.ocspHelpers[i]);
        for (const auto& it : owner.m_TsOcspVals) add(it, parse(it));
    }
    m_OcspValues = owner.m_OcspValues;

    for (const auto& it : m_CertChainItems) {
        if (
            !it->getIssuer() ||
            (it->getCertEntity() == CertEntity::ROOT) ||
            (it->getValidationType() != Cert::ValidationType::UNDEFINED)
        ) continue;
        setStatusBySignatureData(*it, validateTime);
    }

    validateValidityTimeCerts(validateTime);
    return RET_OK;
}

void VerifiedSignerInfo::setStatusBySignatureData (
        CertChainItem& chainItem,
        const uint64_t validateTime
)
{
    if (!m_OcspValues || !chainItem.getIssuer()) return;

    setStatusByOcspValues(chainItem, validateTime);
    if (chainItem.getValidationType() == Cert::ValidationType::OCSP) {
        setStatusByNewerCrl(chainItem, validateTime);
    }
}

vector<const CertChainItem*> VerifiedSignerInfo::issuersOf (
        const CertChainItem& chainItem
) const
{
    vector<const CertChainItem*> rv_items;
    const CertChainItem* item = &chainItem;
    while (rv_items.size() < m_CertChainItems.size()) {
        const Cert::CerItem* cer_issuer = item->getIssuer();
        const auto next = std::find_if(m_CertChainItems.begin(), m_CertChainItems.end(), [cer_issuer](const CertChainItem* it) {
            return (it->getSubject() == cer_issuer);
        });
        if ((next == m_CertChainItems.end()) || (*next == item)) break;
        item = *next;
        rv_items.push_back(item);
    }
    return rv_items;
}

bool VerifiedSignerInfo::isOfSignerPath (
        const CertChainItem& chainItem
) const
{
    if (m_CertChainItems.empty()) return false;
    const vector<const CertChainItem*> issuers = issuersOf(*m_CertChainItems.front());
    return (&chainItem == m_CertChainItems.front()) || (std::find(issuers.begin(), issuers.end(), &chainItem) != issuers.end());
}

bool VerifiedSignerInfo::dropRevokedPath (
        const size_t cntExpectedCerts,
        const size_t cntExpectedCrls
)
{
    if (!m_CerSigner || m_CertChainItems.empty()) return false;

    //  The path of the signer: the first item and its issuers one after another
    bool is_revoked = false;
    for (const auto& item : issuersOf(*m_CertChainItems.front())) {
        if ((item->getCertStatus() == UapkiNS::CertStatus::REVOKED) && !isExcludedIssuer(item->getSubject())) {
            excludeIssuer(item->getSubject());
            is_revoked = true;
        }
    }
    if (!is_revoked) return false;

    const uint64_t ms_time = m_Owner ? m_TrustTime : m_BestSignatureTime;
    const uint64_t trust_time = (ms_time > 0) ? ms_time : TimeUtil::mtimeNow();
    vector<Cert::CerItem*> path;
    if (!getCerStore()->findChainCerts(
        m_CerSigner,
        [trust_time](const Cert::CerItem& it) { return it.isTrustedAt(trust_time); },
        [this, trust_time](const vector<Cert::CerItem*>& issuers) {
            return isValidPath(m_CerSigner, issuers, trust_time, (m_BestSignatureTime > 0) ? m_BestSignatureTime : trust_time);
        },
        path
    )) return false;

    for (const auto& it : m_CertChainItems) {
        delete it;
    }
    m_CertChainItems.clear();
    m_UnusedRevocationData.clear();
    m_StaleHolds.clear();
    m_RevocationInstances.clear();
    truncateExpectedCerts(cntExpectedCerts);
    truncateExpectedCrls(cntExpectedCrls);
    return true;
}

//  The OCSP responses of the signature about a certificate. A signature may be given any number of them, the first ones are enough
vector<VerifiedSignerInfo::OcspValue*> VerifiedSignerInfo::findOcspValues (
        const Cert::CerItem* cerSubject,
        const Cert::CerItem* cerIssuer
) const
{
    static const size_t MAX_RESPONSES = 100;
    vector<OcspValue*> rv_values;
    SmartBA sba_publickey;
    if (!m_OcspValues || (publicKeyFromSpki(cerIssuer->getSpki(), &sba_publickey) != RET_OK)) return rv_values;

    for (auto& it : *m_OcspValues) {
        if (it.helper->findSingleResponse(
            cerIssuer->getSubject(),
            cerIssuer->getKeyId(),
            sba_publickey.get(),
            cerSubject->getSerialNumber(),
            cerSubject->isSerialNumberNegative(),
            it.index
        ) == RET_OK) {
            rv_values.push_back(&it);
            if (rv_values.size() == MAX_RESPONSES) break;
        }
    }
    return rv_values;
}

std::shared_ptr<ResultValidationByOcsp> VerifiedSignerInfo::verifyOcspValue (
        OcspValue& ocspValue,
        Cert::CerItem* cerSubject,
        Cert::CerItem* cerIssuer,
        int& errorCode
)
{
    OcspValue::Result& rv_result = ocspValue.results[std::make_pair(cerSubject, cerIssuer)];
    if (!rv_result.result || (rv_result.error == RET_UAPKI_CERT_NOT_FOUND)) {
        rv_result.result = std::make_shared<ResultValidationByOcsp>();
        rv_result.result->dataSource = DataSource::SIGNATURE;
        rv_result.result->responseStatus = Ocsp::ResponseStatus::SUCCESSFUL;
        (void)rv_result.result->basicOcspResponse.set(ba_copy_with_alloc(ocspValue.baBasicResponse, 0, 0));
        rv_result.error = processResponseData(
            *ocspValue.helper,
            cerSubject->getSerialNumber(),
            cerSubject->isSerialNumberNegative(),
            cerIssuer,
            *rv_result.result,
            &m_ListAddedCerts.fromSignature
        );
    }
    errorCode = rv_result.error;
    return rv_result.result;
}

//  The status of a certificate by the OCSP responses of the signature: a revocation (it is final, except a hold), else the latest issued
//  one that can be used (ETSI EN 319 102-1, 5.2.6.4, step 4). A response is about this certificate of this issuer (CertID), not just its serial number;
//  it may hold the statuses of several certificates (RFC 6960, 4.2.1). When none can be used, the latest one that is not valid
//  is reported and the status is looked for in other data (validate_certs)
void VerifiedSignerInfo::setStatusByOcspValues (
        CertChainItem& chainItem,
        const uint64_t validateTime
)
{
    struct Candidate {
        OcspValue*  value;
        uint64_t    msThisUpdate;
        bool        isRevoked;
        bool        isFinal;        //  revoked, not on hold: it cannot be taken back
    };
    Cert::CerItem* cer_subject = chainItem.getSubject();
    Cert::CerItem* cer_issuer = chainItem.getIssuer();
    const size_t cnt_expectedcerts = getExpectedCerts().size();
    std::shared_ptr<ResultValidationByOcsp> not_valid;
    vector<Candidate> candidates;

    for (const auto& it : findOcspValues(cer_subject, cer_issuer)) {
        const Ocsp::OcspHelper::SingleResponseInfo& info = it->helper->getSingleResponseInfo(it->index);
        const bool is_revoked = (info.certStatus == UapkiNS::CertStatus::REVOKED);
        candidates.push_back({ it, info.msThisUpdate, is_revoked, is_revoked && (info.revocationReason != UapkiNS::CrlReason::CERTIFICATE_HOLD) });
    }
    std::stable_sort(candidates.begin(), candidates.end(), [](const Candidate& a, const Candidate& b) {
        if (a.isFinal != b.isFinal) return a.isFinal;
        return (a.msThisUpdate != b.msThisUpdate) ? (a.msThisUpdate > b.msThisUpdate) : (a.isRevoked && !b.isRevoked);
    });

    for (const auto& it : candidates) {
        int ret = RET_OK;
        const std::shared_ptr<ResultValidationByOcsp> result = verifyOcspValue(*it.value, cer_subject, cer_issuer, ret);
        const Ocsp::OcspHelper::SingleResponseInfo& single_resp = result->singleResponseInfo;
        //  An invalid signature, a responder that is not authorized or not known
        if ((ret != RET_OK) || (result->statusSignature != SignatureVerifyStatus::VALID)) {
            m_UnusedRevocationData.push_back({ &chainItem, string(), ret });
            if (!not_valid) not_valid = result;
            continue;
        }
        if (isExcludedSigner(result->cerResponder)) continue;
        if (UapkiNS::CertValidator::isSignedBySubject(*result, cer_subject, cer_issuer)) {
            m_UnusedRevocationData.push_back({ &chainItem, WARN_SIGNED_BY_SUBJECT, RET_OK });
            continue;
        }
        //  Not fresh for the validation time (ETSI EN 319 102-1, 5.2.5.4). A freshness the policy gives: a response that
        //  does not meet it is used up to its nextUpdate (the validation is to be repeated then: the same response would
        //  come before); after it, or without nextUpdate, a newer one is looked for. A revocation does not get old (step 4 a)
        //  is for the certificates that are not revoked)
        const bool is_awaited = getFreshness().isGiven && (single_resp.msNextUpdate > TimeUtil::mtimeNow());
        const bool is_fresh = UapkiNS::CertValidator::isStatusDataFresh(single_resp.msThisUpdate, single_resp.msNextUpdate, validateTime, getFreshness());
        if (!it.isFinal && !is_fresh && !is_awaited) {
            m_UnusedRevocationData.push_back({ &chainItem, "THE REVOCATION DATA OF THE SIGNATURE IS NOT FRESH", RET_OK });
            if (it.isRevoked && !m_StaleHolds.count(&chainItem)) {
                m_StaleHolds[&chainItem] = result;
            }
            continue;
        }
        //  "Good" issued after the certificate expired
        if (
            (single_resp.certStatus == UapkiNS::CertStatus::GOOD) &&
            !UapkiNS::CertValidator::revocationCoversCert(
                cer_subject,
                single_resp.msThisUpdate,
                single_resp.msArchiveCutoff,
                getCaRemovesExpiredCerts(),
                UapkiNS::CertValidator::expiredCertsSinceByList(result->cerResponder, cer_issuer, single_resp.msThisUpdate)
            )
        ) {
            m_UnusedRevocationData.push_back({ &chainItem, WARN_ISSUED_AFTER_EXPIRATION, RET_OK });
            continue;
        }
        if ((single_resp.certStatus != UapkiNS::CertStatus::GOOD) && (single_resp.certStatus != UapkiNS::CertStatus::REVOKED)) {
            if (!not_valid) not_valid = result;
            continue;
        }

        chainItem.setResultValidationByOcsp(result);
        chainItem.setValidationType(Cert::ValidationType::OCSP);
        //  The responders of the responses that are not needed
        truncateExpectedCerts(cnt_expectedcerts);
        return;
    }

    if (not_valid) {
        chainItem.setResultValidationByOcsp(not_valid);
        chainItem.setValidationType(Cert::ValidationType::OCSP);
    }
}

//  The latest issued data is used (ETSI EN 319 102-1, 5.2.6.4, step 4), and a revocation is final, except a hold: a CRL already
//  known, of the signature or of the cache, takes the place of the response when it tells that the certificate is revoked - also with
//  another reason or date, revoked later - or not on hold any more
void VerifiedSignerInfo::setStatusByNewerCrl (
        CertChainItem& chainItem,
        const uint64_t validateTime
)
{
    if (!chainItem.isStatusDetermined()) return;

    const size_t cnt_expectedcerts = getExpectedCerts().size();
    const size_t cnt_expectedcrls = getExpectedCrls().size();
    ResultValidationByCrl by_crl;
    const int ret = validateByCrl(chainItem.getSubject(), validateTime, false, by_crl, nullptr, true);
    truncateExpectedCerts(cnt_expectedcerts);
    truncateExpectedCrls(cnt_expectedcrls);
    if (ret != RET_OK) return;

    const Ocsp::OcspHelper::SingleResponseInfo& single_resp = chainItem.getResultValidationByOcsp().singleResponseInfo;
    const bool is_revoked = (single_resp.certStatus == UapkiNS::CertStatus::REVOKED);
    const bool is_hold = is_revoked && (single_resp.revocationReason == UapkiNS::CrlReason::CERTIFICATE_HOLD);
    const bool is_newer = (by_crl.crlItem->getThisUpdate() > single_resp.msThisUpdate);
    bool is_told = false;
    if ((by_crl.certStatus == UapkiNS::CertStatus::REVOKED) || by_crl.hasRevokedLater) {
        const Crl::RevokedCertItem& entry = by_crl.hasRevokedLater ? by_crl.revokedLater : by_crl.revokedCertItem;
        is_told = is_newer || (entry.isFinal() && (!is_revoked || is_hold));
    }
    else {
        is_told = is_newer && is_hold && !by_crl.isOtherKey && (by_crl.certStatus == UapkiNS::CertStatus::GOOD);
    }
    if (is_told) {
        chainItem.setResultValidationByCrl(by_crl);
        chainItem.setValidationType(Cert::ValidationType::CRL);
    }
}

void VerifiedSignerInfo::collectRevocationInstances (void)
{
    for (const auto& it_item : m_CertChainItems) {
        Cert::CerItem* cer_subject = it_item->getSubject();
        Cert::CerItem* cer_issuer = it_item->getIssuer();
        if (!cer_issuer || (cer_issuer == cer_subject)) continue;

        vector<RevocationInstance>& instances = m_RevocationInstances[it_item];
        const auto add_response = [&instances](const ResultValidationByOcsp& result) {
            const Ocsp::OcspHelper::SingleResponseInfo& info = result.singleResponseInfo;
            instances.push_back({
                result.basicOcspResponse.get(), result.cerResponder, result.signHashAlgo,
                (info.msThisUpdate > 0) ? info.msThisUpdate : result.msProducedAt, info.msNextUpdate,
                (info.certStatus == UapkiNS::CertStatus::REVOKED), info.msRevocationTime, info.revocationReason
            });
        };
        const auto add_crl = [&instances](const ResultValidationByCrl& result) {
            const bool is_revoked = (result.certStatus == UapkiNS::CertStatus::REVOKED);
            const Crl::RevokedCertItem& entry = result.hasRevokedLater ? result.revokedLater : result.revokedCertItem;
            instances.push_back({
                result.crlItem->getEncoded(), result.cerIssuer, result.crlItem->getSignHashAlgo(), result.crlItem->getThisUpdate(),
                result.crlItem->getNextUpdate(), is_revoked || result.hasRevokedLater, entry.revocationDate, entry.crlReason
            });
        };

        //  The data the status is taken from, then the other data of the signature
        if (it_item->isStatusDetermined()) {
            if (it_item->getValidationType() == Cert::ValidationType::OCSP) add_response(it_item->getResultValidationByOcsp());
            else add_crl(it_item->getResultValidationByCrl());
        }
        for (const auto& it : findOcspValues(cer_subject, cer_issuer)) {
            int ret = RET_OK;
            const std::shared_ptr<ResultValidationByOcsp> result = verifyOcspValue(*it, cer_subject, cer_issuer, ret);
            const Ocsp::OcspHelper::SingleResponseInfo& info = result->singleResponseInfo;
            const bool is_good = (info.certStatus == UapkiNS::CertStatus::GOOD) &&
                !UapkiNS::CertValidator::isSignedBySubject(*result, cer_subject, cer_issuer) &&
                UapkiNS::CertValidator::revocationCoversCert(
                    cer_subject,
                    info.msThisUpdate,
                    info.msArchiveCutoff,
                    getCaRemovesExpiredCerts(),
                    UapkiNS::CertValidator::expiredCertsSinceByList(result->cerResponder, cer_issuer, info.msThisUpdate)
                );
            if (
                (ret == RET_OK) && (result->statusSignature == SignatureVerifyStatus::VALID) &&
                !isExcludedSigner(result->cerResponder) && (is_good || (info.certStatus == UapkiNS::CertStatus::REVOKED))
            ) {
                add_response(*result);
            }
        }
        for (const bool is_own : { true, false }) {
            for (const auto& it : getCrlStore()->getCrls(cer_subject, Crl::Type::FULL, is_own)) {
                ResultValidationByCrl result;
                //  A CRL of the cache that a newer one has replaced tells nothing about a certificate that is not expired
                const bool is_used = dataOwner().hasCrl(it->getEncoded()) ||
                    (it->getActuality() != Crl::CrlItem::Actuality::OBSOLETE) || (cer_subject->getNotAfter() < TimeUtil::mtimeNow());
                if (is_used && statusByCrl(cer_subject, *it, result)) {
                    add_crl(result);
                }
            }
        }
    }
}

const vector<RevocationInstance>& VerifiedSignerInfo::getRevocationInstances (
        const CertChainItem& chainItem
) const
{
    static const vector<RevocationInstance> NONE;
    const auto it = m_RevocationInstances.find(&chainItem);
    return (it != m_RevocationInstances.end()) ? it->second : NONE;
}

//  A hold told by a response that is not fresh: an older CRL without the certificate does not prove that the hold is over
void VerifiedSignerInfo::setStatusByStaleHold (
        CertChainItem& chainItem
)
{
    const auto hold = m_StaleHolds.find(&chainItem);
    if (
        (hold != m_StaleHolds.end()) && (chainItem.getValidationType() == Cert::ValidationType::CRL) &&
        (chainItem.getCertStatus() == UapkiNS::CertStatus::GOOD) &&
        (chainItem.getResultValidationByCrl().crlItem->getThisUpdate() < hold->second->singleResponseInfo.msThisUpdate)
    ) {
        chainItem.setResultValidationByOcsp(hold->second);
        chainItem.setValidationType(Cert::ValidationType::OCSP);
    }
}

bool VerifiedSignerInfo::isStatusDataOfSignature (
        const CertChainItem& chainItem
) const
{
    if (chainItem.getValidationType() == Cert::ValidationType::OCSP) {
        return (chainItem.getResultValidationByOcsp().dataSource == DataSource::SIGNATURE);
    }
    const Crl::CrlItem* crl_item = chainItem.getResultValidationByCrl().crlItem;
    return crl_item && dataOwner().hasCrl(crl_item->getEncoded());
}

//  Every OCSP response (CRL) of the signer the status of a certificate is taken from is embedded in the signature and
//  covered by a valid archive time-stamp made before the time
bool VerifiedSignerInfo::isStatusDataProvenBefore (
        const CertEntity certEntity,
        const Cert::CerItem* cerSigner,
        const uint64_t msTime
) const
{
    const VerifiedSignerInfo& owner = dataOwner();
    for (const auto& it : m_CertChainItems) {
        const ByteArray* ba_data = nullptr;
        if ((certEntity == CertEntity::OCSP) && (it->getValidationType() == Cert::ValidationType::OCSP)) {
            const ResultValidationByOcsp& result = it->getResultValidationByOcsp();
            if (result.cerResponder != cerSigner) continue;
            if (result.dataSource != DataSource::SIGNATURE) return false;
            ba_data = result.basicOcspResponse.get();
        }
        else if ((certEntity == CertEntity::CRL) && (it->getValidationType() == Cert::ValidationType::CRL)) {
            const ResultValidationByCrl& result = it->getResultValidationByCrl();
            if (result.cerIssuer != cerSigner) continue;
            ba_data = result.crlItem ? result.crlItem->getEncoded() : nullptr;
        }
        else {
            continue;
        }
        const bool is_proven = ba_data && std::any_of(owner.m_ArchiveTSs.begin(), owner.m_ArchiveTSs.end(), [&](const shared_ptr<AttrTimeStamp>& ts) {
            return ts->isUsable() && (ts->statusCertificate == DataVerifyStatus::VALID) &&
                (ts->msGenTime < msTime) && owner.archiveTimeStampCovers(*ts, ba_data);
        });
        if (!is_proven) return false;
    }
    return true;
}

VerifiedSignerInfo::StatusSigner VerifiedSignerInfo::checkStatusSigner (
        const CertChainItem& chainItem
) const
{
    const uint64_t status_time = getTimeOfStatusData(chainItem.getCertEntity(), chainItem.getSubject());
    const auto check = [&](const CertChainItem& item) {
        uint64_t ms_revoked = 0;
        const UapkiNS::CertValidator::TsaKeyTrust key_trust = UapkiNS::CertValidator::tsaKeyTrust(item, &ms_revoked);
        if (ms_revoked == 0) return StatusSigner::TRUSTED;
        if (ms_revoked <= ((status_time > 0) ? status_time : m_BestSignatureTime)) return StatusSigner::REVOKED;
        return (
            (key_trust == UapkiNS::CertValidator::TsaKeyTrust::OK) ||
            isStatusDataProvenBefore(chainItem.getCertEntity(), chainItem.getSubject(), ms_revoked)
        ) ? StatusSigner::TRUSTED : StatusSigner::COMPROMISED;
    };

    //  The CAs of its own path; the ones of the path of the signer of the document tell about the signature itself
    for (const auto& it : issuersOf(chainItem)) {
        if (isOfSignerPath(*it)) break;
        const StatusSigner status_issuer = check(*it);
        if (status_issuer != StatusSigner::TRUSTED) return status_issuer;
    }
    if (chainItem.getValidationType() == Cert::ValidationType::NONE) return StatusSigner::TRUSTED;
    return chainItem.isStatusDetermined() ? check(chainItem) : StatusSigner::NOT_DETERMINED;
}

vector<CertChainItem*> VerifiedSignerInfo::excludeUntrustedSigners (void)
{
    vector<CertChainItem*> rv_items;
    for (const auto& it_signer : m_CertChainItems) {
        if ((it_signer->getCertEntity() != CertEntity::OCSP) && (it_signer->getCertEntity() != CertEntity::CRL)) continue;
        const Cert::CerItem* cer_signer = it_signer->getSubject();
        const StatusSigner status_signer = checkStatusSigner(*it_signer);
        if ((status_signer == StatusSigner::TRUSTED) || isExcludedSigner(cer_signer)) continue;

        //  A compromise is of the key, whatever its certificate
        excludeSigner(cer_signer, UapkiNS::CertValidator::tsaKeyTrust(*it_signer) != UapkiNS::CertValidator::TsaKeyTrust::OK);
        std::copy_if(m_CertChainItems.begin(), m_CertChainItems.end(), std::back_inserter(rv_items), [cer_signer](const CertChainItem* it) {
            return it->isStatusBy(cer_signer);
        });
    }
    return rv_items;
}

void VerifiedSignerInfo::removeUnusedSigners (void)
{
    vector<CertChainItem*> items;
    for (const auto& it : m_CertChainItems) {
        const bool is_used = !isExcludedSigner(it->getSubject()) ||
            ((it->getCertEntity() != CertEntity::OCSP) && (it->getCertEntity() != CertEntity::CRL)) ||
            std::any_of(m_CertChainItems.begin(), m_CertChainItems.end(), [it](const CertChainItem* item) { return item->isStatusBy(it->getSubject()); });
        if (is_used) {
            items.push_back(it);
            continue;
        }
        m_UnusedRevocationData.erase(std::remove_if(m_UnusedRevocationData.begin(), m_UnusedRevocationData.end(), [it](const UnusedRevocationData& data) {
            return (data.chainItem == it);
        }), m_UnusedRevocationData.end());
        delete it;
    }
    m_CertChainItems = items;
    //  The CRLs that would tell the status of the signers removed are not needed either
    removeExpectedCrls([this](const UapkiNS::CertValidator::ExpectedCrlItem& expected) {
        return std::none_of(m_CertChainItems.begin(), m_CertChainItems.end(), [&expected](const CertChainItem* it) {
            return (it->getValidationType() != Cert::ValidationType::NONE) && !it->isStatusDetermined() &&
                (ba_cmp(it->getSubject()->getAuthorityKeyId(), expected.getAuthorityKeyId()) == 0);
        });
    });
}

//  RevocationInfoChoices: CRLs and OCSP responses (RFC 5940: OCSPResponse; EN 319 122-1 4.8.2 also BasicOCSPResponse)
//  An OCSPResponse (successful) or a BasicOCSPResponse as BasicOCSPResponse; another value is not added
static bool add_basic_ocsp_response (
        const ByteArray* baOcspValue,
        VectorBA& ocspVals
)
{
    Ocsp::OcspHelper ocsp_helper;
    ByteArray* ba_basic = nullptr;
    if (
        (ocsp_helper.parseResponse(baOcspValue) == RET_OK) &&
        (ocsp_helper.getResponseStatus() == Ocsp::ResponseStatus::SUCCESSFUL)
    ) {
        ba_basic = ocsp_helper.getBasicOcspResponseEncoded(true);
    }
    else {
        Ocsp::OcspHelper ocsp_basic;
        if (ocsp_basic.parseBasicOcspResponse(baOcspValue) == RET_OK) {
            ba_basic = ba_copy_with_alloc(baOcspValue, 0, 0);
        }
    }
    if (ba_basic) {
        ocspVals.push_back(ba_basic);
    }
    return (ba_basic != nullptr);
}

static void revocation_info_choices (
        const VectorBA& revocationInfoChoices,
        VectorBA& crls,
        VectorBA& ocspVals
)
{
    for (const auto& it : revocationInfoChoices) {
        RevocationInfoChoice_t* revinfo_choice = (RevocationInfoChoice_t*)asn_decode_ba_with_alloc(
            get_RevocationInfoChoice_desc(), it);
        if (!revinfo_choice) continue;

        if (revinfo_choice->present == RevocationInfoChoice_PR_crl) {
            //  CertificateList is not tagged in RevocationInfoChoice
            ByteArray* ba_crl = ba_copy_with_alloc(it, 0, 0);
            if (ba_crl) {
                crls.push_back(ba_crl);
            }
        }
        else if (
            (revinfo_choice->present == RevocationInfoChoice_PR_other) &&
            OID_is_equal_oid(&revinfo_choice->choice.other.otherRevInfoFormat, OID_PKIX_RiOcspResponse)
        ) {
            const ANY_t& other_revinfo = revinfo_choice->choice.other.otherRevInfo;
            SmartBA sba_value;
            if (sba_value.set(ba_alloc_from_uint8(other_revinfo.buf, (size_t)other_revinfo.size))) {
                (void)add_basic_ocsp_response(sba_value.get(), ocspVals);
            }
        }
        asn_free(get_RevocationInfoChoice_desc(), revinfo_choice);
    }
}   //  revocation_info_choices

int VerifiedSignerInfo::tspValidationData (
        AttrTimeStamp& attrTS
)
{
    //  The validation data of a TSU in its time-stamp token (TS 101 733 6.3.3, 6.3.4): certificate-values and
    //  revocation-values of the unsigned attributes of the token and its SignedData.crls
    Pkcs7::SignedDataParser& sdata_parser = attrTS.tsTokenParser.getSignedDataParser();
    revocation_info_choices(sdata_parser.getCrls(), m_TsCrls, m_TsOcspVals);
    if (sdata_parser.getCountSignerInfos() == 0) return RET_OK;

    Pkcs7::SignedDataParser::SignerInfo signer_info;
    if (sdata_parser.parseSignerInfo(0, signer_info) != RET_OK) return RET_OK;
    for (const auto& it : signer_info.getUnsignedAttrs()) {
        if (it.type == string(OID_PKCS9_CERT_VALUES)) {
            VectorBA vba_certs;
            if (AttributeHelper::decodeCertValues(it.baValues, vba_certs) == RET_OK) {
                vector<Cert::CerStore::AddedCerItem> added_ceritems;
                (void)getCerStore()->addCerts(Cert::NOT_TRUSTED, Cert::NOT_PERMANENT, vba_certs, added_ceritems);
                for (const auto& it_added : added_ceritems) {
                    if (it_added.cerItem) {
                        m_ListAddedCerts.fromSignature.push_back(it_added.cerItem);
                    }
                }
            }
        }
        else if (it.type == string(OID_PKCS9_REVOCATION_VALUES)) {
            AttributeHelper::RevocationValuesParser revvals_parser;
            if (revvals_parser.parse(it.baValues) == RET_OK) {
                for (const auto& it_crl : revvals_parser.getCrlVals()) {
                    m_TsCrls.push_back(ba_copy_with_alloc(it_crl, 0, 0));
                }
                for (const auto& it_ocsp : revvals_parser.getOcspVals()) {
                    m_TsOcspVals.push_back(ba_copy_with_alloc(it_ocsp, 0, 0));
                }
            }
        }
    }
    return RET_OK;
}

int VerifiedSignerInfo::tspCertToStore() {
    //  The certificates of the time-stamp tokens are of the signature. An archive time-stamp token holds the validation
    //  material added after an earlier form of archive time-stamp (EN 319 122-1, 5.5.3)
    for (const auto* stamps : { &m_ContentTSs, &m_SignatureTSs, &m_ArchiveTSs }) {
        for (const auto& it_ts : *stamps) {
            if (!it_ts->isPresent()) continue;
            vector<Cert::CerStore::AddedCerItem> added_ceritems;
            int ret = getCerStore()->addCerts(
                Cert::NOT_TRUSTED,
                Cert::NOT_PERMANENT,
                it_ts->tsTokenParser.getSignedDataParser().getCerts(),
                added_ceritems
            );
            if (ret != RET_OK) return ret;
            for (const auto& it : added_ceritems) {
                if (it.cerItem) {
                    m_ListAddedCerts.fromSignature.push_back(it.cerItem);
                }
            }
            ret = tspValidationData(*it_ts);
            if (ret != RET_OK) return ret;
        }
    }
    return RET_OK;
}

void VerifiedSignerInfo::setNotProcessed (
        const uint64_t validateTime,
        const int errorCode
)
{
    m_LastError = errorCode;
    m_IsValidSignatures = (m_StatusSignature == SignatureVerifyStatus::VALID);
    m_IsValidDigests = (m_StatusMessageDigest == DigestVerifyStatus::VALID);
    if (m_BestSignatureTime == 0) {
        m_BestSignatureTime = validateTime;
    }
    if (
        ((errorCode == RET_VERIFY_FAILED) && (m_StatusSignature == SignatureVerifyStatus::INVALID)) ||
        (m_StatusMessageDigest == DigestVerifyStatus::INVALID)
    ) {
        m_ValidationStatus = ValidationStatus::TOTAL_FAILED;
    }
    else {
        m_NotProcessed = true;
        m_ValidationStatus = ValidationStatus::INDETERMINATE;
        const string s_warn = "THE SIGNATURE IS NOT PROCESSED COMPLETELY";
        if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
            m_ChainWarnings.push_back(s_warn);
        }
    }
}

}   //  end namespace Verify
}   //  end namespace Doc
}   //  end namespace UapkiNS

const UapkiNS::Doc::Verify::CryptoRule* UapkiNS::Doc::Verify::ValidationPolicy::findCryptoRule (
        const std::string& algorithm,
        const uint32_t bits,
        const bool isKey
) const
{
    const CryptoRule* rv = nullptr;
    for (const auto& it : cryptoRules) {
        if ((it.algorithm != algorithm) || ((it.keySizeBelow > 0) != isKey)) continue;
        if (isKey && (it.keySizeBelow != CryptoRule::ANY_KEY_SIZE) && ((bits == 0) || (bits >= it.keySizeBelow))) continue;
        if (!rv || (it.keySizeBelow < rv->keySizeBelow)) rv = &it;
    }
    return (rv && (rv->msEnd > 0)) ? rv : nullptr;
}

std::vector<UapkiNS::Doc::Verify::CryptoRule> UapkiNS::Doc::Verify::defaultCryptoRules (void)
{
    const auto ms = [](const char* date) -> uint64_t {
        uint64_t rv = 0;
        (void)TimeUtil::ftimeToMtime(string(date) + " 00:00:00", rv);
        return rv;
    };
    return {
        { "SHA1",       0,    ms("2012-08-01"), false },
        { "SHA224",     0,    ms("2029-01-01"), false },   //  TS 119 312, table 1: L[2028]
        { "SHA512-224", 0,    ms("2029-01-01"), false },   //  not in table 1: of the strength of SHA-224
        { "SHA3-224",   0,    ms("2029-01-01"), false },
        { "GOST34311",  0,    ms("2026-09-01"), true },
        { "RSA",        1024, ms("2010-08-01"), false },
        { "RSA",        1900, ms("2019-10-01"), false },
        { "RSA",        3000, ms("2029-01-01"), false },   //  TS 119 312, table 6: 2028-12-31
        { "EC",         224,  ms("2012-08-01"), false },
        { "EC",         256,  ms("2021-10-01"), false }
    };
}

namespace UapkiNS {
namespace Doc {
namespace Verify {

vector<string> VerifiedSignerInfo::getTimeStampOrderFailures (
        const bool isArchive
) const
{
    //  A time-stamp is later than the ones over the data it covers: the content time-stamp, the signature
    //  time-stamp, the archive time-stamps one after another. RFC 3161, 2.4.2: the order of two tokens is known
    //  when the difference of their times is greater than the sum of their accuracies; a token without the accuracy
    //  field is taken with the accuracy of INIT timeStampOrderTolerance (0 by default: as zero accuracy) - "the accuracy
    //  may be available through other means" (RFC 3161, 2.4.2), "unless stated differently by the signature validation
    //  constraints" (ETSI EN 319 102-1, 5.5.4 4) e)); two tokens of one TSA with the ordering field set are ordered
    //  by the times alone
    struct Stamp {
        const AttrTimeStamp* ts;
        const char* name;
    };
    static const char* ARCHIVE_TIME_STAMP = "ARCHIVE_TIME_STAMP";
    vector<Stamp> stamps;
    //  Of several content and signature time-stamps - the latest and the earliest one (getContentTS(), getSignatureTS());
    //  the signature time-stamps are not ordered among themselves
    if (getContentTS().isUsable()) stamps.push_back({ &getContentTS(), "CONTENT_TIME_STAMP" });
    if (getSignatureTS().isUsable()) stamps.push_back({ &getSignatureTS(), "SIGNATURE_TIME_STAMP" });
    for (const auto& it : m_ArchiveTSs) {
        if (it->isUsable()) stamps.push_back({ it.get(), ARCHIVE_TIME_STAMP });
    }

    vector<string> rv;
    for (size_t i = 0; i < stamps.size(); i++) {
        for (size_t j = i + 1; j < stamps.size(); j++) {
            //  A content time-stamp later than an archive one is not a matter of the archive time-stamps: the signature did not exist yet
            const bool is_of_archive = (stamps[j].name == ARCHIVE_TIME_STAMP) && (stamps[i].ts != &getContentTS());
            if (is_of_archive != isArchive) continue;
            //  The attributes of CMS have no order and the archive time-stamps are sorted by their times: the later of two is the
            //  one that covers the other. When their times are not in the order they were made in, two neighbours are not either
            const bool is_swapped = !m_Xades && (j == i + 1) && (stamps[i].name == stamps[j].name) && isCoveredBy(*stamps[j].ts, *stamps[i].ts);
            const AttrTimeStamp& first = *stamps[is_swapped ? j : i].ts;
            const AttrTimeStamp& second = *stamps[is_swapped ? i : j].ts;
            if ((first.msGenTime == 0) || (second.msGenTime == 0) || (second.msGenTime >= first.msGenTime)) continue;
            const bool ordered_by_tsa = (first.cerSigner != nullptr) && (first.cerSigner == second.cerSigner)
                && first.tsTokenParser.getOrdering() && second.tsTokenParser.getOrdering();
            const uint64_t us_diff = (first.msGenTime - second.msGenTime) * 1000;
            const auto accuracy_us = [this](const AttrTimeStamp& ts) -> uint64_t {
                return ts.tsTokenParser.accuracyIsPresent() ? ts.tsTokenParser.getAccuracyUs() : m_TimeStampOrderToleranceUs;
            };
            if (ordered_by_tsa || (us_diff > accuracy_us(first) + accuracy_us(second))) {
                const string s_failure = string(stamps[j].name) + ((stamps[i].name == stamps[j].name) ? "_BEFORE_PREVIOUS_" : "_BEFORE_") + stamps[i].name;
                if (std::find(rv.begin(), rv.end(), s_failure) == rv.end()) rv.push_back(s_failure);
            }
        }
    }
    return rv;
}

bool VerifiedSignerInfo::archiveTimeStampCovers (
        const AttrTimeStamp& archiveTS,
        const ByteArray* baData
) const
{
    if (!baData) return false;
    if (m_Xades) return m_Xades->hasDataBefore(baData, m_Xades->timeStamps[archiveTS.attrIndex]->node);

    if (archiveTS.isV2) {
        //  Only what is hashed (verifyArchiveTimeStampV2Digest)
        if (!m_SdataParser) return false;
        const uint8_t* buf = ba_get_buf_const(baData);
        const size_t len = ba_get_len(baData);
        const auto has_data = [buf, len](const vector<uint8_t>& raw) {
            return (std::search(raw.begin(), raw.end(), buf, buf + len) != raw.end());
        };
        const vector<vector<uint8_t>>& raw_attrs = m_SignerInfo.getRawUnsignedAttrs();
        bool rv = has_data(m_SdataParser->getRawCertsCrls()) || has_data(m_SignerInfo.getRawFields());
        for (size_t i = 0; !rv && (i < raw_attrs.size()) && (i < archiveTS.excludedAttrs.size()); i++) {
            rv = !archiveTS.excludedAttrs[i] && has_data(raw_attrs[i]);
        }
        return rv;
    }

    Pkcs7::AtsV3::IndexType index_type = Pkcs7::AtsV3::IndexType::EN_319_122;
    const ByteArray* ba_hashindex = archiveTS.getAtsHashIndex(index_type);
    if (!ba_hashindex) return false;
    if (!m_SdataCertsEncoded || !m_SdataCrlsEncoded) return false;
    bool is_covered = false;
    return (Pkcs7::AtsV3::indexCovers(
        index_type, ba_hashindex, *m_SdataCertsEncoded, *m_SdataCrlsEncoded, m_SignerInfo.getAsn1Data(), baData, m_IndexHashes, is_covered
    ) == RET_OK) && is_covered;
}

void VerifiedSignerInfo::validateSignFormat (
        const uint64_t validateTime
)
{
    CollectVerifyStatus collect_digests, collect_signatures;

    //  Check mandatory elements
    (void)collect_signatures.set(getStatusSignature());
    (void)collect_digests.set(getStatusMessageDigest());
    //  The best signature time starts at the validation time - the current one or the one given (ETSI EN 319 102-1,
    //  5.5.4 1)) - whatever the result of the cryptographic checks; only time-stamps make it earlier. The signingTime
    //  attribute is a claim of the signer, not a proof of time
    m_BestSignatureTime = validateTime;

    //  Check attribute EssCert
    if (getStatusEssCert() != DataVerifyStatus::NOT_PRESENT) {
        collect_digests.set(getStatusEssCert());
    }

    //  A time-stamp that is not valid - the token itself, or its TSA is not trusted - does not make the signature invalid:
    //  it is not used, as if absent, with a remark (ETSI EN 319 102-1, 5.5.4 3) a), b), 5.6.3.4 5) d): the token is
    //  removed from the set / the attribute is ignored)
    const auto check_unused = [this](const vector<shared_ptr<AttrTimeStamp>>& timeStamps, const string& name) {
        for (const auto& it : timeStamps) {
            if (it->isUsable()) continue;
            if (it->isCryptoValid()) {
                for (const auto& it_reason : it->reasons) {
                    addWarning(name + " IS NOT USED: " + it_reason);
                }
                continue;
            }
            //  Not proven invalid: the message imprint is not computed (an archive-time-stamp of TS 101 733 needs the
            //  external content itself, not its hash), or the certificate of the TSA is not found
            const bool is_invalid = it->parseFailed || (it->statusDigest == DigestVerifyStatus::INVALID) ||
                (it->statusSignature == SignatureVerifyStatus::INVALID) || (it->statusEssCert == DataVerifyStatus::INVALID);
            addWarning(name + (it->noHashIndex ? " HAS NO HASH INDEX AND IS NOT USED"
                : (is_invalid ? " IS NOT VALID AND IS NOT USED" : " IS NOT VERIFIED AND IS NOT USED")));
        }
    };
    //  A content time-stamp proves the time of the data, not of the signature
    check_unused(m_ContentTSs, "THE CONTENT TIME-STAMP");
    check_unused(m_SignatureTSs, "THE SIGNATURE TIME-STAMP");
    check_unused(m_ArchiveTSs, "AN ARCHIVE TIME-STAMP");

    //  The earliest time-stamp that covers the signature value proves the signature time (5.5.4 3) b), 5.6.2.3.4, 5.6.3.4 6)): a signature
    //  time-stamp may be added after an archive one
    //  complete-certificate-references: see validateStatusCerts() (unsigned validation material, not a signed hash)
    for (const AttrTimeStamp* it : { &getSignatureTS(), &select_time_stamp(m_ArchiveTSs, false) }) {
        if (it->isUsable()) {
            m_BestSignatureTime = std::min(m_BestSignatureTime, it->msGenTime);
        }
    }

    if (getArchiveTS().isPresent()) {
        //  Every archive time-stamp is invalid: the level of the signature is the one it has without them
        const bool any_not_invalid = std::any_of(m_ArchiveTSs.begin(), m_ArchiveTSs.end(), [](const shared_ptr<AttrTimeStamp>& it) {
            return it->isPresent() && (it->statusDigest != DigestVerifyStatus::INVALID) &&
                (it->statusSignature != SignatureVerifyStatus::INVALID) && (it->statusEssCert != DataVerifyStatus::INVALID);
        });
        if (!any_not_invalid) {
            if (m_SignatureFormat == SignatureFormat::CADES_B_LTA) {
                m_SignatureFormat = SignatureFormat::CADES_B_LT;
            }
            else if (m_SignatureFormat == SignatureFormat::CADES_A) {
                m_SignatureFormat = SignatureFormat::CADES_T;
                if (m_CadesXlInfo.isPresentCadesC()) {
                    m_SignatureFormat = SignatureFormat::CADES_C;
                }
                if (hasRevocationValues()) {
                    m_SignatureFormat = hasCadesXlAttributes() ? SignatureFormat::CADES_XL : SignatureFormat::CADES_B_LT;
                }
            }
        }
    }

    m_IsValidSignatures = collect_signatures.isValid();
    m_IsValidDigests = collect_digests.isValid();
    if (isCryptoFailed()) {
        m_ValidationStatus = ValidationStatus::TOTAL_FAILED;
    }
    else if (m_IsValidSignatures && m_IsValidDigests) {
        m_ValidationStatus = ValidationStatus::TOTAL_VALID;
    }
    else {
        //  What is not computed (an algorithm that is not supported) is not proven to be wrong (ETSI EN 319 102-1, 5.1.3)
        m_ValidationStatus = ValidationStatus::INDETERMINATE;
    }
}

//  A responder of an OCSP response that is not found is no matter by itself: the status it would tell is determined from
//  other data, or the certificate has no status. The time-stamp of a TSA that is not found is not used
bool VerifiedSignerInfo::isExpectedCertNeeded (void) const
{
    for (const auto& it : getExpectedCerts()) {
        if ((it->getCertEntity() != CertEntity::OCSP) && (it->getCertEntity() != CertEntity::TSP)) return true;
    }
    return false;
}

//  What the status of a certificate tells besides itself
void VerifiedSignerInfo::addStatusWarnings (
        const CertChainItem& chainItem
)
{
    const bool by_crl = (chainItem.getValidationType() == Cert::ValidationType::CRL);
    const bool by_ocsp = (chainItem.getValidationType() == Cert::ValidationType::OCSP);
    const ResultValidationByCrl& result_crl = chainItem.getResultValidationByCrl();
    const Ocsp::OcspHelper::SingleResponseInfo& single_resp = chainItem.getResultValidationByOcsp().singleResponseInfo;

    if (chainItem.getCertStatus() == UapkiNS::CertStatus::REVOKED) {
        const UapkiNS::CrlReason reason = by_crl ? result_crl.revokedCertItem.crlReason : single_resp.revocationReason;
        const uint64_t ms_revoked = by_crl ? result_crl.revokedCertItem.revocationDate : single_resp.msRevocationTime;
        if ((reason == UapkiNS::CrlReason::CERTIFICATE_HOLD) && (ms_revoked <= m_BestSignatureTime)) {
            addWarning("THE CERTIFICATE IS SUSPENDED (CERTIFICATE HOLD)");
        }
    }
    else if (by_ocsp && (chainItem.getCertStatus() == UapkiNS::CertStatus::UNKNOWN)) {
        addWarning("THE OCSP RESPONDER DOES NOT KNOW THE CERTIFICATE");
    }
    else if (by_ocsp && chainItem.getResultValidationByOcsp().signedBySubject) {
        addWarning(WARN_SIGNED_BY_SUBJECT);
    }

    if (by_crl && result_crl.isDeltaMissing) {
        addWarning("THE DELTA CRL IS NOT OBTAINED, THE STATUS IS BY THE FULL CRL");
    }
    if (by_crl && result_crl.isOtherKey) {
        addWarning("THE STATUS IS BY A CRL SIGNED WITH ANOTHER KEY OF THE CA");
    }
    if (isSignedAfterInvalidityDate(chainItem)) {
        addWarning("THE KEY OF THE SIGNER MAY BE COMPROMISED BEFORE THE SIGNING (INVALIDITY DATE)");
    }
}

bool VerifiedSignerInfo::isSignedAfterRevocation (
        const CertChainItem& chainItem
) const
{
    const uint64_t ms_revoked = chainItem.getRevocationTime();
    return (ms_revoked > 0) && getContentTS().isUsable() && (getContentTS().msGenTime > ms_revoked);
}

bool VerifiedSignerInfo::isSignedAfterExpiration (
        const CertChainItem& chainItem
) const
{
    return getContentTS().isUsable() && (getContentTS().msGenTime > chainItem.getSubject()->getNotAfter());
}

bool VerifiedSignerInfo::isSignedAfterInvalidityDate (
        const CertChainItem& chainItem
) const
{
    const auto& by_crl = chainItem.getResultValidationByCrl();
    return (chainItem.getCertEntity() == CertEntity::SIGNER) && (chainItem.getValidationType() == Cert::ValidationType::CRL) &&
        by_crl.hasRevokedLater && (by_crl.revokedLater.invalidityDate > 0) && (by_crl.revokedLater.invalidityDate <= m_BestSignatureTime);
}

void VerifiedSignerInfo::validateStatusCerts (
        const bool checkCriticalExtensions
)
{
    ValidationStatusHelper validation_status(m_ValidationStatus);

    if (validation_status.isUndefined() || validation_status.isTotalFailed()) return;

    //  RFC 3161, 2.3: also when the certificate of the TSA is a root and is trusted as such
    if (m_Owner && m_CerSigner && !(m_CerSigner->getCertExtKeyUsage().isTsp() && m_CerSigner->keyUsageAllowsSigning())) {
        validation_status.setIndeterminate();
        addWarning(UapkiNS::CertValidator::chainConstraintToStr(UapkiNS::CertValidator::ChainConstraint::TSP_KEY_PURPOSE));
    }
    //  RFC 5280, 4.2.1.12: the key of a TSA or of an OCSP responder signs no documents
    if (!m_Owner && m_CerSigner && !UapkiNS::CertValidator::checkSignerKeyPurpose(m_CerSigner, m_SignerInfo.getContentType())) {
        validation_status.setIndeterminate();
        addWarning(UapkiNS::CertValidator::chainConstraintToStr(UapkiNS::CertValidator::ChainConstraint::SIGNER_KEY_PURPOSE));
    }

    //  The order of the time-stamps is not kept (ETSI EN 319 102-1, 5.5.4, step 4 e: TIMESTAMP_ORDER_FAILURE)
    if (!getTimeStampOrderFailures(true).empty()) {
        addWarning("THE ORDER OF THE ARCHIVE TIME-STAMPS IS NOT KEPT");
    }
    if (!getTimeStampOrderFailures(false).empty()) {
        validation_status.setIndeterminate();
        const string s_warn = "THE ORDER OF THE TIME-STAMPS IS NOT KEPT";
        if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
            m_ChainWarnings.push_back(s_warn);
        }
    }

    findCompromisedKeys();

    //  Current value is TOTAL_VALID or INDETERMINATE
    for (const auto& it : m_CertChainItems) {
        switch (it->getVerifyStatus()) {
        case Cert::VerifyStatus::VALID: {
            //  The status of an OCSP responder (a CRL signer) is required (RFC 6960, 4.2.2.2.1): the certificate
            //  is a service of a trusted list or has id-pkix-ocsp-nocheck (no status is looked for), else its
            //  revocation data is in the signature, in the cache or online. Not determined - INDETERMINATE
            //  What a revoked responder says proves nothing: the status it tells is not determined, but the signature is
            //  not failed (ETSI EN 319 102-1, 5.2.6, step 4 e)
            if ((it->getCertEntity() == CertEntity::OCSP) || (it->getCertEntity() == CertEntity::CRL)) {
                const StatusSigner status_signer = checkStatusSigner(*it);
                if (status_signer != StatusSigner::TRUSTED) {
                    validation_status.setIndeterminate();
                    const string s_signer = (it->getCertEntity() == CertEntity::OCSP) ? "THE OCSP RESPONDER" : "THE CRL SIGNER";
                    addWarning((status_signer == StatusSigner::NOT_DETERMINED) ? "THE STATUS OF " + s_signer + " IS NOT DETERMINED"
                        : ((status_signer == StatusSigner::REVOKED) ? "THE CERTIFICATE OF " + s_signer + " IS REVOKED"
                        : "THE KEY OF " + s_signer + " MAY BE COMPROMISED"));
                }
            }
            else if (it->isRevokedFinally() && !isOfSignerPath(*it)) {
                //  A CA of the path of a signer of revocation data: checkStatusSigner()
                validation_status.setIndeterminate();
            }
            else {
                validation_status.setByCertChainItem(*it, m_BestSignatureTime);
                addStatusWarnings(*it);
                if ((it->getCertEntity() == CertEntity::SIGNER) && (isSignedAfterRevocation(*it) || isSignedAfterExpiration(*it))) {
                    validation_status.setTotalFailed();
                    addWarning(isSignedAfterRevocation(*it) ? "THE SIGNATURE WAS MADE AFTER THE REVOCATION OF THE CERTIFICATE (CONTENT TIME-STAMP)"
                        : "THE SIGNATURE WAS MADE AFTER THE EXPIRATION OF THE CERTIFICATE (CONTENT TIME-STAMP)");
                }
            }
            //  Who has the key of a CA can issue a certificate to anyone: only a signature proven to be older than the compromise stands
            if (isOfSignerPath(*it) && it->isKeyCompromisedAt(m_BestSignatureTime)) {
                addWarning("ANOTHER CERTIFICATE OF THE KEY OF A CA IS REVOKED: THE KEY IS COMPROMISED");
                if (!it->isTrusted()) {
                    validation_status.setIndeterminate();
                }
            }
            //  The time-stamps of a TSA whose key is compromised, or whose certificate is revoked with no reason
            //  given, are not trusted whenever they were made
            if (isOfTsa(*it) && !isTsaKeyTrusted(*it)) {
                validation_status.setIndeterminate();
                const string s_owner = (it->getCertEntity() == CertEntity::TSP) ? "TSA" : "CA OF THE TSA";
                addWarning((UapkiNS::CertValidator::tsaKeyTrust(*it) == UapkiNS::CertValidator::TsaKeyTrust::COMPROMISED)
                    ? "THE KEY OF THE " + s_owner + " IS COMPROMISED" : "THE " + s_owner + " CERTIFICATE IS REVOKED WITH NO REASON GIVEN");
            }
            if (
                ((it->getValidationType() == Cert::ValidationType::CRL) && it->getResultValidationByCrl().issuedAfterExpiration) ||
                ((it->getValidationType() == Cert::ValidationType::OCSP) && it->getResultValidationByOcsp().issuedAfterExpiration)
            ) {
                const string s_warn = WARN_ISSUED_AFTER_EXPIRATION;
                if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
                    m_ChainWarnings.push_back(s_warn);
                }
            }
            //  The OCSP responder is not certified by the key of the CA: it is taken as a service of a trusted list
            //  of the same TSP (RFC 6960, 4.2.2.2, 1) - the result stands, the warning tells how
            if ((it->getValidationType() == Cert::ValidationType::OCSP) && it->getResultValidationByOcsp().responderByTrustList) {
                const string s_warn = "THE OCSP RESPONDER IS AUTHORIZED BY A TRUSTED LIST, NOT BY THE KEY OF THE CA";
                if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
                    m_ChainWarnings.push_back(s_warn);
                }
            }
            //  The response is signed right, but by a responder not authorized for the CA (RFC 6960, 4.2.2.2): for
            //  example certified by another key of the CA, with no trusted list or INIT trustListOcspResponders=false
            if ((it->getValidationType() == Cert::ValidationType::OCSP) && it->getResultValidationByOcsp().responderNotAuthorized) {
                const string s_warn = "THE OCSP RESPONDER IS NOT AUTHORIZED FOR THE CA OF THE CERTIFICATE";
                if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
                    m_ChainWarnings.push_back(s_warn);
                }
            }
            //  A chain proves nothing unless it ends in a trusted root
            if ((it->getCertEntity() == CertEntity::ROOT) && !it->isTrusted()) {
                validation_status.setIndeterminate();
                const string s_warn = "THE ROOT CERTIFICATE IS NOT TRUSTED";
                if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
                    m_ChainWarnings.push_back(s_warn);
                }
            }
            //  Constraints of the chain (as ETSI EN 319 102-1 CHAIN_CONSTRAINTS_FAILURE / SIG_CONSTRAINTS_FAILURE)
            const UapkiNS::CertValidator::ChainConstraint constraint = UapkiNS::CertValidator::checkChainConstraints(*it, m_CertChainItems, checkCriticalExtensions);
            if (constraint != UapkiNS::CertValidator::ChainConstraint::NONE) {
                validation_status.setIndeterminate();
                const string s_warn = UapkiNS::CertValidator::chainConstraintToStr(constraint);
                if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
                    m_ChainWarnings.push_back(s_warn);
                }
            }
            break;
        }
        case Cert::VerifyStatus::UNDEFINED:
            //  Not verified: the issuer is missing (expected certificate)
        case Cert::VerifyStatus::INDETERMINATE:
        case Cert::VerifyStatus::VALID_WITHOUT_KEYUSAGE:
            validation_status.setIndeterminate();
            DEBUG_OUTCON(printf("VerifiedSignerInfo::validateStatusCerts() set INDETERMINATE for cert (CommonName: '%s')", it->getCommonName().c_str()));
            break;
        default:
            //  Other cases (VerifyStatus::INVALID and VerifyStatus::FAILED)
            validation_status.setTotalFailed();
            break;
        }

        if (it->isExpired()) {
            //  Outside the validity period at the best signature time (ETSI EN 319 102-1, 5.3.4, 5.5.4). The signing
            //  certificate before notBefore - FAILED (NOT_YET_VALID). After notAfter the signature may have been made in time: that it
            //  was not is proven only by a valid content time-stamp later than notAfter of the signing certificate
            //  (FAILED, EXPIRED); otherwise INDETERMINATE (OUT_OF_BOUNDS_NO_POE), as EU DSS
            const Cert::CerItem* cer_subject = it->getSubject();
            const bool is_notyetvalid = (it->getCertEntity() == CertEntity::SIGNER) &&
                (m_BestSignatureTime > 0) && (cer_subject->getNotBefore() > m_BestSignatureTime);
            const bool is_signedafter = (it->getCertEntity() == CertEntity::SIGNER) &&
                getContentTS().isUsable() &&
                (getContentTS().msGenTime > cer_subject->getNotAfter());
            if (is_notyetvalid || is_signedafter) {
                validation_status.setTotalFailed();
            }
            else {
                validation_status.setIndeterminate();
                const string s_warn = (it->getCertEntity() == CertEntity::SIGNER)
                    ? "THE CERTIFICATE OF THE SIGNER IS EXPIRED, THE SIGNING BEFORE ITS EXPIRATION IS NOT PROVEN"
                    : (((m_BestSignatureTime > 0) && (cer_subject->getNotBefore() > m_BestSignatureTime))
                        ? "A CERTIFICATE OF THE CHAIN IS NOT YET VALID" : "A CERTIFICATE OF THE CHAIN IS EXPIRED");
                if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
                    m_ChainWarnings.push_back(s_warn);
                }
            }
        }
        if (validation_status.isTotalFailed()) {
            DEBUG_OUTCON(printf("VerifiedSignerInfo::validateStatusCerts() set TOTAL_FAILED for cert (CommonName: '%s')", it->getCommonName().c_str()));
            return;
        }
    }

    //  The references are unsigned validation material: they do not match - the material is not usable,
    //  the signature is not proven invalid (ETSI EN 319 102-1, 5.1.3: INDETERMINATE, not TOTAL-FAILED)
    if (m_CadesXlInfo.statusRevocationRefs == DigestVerifyStatus::INVALID) {
        validation_status.setIndeterminate();
        const string s_warn = "THE REVOCATION REFERENCES DO NOT MATCH THE REVOCATION DATA";
        if (std::find(m_ChainWarnings.begin(), m_ChainWarnings.end(), s_warn) == m_ChainWarnings.end()) {
            m_ChainWarnings.push_back(s_warn);
        }
    }
    if (m_CadesXlInfo.isPresentCertRefs && (m_CadesXlInfo.statusCertRefs != DigestVerifyStatus::VALID)) {
        const bool is_invalid = (m_CadesXlInfo.statusCertRefs == DigestVerifyStatus::INVALID);
        if (is_invalid) validation_status.setIndeterminate();
        addWarning(is_invalid ? "THE CERTIFICATE REFERENCES DO NOT MATCH THE CERTIFICATES" : "SOME OF THE CERTIFICATE REFERENCES ARE NOT VERIFIED");
    }

    for (const auto& it : m_UnusedRevocationData) {
        if (it.chainItem->isStatusDetermined()) continue;
        if (!it.warning.empty()) {
            addWarning(it.warning);
        }
        if (it.error != RET_OK) {
            m_LastError = it.error;
        }
    }

    addIssuerWarnings();

    if (isExpectedCertNeeded() || !getExpectedCrls().empty()) {
        validation_status.setIndeterminate();
        DEBUG_OUTCON(printf("VerifiedSignerInfo::validateStatusCerts() set INDETERMINATE because expected certs/CRLs"));
    }
}

void VerifiedSignerInfo::findCompromisedKeys (void)
{
    for (auto& it : m_CertChainItems) {
        if ((it->getCertEntity() != CertEntity::INTERMEDIATE) && (it->getCertEntity() != CertEntity::CA)) continue;

        const Cert::CerItem* cer_ca = it->getSubject();
        vector<Cert::CerItem*> same_key;
        getCerStore()->getCertsIf([cer_ca](const Cert::CerItem& cer) {
            return (&cer != cer_ca) && (ba_cmp(cer.getSpki(), cer_ca->getSpki()) == 0);
        }, same_key);

        for (const auto& it_cert : same_key) {
            //  Anybody can issue a certificate with the key of a CA and a CRL about it: only a certificate that has a path
            //  to a trust anchor tells of the key (RFC 5280, 6.3.3 f)
            if (!UapkiNS::CertValidator::hasTrustAnchor(*getCerStore(), it_cert)) continue;

            const size_t cnt_expectedcrls = getExpectedCrls().size();
            ResultValidationByCrl by_crl;
            const int ret = validateByCrl(it_cert, m_BestSignatureTime, false, by_crl, nullptr, true);
            truncateExpectedCrls(cnt_expectedcrls);
            if (ret != RET_OK) continue;

            const Crl::RevokedCertItem& entry = by_crl.hasRevokedLater ? by_crl.revokedLater : by_crl.revokedCertItem;
            const bool is_revoked = by_crl.hasRevokedLater || (by_crl.certStatus == UapkiNS::CertStatus::REVOKED);
            const bool is_compromise = (entry.crlReason == UapkiNS::CrlReason::KEY_COMPROMISE) || (entry.crlReason == UapkiNS::CrlReason::CA_COMPROMISE);
            if (is_revoked && is_compromise && ((it->getKeyCompromiseTime() == 0) || (entry.revocationDate < it->getKeyCompromiseTime()))) {
                it->setKeyCompromiseTime(entry.revocationDate);
            }
        }
    }
}

//  What a CA of the path of the signer is known to be: remarks, the status does not change
void VerifiedSignerInfo::addIssuerWarnings (void)
{
    if (m_CertChainItems.empty()) return;

    for (const auto& it : issuersOf(*m_CertChainItems.front())) {
        const Cert::CerItem* cer_issuer = it->getSubject();
        vector<Cert::CerItem*> same_key;
        getCerStore()->getCertsIf([cer_issuer](const Cert::CerItem& cer) {
            return (&cer != cer_issuer) && (ba_cmp(cer.getSpki(), cer_issuer->getSpki()) == 0);
        }, same_key);

        //  5.2.6.4, step 4: the issuance date of the revocation data is within the validity period of its issuer. A trust anchor is only a name and a key
        //  Another certificate of the key counts if it has a path to a trust anchor: anybody can issue one with the key of a CA
        const auto is_valid_at = [this, &same_key, cer_issuer](const uint64_t msTime) {
            return cer_issuer->isTrustedAt(msTime) || (cer_issuer->checkValidity(msTime) == RET_OK) ||
                std::any_of(same_key.begin(), same_key.end(), [this, msTime](const Cert::CerItem* cer) {
                    return (cer->checkValidity(msTime) == RET_OK) && UapkiNS::CertValidator::hasTrustAnchor(*getCerStore(), cer);
                });
        };
        if (std::any_of(m_CertChainItems.begin(), m_CertChainItems.end(), [&](const CertChainItem* item) {
            if (!item->isStatusBy(cer_issuer)) return false;
            const bool by_ocsp = (item->getValidationType() == Cert::ValidationType::OCSP);
            return !is_valid_at(by_ocsp ? item->getResultValidationByOcsp().singleResponseInfo.msThisUpdate : item->getResultValidationByCrl().crlItem->getThisUpdate());
        })) {
            addWarning("THE REVOCATION DATA IS ISSUED AFTER THE EXPIRATION OF THE CERTIFICATE OF ITS ISSUER");
        }
    }
}

void VerifiedSignerInfo::validateValidityTimeCerts (
        const uint64_t validateTime
)
{
    for (auto& it : m_CertChainItems) {
        const uint64_t status_time = getTimeOfStatusData(it->getCertEntity(), it->getSubject());
        (void)it->checkValidityTime((status_time > 0) ? status_time : validateTime);
    }
}

int VerifiedSignerInfo::verifyArchiveTimeStamp (
        const Pkcs7::SignedDataParser& sdataParser,
        const ContentHasher& contentHasher
)
{
    m_SdataCertsEncoded = &sdataParser.getCerts();
    m_SdataCrlsEncoded = &sdataParser.getCrls();
    m_SdataParser = &sdataParser;

    for (const auto& it : m_ArchiveTSs) {
        if (!it->isPresent()) continue;
        const int ret = verifyOneArchiveTimeStamp(*it, sdataParser.getCerts(), sdataParser.getCrls(), contentHasher);
        if (ret != RET_OK) return ret;
    }
    return RET_OK;
}

//  archive-time-stamp (TS 101 733, 6.4.1): the message imprint is a hash of the concatenation of encapContentInfo,
//  the external content if eContent is omitted, the certificates and crls elements of the SignedData, and all the
//  data elements of the SignerInfo with the unsigned attributes, except this and later archive time-stamps - as
//  they are stored, "including the Type and Length encoding" (NOTE 4). The unsigned attributes are taken both
//  ways the implementations made it: with the tag and length of unsignedAttrs, and without them
void VerifiedSignerInfo::verifyArchiveTimeStampV2Digest (
        AttrTimeStamp& archiveTS,
        const ContentHasher& contentHasher
)
{
    const HashAlg hash_alg = hash_from_oid(archiveTS.hashAlgo.c_str());
    const vector<vector<uint8_t>>& raw_attrs = m_SignerInfo.getRawUnsignedAttrs();
    const vector<uint8_t>& raw_eci = m_SdataParser->getRawEncapContentInfo();
    const bool is_external = !m_SdataParser->rawContentIsPresent();

    //  Not computable: the octets of the signature are not obtained, the hash is unknown, or the external
    //  content is given by its hash only
    archiveTS.statusDigest = DigestVerifyStatus::FAILED;
    if (
        (hash_alg == HASH_ALG_UNDEFINED) || raw_eci.empty() || m_SignerInfo.getRawFields().empty() ||
        (archiveTS.attrIndex >= raw_attrs.size()) ||
        (is_external && (m_IsDigest || !contentHasher.isPresent()))
    ) return;

    //  The unsigned attributes without this archive time-stamp and the later ones
    vector<bool> is_excluded(raw_attrs.size(), false);
    is_excluded[archiveTS.attrIndex] = true;
    const auto exclude_later = [&](const AttrTimeStamp& other) {
        if ((&other == &archiveTS) || (other.attrIndex >= raw_attrs.size())) return;
        if (
            (other.msGenTime > archiveTS.msGenTime) ||
            ((other.msGenTime == archiveTS.msGenTime) && (other.attrIndex > archiveTS.attrIndex))
        ) {
            is_excluded[other.attrIndex] = true;
        }
    };
    for (const auto& it : m_ArchiveTSs) {
        exclude_later(*it);
    }

    archiveTS.excludedAttrs = is_excluded;

    vector<uint8_t> attrs;
    for (size_t i = 0; i < raw_attrs.size(); i++) {
        if (!is_excluded[i]) {
            attrs.insert(attrs.end(), raw_attrs[i].begin(), raw_attrs[i].end());
        }
    }

    vector<uint8_t> head = m_SdataParser->getRawCertsCrls();
    head.insert(head.end(), m_SignerInfo.getRawFields().begin(), m_SignerInfo.getRawFields().end());

    archiveTS.statusDigest = DigestVerifyStatus::INVALID;
    for (size_t variant = 0; variant < 2; variant++) {
        vector<uint8_t> suffix = head;
        const vector<uint8_t> tail = (variant == 0) ? Der::wrap(0xA1, attrs) : attrs;
        suffix.insert(suffix.end(), tail.begin(), tail.end());

        SmartBA sba_hash;
        int ret = RET_OK;
        if (is_external) {
            ret = contentHasher.digestWithAffixes(hash_alg, raw_eci, suffix, &sba_hash);
        }
        else {
            SmartBA sba_data;
            vector<uint8_t> data = raw_eci;
            data.insert(data.end(), suffix.begin(), suffix.end());
            ret = sba_data.set(ba_alloc_from_uint8(data.data(), data.size())) ? ::hash(hash_alg, sba_data.get(), &sba_hash) : RET_UAPKI_GENERAL_ERROR;
        }
        if (ret != RET_OK) {
            archiveTS.statusDigest = DigestVerifyStatus::FAILED;
            return;
        }
        if (ba_cmp(archiveTS.hashedMessage.get(), sba_hash.get()) == 0) {
            archiveTS.statusDigest = DigestVerifyStatus::VALID;
            return;
        }
    }
}

int VerifiedSignerInfo::verifyOneArchiveTimeStamp (
        AttrTimeStamp& archiveTS,
        const VectorBA& certsEncoded,
        const VectorBA& crls,
        const ContentHasher& contentHasher
)
{
    //  genTime and messageImprint of the token count only if TSTInfo is the one the TSA signed
    archiveTS.error = archiveTS.verifyTstInfo();
    if (archiveTS.error != RET_OK) return verifyAttrTimestamp(archiveTS);

    if (archiveTS.isV2) {
        verifyArchiveTimeStampV2Digest(archiveTS, contentHasher);
        if (archiveTS.statusDigest == DigestVerifyStatus::INVALID) {
            archiveTS.error = RET_UAPKI_INVALID_DIGEST;
        }
        return verifyAttrTimestamp(archiveTS);
    }

    //  archive-time-stamp-v3 with its hash index (EN 319 122-1: ats-hash-index-v3; TS 101 733: ats-hash-index):
    //  first the index - every hash it has refers to a value of the signature, then the message imprint by
    //  this index (EN 319 122-1 5.5.2, 5.5.3; TS 101 733 6.4.2, 6.4.3)
    Pkcs7::AtsV3::IndexType index_type = Pkcs7::AtsV3::IndexType::EN_319_122;
    const ByteArray* ba_hashindex = archiveTS.getAtsHashIndex(index_type);
    if (!ba_hashindex) {
        //  No hash index in the token: the archive-time-stamp-v3 "shall include as an unsigned attribute a single
        //  ats-hash-index(-v3)" and is validated by it (EN 319 122-1 5.5.2, 5.5.3; TS 101 733 6.4.3) - without the
        //  index it cannot be validated and is not used
        archiveTS.noHashIndex = true;
        archiveTS.statusDigest = DigestVerifyStatus::INVALID;
        return verifyAttrTimestamp(archiveTS);
    }

    //  The hash of the signed data by the hash algorithm of the time-stamp (EN 319 122-1, 5.5.3, step 2): the message-digest
    //  attribute if it is the digest algorithm of the signature, else it is computed. Not computable when the content is
    //  given by its hash or is not given: the time-stamp is not proven invalid
    bool is_validindex = false;
    SmartBA sba_hash, sba_hashcontent;
    const HashAlg hash_alg = hash_from_oid(archiveTS.hashAlgo.c_str());
    const ByteArray* ba_hashcontent = nullptr;
    if (hash_alg != HASH_ALG_UNDEFINED) {
        if (archiveTS.hashAlgo == m_SignerInfo.getDigestAlgorithm().algorithm) {
            ba_hashcontent = m_SignerInfo.getMessageDigest();
        }
        else if (m_IsDigest && (hash_alg == m_GivenDigestAlgo)) {
            ba_hashcontent = contentHasher.getContentBytes();
        }
        else if (
            !m_IsDigest && contentHasher.isPresent() &&
            (contentHasher.digestWithAffixes(hash_alg, vector<uint8_t>(), vector<uint8_t>(), &sba_hashcontent) == RET_OK)
        ) {
            ba_hashcontent = sba_hashcontent.get();
        }
    }

    if (!ba_hashcontent) {
        archiveTS.statusDigest = DigestVerifyStatus::INDETERMINATE;
    }
    else if (
        (Pkcs7::AtsV3::checkHashIndex(index_type, ba_hashindex, certsEncoded, crls, m_SignerInfo.getAsn1Data(), m_IndexHashes, is_validindex) == RET_OK) &&
        is_validindex &&
        (Pkcs7::AtsV3::calcMessageImprint(
            hash_alg,
            m_SignerInfo.getContentType(),
            ba_hashcontent,
            m_SignerInfo.getAsn1Data(),
            ba_hashindex,
            &sba_hash,
            &m_SignerInfo.getRawContentType(),
            &m_SignerInfo.getRawFields()
        ) == RET_OK) &&
        (ba_cmp(archiveTS.hashedMessage.get(), sba_hash.get()) == 0)
    ) {
        archiveTS.statusDigest = DigestVerifyStatus::VALID;
        //  ats-hash-index-v3 "shall" have the hash algorithm of the message imprint (EN 319 122-1, 5.5.2): another
        //  one does not make the index invalid, it is told
        if (
            (index_type == Pkcs7::AtsV3::IndexType::EN_319_122) &&
            (hash_from_oid(Pkcs7::AtsV3::hashAlgoOfIndex(index_type, ba_hashindex).c_str()) != hash_alg)
        ) {
            addWarning("THE HASH ALGORITHM OF THE HASH INDEX OF AN ARCHIVE TIME-STAMP DIFFERS FROM THE ONE OF ITS MESSAGE IMPRINT");
        }
    }
    else {
        archiveTS.statusDigest = DigestVerifyStatus::INVALID;
        archiveTS.error = RET_UAPKI_INVALID_DIGEST;
    }
    return verifyAttrTimestamp(archiveTS);
}

int VerifiedSignerInfo::verifyCertificateRefs (void)
{
    if (!m_CadesXlInfo.isPresentCertRefs) return RET_OK;

    return m_CadesXlInfo.verifyCertRefs(getCerStore());
}

int VerifiedSignerInfo::verifyContentTimeStamp (
        ContentHasher& contentHasher
)
{
    for (const auto& it : m_ContentTSs) {
        if (!it->isPresent()) continue;
        const HashAlg given_algo = (m_GivenDigestAlgo != HASH_ALG_UNDEFINED) ? m_GivenDigestAlgo : digest_hash_alg(m_SignerInfo.getDigestAlgorithm());
        if (m_IsDigest && (hash_from_oid(it->hashAlgo.c_str()) != given_algo)) {
            //  The content is given by its hash of another algorithm: the message imprint is not proven to be wrong
            it->error = it->verifyTstInfo();
            if (it->error == RET_OK) it->statusDigest = DigestVerifyStatus::INDETERMINATE;
        }
        else {
            it->error = it->verifyDigest(contentHasher, m_IsDigest);
        }
        const int ret = verifyAttrTimestamp(*it);
        if (ret != RET_OK) return ret;
    }
    return RET_OK;
}

int VerifiedSignerInfo::verifyMessageDigest (
        ContentHasher& contentHasher,
        const bool isOtherData,
        const bool isNotCompared
)
{
    if (!contentHasher.isPresent()) {
        m_LastError = RET_UAPKI_CONTENT_NOT_PRESENT;
        m_StatusMessageDigest = DigestVerifyStatus::INDETERMINATE;
        return RET_OK;
    }

    if (!m_IsDigest) {
        const HashAlg hash_alg = digest_hash_alg(m_SignerInfo.getDigestAlgorithm());
        if (hash_alg == HASH_ALG_UNDEFINED) {
            m_LastError = RET_UAPKI_UNSUPPORTED_ALG;
            m_StatusMessageDigest = DigestVerifyStatus::FAILED;
            return RET_OK;
        }

        const int ret = contentHasher.digest(hash_alg);
        if (ret != RET_OK) {
            m_StatusMessageDigest = DigestVerifyStatus::FAILED;
            return ret;
        }

        m_StatusMessageDigest = (ba_cmp(m_SignerInfo.getMessageDigest(), contentHasher.getHashValue()) == 0)
            ? DigestVerifyStatus::VALID : DigestVerifyStatus::INVALID;
        if (isOtherData) {
            m_StatusMessageDigest = DigestVerifyStatus::INVALID;
        }
        else if (isNotCompared && (m_StatusMessageDigest == DigestVerifyStatus::VALID)) {
            m_LastError = RET_UAPKI_CONTENT_NOT_PRESENT;
            m_StatusMessageDigest = DigestVerifyStatus::INDETERMINATE;
            addWarning("THE GIVEN DIGEST IS OF ANOTHER ALGORITHM THAN THE SIGNATURE");
        }
    }
    else {
        const HashAlg digest_algo = digest_hash_alg(m_SignerInfo.getDigestAlgorithm());
        const bool is_same_algo = (m_GivenDigestAlgo != HASH_ALG_UNDEFINED) ? (m_GivenDigestAlgo == digest_algo)
            : (ba_get_len(m_SignerInfo.getMessageDigest()) == ba_get_len(contentHasher.getContentBytes()));
        if (!is_same_algo) {
            //  The data is given by its hash of another algorithm: it cannot be compared, the data is not proven to be wrong
            m_LastError = RET_UAPKI_CONTENT_NOT_PRESENT;
            m_StatusMessageDigest = DigestVerifyStatus::INDETERMINATE;
            addWarning("THE GIVEN DIGEST IS OF ANOTHER ALGORITHM THAN THE SIGNATURE");
            return RET_OK;
        }
        m_StatusMessageDigest = (ba_cmp(m_SignerInfo.getMessageDigest(), contentHasher.getContentBytes()) == 0)
            ? DigestVerifyStatus::VALID : DigestVerifyStatus::INVALID;
    }

    return RET_OK;
}

int VerifiedSignerInfo::verifySignatureTimeStamp (void)
{
    for (const auto& it : m_SignatureTSs) {
        if (!it->isPresent()) continue;
        ContentHasher content_hasher;
        (void)content_hasher.setContent(m_SignerInfo.getSignature(), false);
        it->error = it->verifyDigest(content_hasher);
        const int ret = verifyAttrTimestamp(*it);
        if (ret != RET_OK) return ret;
    }
    return RET_OK;
}

static bool is_named_by (
        Cert::CerItem* cerItem,
        const EssCertId& essCertId
)
{
    const EssCertId* cer_esscertid = nullptr;
    return (cerItem->generateEssCertId(essCertId.hashAlgorithm, &cer_esscertid) == RET_OK) &&
        (ba_cmp(essCertId.baHashValue, cer_esscertid->baHashValue) == 0);
}

static int verify_signer_info (
        const Pkcs7::SignedDataParser::SignerInfo& signerInfo,
        const Cert::CerItem& cerSigner
)
{
    return UapkiNS::Verify::verifySignature(
        signerInfo.getSignatureAlgorithm().algorithm.c_str(),
        signerInfo.getSignedAttrsEncoded(),
        false,
        cerSigner.getSpki(),
        signerInfo.getSignature(),
        signerInfo.getDigestAlgorithm().algorithm.c_str(),
        signerInfo.getSignatureAlgorithm().baParameters
    );
}

//  The same algorithm: the parameters absent and NULL are one (RFC 6211, 3)
static bool same_algorithm (
        const AlgorithmIdentifier& algorithm1,
        const AlgorithmIdentifier& algorithm2
)
{
    const auto params = [](const AlgorithmIdentifier& algorithm) {
        const uint8_t* buf = ba_get_buf_const(algorithm.baParameters);
        const vector<uint8_t> rv(buf, buf + ba_get_len(algorithm.baParameters));
        return (rv == vector<uint8_t>({ 0x05, 0x00 })) ? vector<uint8_t>() : rv;
    };
    return (algorithm1.algorithm == algorithm2.algorithm) && (params(algorithm1) == params(algorithm2));
}

//  The certificate of a signer. SignerIdentifier may fit several certificates: issued again for the same key, or made by somebody
//  else with the same issuer and serial number. It is the one the signing certificate attribute names, and no other one (ETSI
//  EN 319 102-1, 5.2.3.4); without the attribute - the one whose key verifies the signature: first the certificates of the signature,
//  the newest of them first. nullptr - it is not known
static Cert::CerItem* select_signer (
        Cert::CerStore& cerStore,
        const Pkcs7::SignedDataParser::SignerInfo& signerInfo,
        const vector<EssCertId>& essCerts,
        const vector<Cert::CerItem*>& signatureCerts
)
{
    vector<Cert::CerItem*> cer_items;
    cerStore.getCertsBySID(signerInfo.getSidEncoded(), cer_items);
    if (!essCerts.empty()) {
        const auto named = std::find_if(cer_items.begin(), cer_items.end(), [&essCerts](Cert::CerItem* it) { return is_named_by(it, essCerts[0]); });
        return (named != cer_items.end()) ? *named : nullptr;
    }
    if (cer_items.empty()) return nullptr;
    if (cer_items.size() == 1) return cer_items[0];

    const auto is_in_signature = [&signatureCerts](const Cert::CerItem* cerItem) {
        return (std::find(signatureCerts.begin(), signatureCerts.end(), cerItem) != signatureCerts.end());
    };
    std::stable_sort(cer_items.begin(), cer_items.end(), [&is_in_signature](const Cert::CerItem* a, const Cert::CerItem* b) {
        const bool a_in = is_in_signature(a), b_in = is_in_signature(b);
        return (a_in != b_in) ? a_in : (a->getNotBefore() > b->getNotBefore());
    });
    for (const auto& it : cer_items) {
        if (verify_signer_info(signerInfo, *it) == RET_OK) return it;
    }
    return cer_items[0];
}

int VerifiedSignerInfo::verifySignedAttribute (
        const vector<Cert::CerItem*>& signatureCerts,
        const string& contentType
)
{
    int ret = RET_OK;

    //  CAdES is the signature with the signing certificate attribute, the SID may be of any type
    switch (m_SignerInfo.getSidType()) {
    case Pkcs7::SignerIdentifierType::ISSUER_AND_SN:
    case Pkcs7::SignerIdentifierType::SUBJECT_KEYID:
        m_SignatureFormat = (m_StatusEssCert == DataVerifyStatus::INDETERMINATE)
            ? SignatureFormat::CADES_BES : SignatureFormat::CMS_SID_KEYID;
        break;
    default:
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }

    //  Get signer certificate
    m_CerSigner = select_signer(*getCerStore(), m_SignerInfo, m_EssCerts, signatureCerts);
    if (!m_CerSigner && !m_CadesXlInfo.certValues.empty()) {
        //  The certificate-values attribute holds the signing certificate that is not in SignedData.certificates
        //  (ETSI EN 319 122-1, A.1.1.2)
        vector<Cert::CerStore::AddedCerItem> added_ceritems;
        if (getCerStore()->addCerts(Cert::NOT_TRUSTED, Cert::NOT_PERMANENT, m_CadesXlInfo.certValues, added_ceritems) == RET_OK) {
            m_CerSigner = select_signer(*getCerStore(), m_SignerInfo, m_EssCerts, signatureCerts);
        }
    }
    ret = m_CerSigner ? RET_OK : RET_UAPKI_CERT_NOT_FOUND;

    //  Verify signed attributes
    if (ret == RET_OK) {
        ret = verify_signer_info(m_SignerInfo, *m_CerSigner);
        //  The type of the content and the algorithms are not signed themselves: they must be the ones of the signed attributes
        //  (RFC 5652, 5.6; RFC 6211, 3.1)
        if ((ret == RET_OK) && ((m_SignerInfo.getContentType() != contentType) || !m_IsAlgorithmsProtected)) {
            ret = RET_VERIFY_FAILED;
        }
    }
    switch (ret) {
    case RET_OK:
        m_StatusSignature = SignatureVerifyStatus::VALID;
        break;
    case RET_VERIFY_FAILED:
        m_StatusSignature = SignatureVerifyStatus::INVALID;
        break;
    case RET_UAPKI_CERT_NOT_FOUND:
        m_LastError = RET_UAPKI_CERT_NOT_FOUND;
        m_StatusSignature = SignatureVerifyStatus::INDETERMINATE;
        DO(addExpectedCertBySID(CertEntity::SIGNER, m_SignerInfo.getSidEncoded()));
        break;
    default:
        m_StatusSignature = SignatureVerifyStatus::FAILED;
    }

cleanup:
    return ret;
}

//  A signature without the signing certificate attribute may be of any certificate of the key: of the ones valid at the signature time
//  the newest, else the one chosen by verifySignedAttribute()
void VerifiedSignerInfo::selectSignerByTime (void)
{
    if (
        !m_CerSigner || !m_EssCerts.empty() || m_Xades || (m_StatusSignature != SignatureVerifyStatus::VALID) ||
        (m_CerSigner->checkValidity(m_BestSignatureTime) == RET_OK)
    ) return;

    vector<Cert::CerItem*> cer_items;
    getCerStore()->getCertsBySID(m_SignerInfo.getSidEncoded(), cer_items);
    Cert::CerItem* cer_valid = nullptr;
    for (const auto& it : cer_items) {
        if (
            (ba_cmp(it->getSpki(), m_CerSigner->getSpki()) == 0) && (it->checkValidity(m_BestSignatureTime) == RET_OK) &&
            (!cer_valid || (it->getNotBefore() > cer_valid->getNotBefore()))
        ) {
            cer_valid = it;
        }
    }
    if (cer_valid) {
        m_CerSigner = cer_valid;
    }
}

int VerifiedSignerInfo::verifySigningCertificateV2 (void)
{
    if (m_StatusEssCert == DataVerifyStatus::NOT_PRESENT) return RET_OK;

    if (m_EssCerts.empty()) {
        //  The attribute is present, but has no ESSCertIDv2
        m_StatusEssCert = DataVerifyStatus::INVALID;
        return RET_OK;
    }

    if (m_CerSigner) {
        //  Process simple case: present only the one ESSCertIDv2
        const UapkiNS::EssCertId& doc_esscertid = m_EssCerts[0];
        const UapkiNS::EssCertId* cer_esscertid = nullptr;
        const int ret = m_CerSigner->generateEssCertId(doc_esscertid.hashAlgorithm, &cer_esscertid);
        if (ret != RET_OK) {
            m_StatusEssCert = DigestVerifyStatus::FAILED;
            return ret;
        }
        m_StatusEssCert = (ba_cmp(doc_esscertid.baHashValue, cer_esscertid->baHashValue) == 0)
            ? DataVerifyStatus::VALID : DataVerifyStatus::INVALID;
        //  issuerSerial (optional) is only a hint, the certificate is told by its hash (ETSI EN 319 122-1, 5.2.2.3, NOTE 2):
        //  another name or number is a warning (ETSI EN 319 102-1, 5.2.3.4, step 3)
        if ((m_StatusEssCert == DataVerifyStatus::VALID) && doc_esscertid.issuerSerial.baIssuer && doc_esscertid.issuerSerial.baSerialNumber) {
            SmartBA sba_issuer;
            if (
                (Cert::issuerFromGeneralNames(doc_esscertid.issuerSerial.baIssuer, &sba_issuer) != RET_OK) ||
                !UapkiNS::CertValidator::sameName(sba_issuer.get(), m_CerSigner->getIssuer()) ||
                (ba_cmp(doc_esscertid.issuerSerial.baSerialNumber, cer_esscertid->issuerSerial.baSerialNumber) != 0)
            ) {
                addWarning("THE SIGNING CERTIFICATE ATTRIBUTE HAS ANOTHER ISSUER OR SERIAL NUMBER THAN THE CERTIFICATE");
            }
        }
    }
    else {
        m_StatusEssCert = DataVerifyStatus::INDETERMINATE;
    }

    return RET_OK;
}

const char* VerifiedSignerInfo::getSignatureFormatName (void) const
{
    if (!m_Xades) return signatureFormatToStr(m_SignatureFormat);
    //  Neither a reference to the signing certificate nor the certificate itself is signed: as CMS, not CAdES
    if ((m_StatusEssCert == DataVerifyStatus::NOT_PRESENT) && !m_Xades->isKeyInfoSigned()) return "XMLDSig";
    //  EN 319 132-1, 6.3, table 2, requirement a): the signing certificate is in ds:KeyInfo
    const auto& certs = m_Xades->certValues;
    const bool is_in_keyinfo = m_CerSigner && std::any_of(certs.begin(), certs.end(), [this](const unique_ptr<Xades::CertValue>& it) {
        return !it->property && (ba_cmp(it->encoded.get(), m_CerSigner->getEncoded()) == 0);
    });
    const bool is_baseline = m_Xades->isBaseline() && is_in_keyinfo;
    switch (m_SignatureFormat) {
    case SignatureFormat::CADES_BES:    return is_baseline ? "XAdES-B-B" : "XAdES-BES";
    case SignatureFormat::CADES_T:      return is_baseline ? "XAdES-B-T" : "XAdES-T";
    case SignatureFormat::CADES_B_LT:   return is_baseline ? "XAdES-B-LT" : "XAdES-LT";
    case SignatureFormat::CADES_B_LTA:  return is_baseline ? "XAdES-B-LTA" : "XAdES-A";
    case SignatureFormat::CMS_SID_KEYID:
                                        return "XMLDSig";
    default:                            return signatureFormatToStr(SignatureFormat::UNDEFINED);
    }
}

int VerifiedSignerInfo::parseXades (
        Xades::Signature& xadesSignature
)
{
    int ret = RET_OK;
    string canonical;
    SmartBA sba_canonical, sba_params;
    m_Xades = &xadesSignature;

    ret = m_Xades->parse();
    addXadesWarnings();
    DO(ret);

    DO(m_Xades->canonicalSignedInfo(canonical));
    if (!sba_canonical.set(ba_alloc_from_uint8((const uint8_t*)canonical.data(), canonical.size()))) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }
    if (m_Xades->method->isPss) {
        DO(UapkiNS::Verify::rsaPssParamsEncode(m_Xades->method->hashAlgo, &sba_params));
    }
    {
        //  The digest of the content is the one of the first reference
        const Xades::Reference* reference = m_Xades->dataReference();
        DO(m_SignerInfo.setXmlSignature(
            UapkiNS::AlgorithmIdentifier(hash_to_oid(reference->hashAlgo)),
            reference->digestValue.get(),
            m_Xades->method->signAlgo,
            sba_params.get(),
            sba_canonical.get(),
            m_Xades->signatureValue.get()
        ));
    }

    m_SignatureFormat = m_Xades->isXades ? SignatureFormat::CADES_BES : SignatureFormat::CMS_SID_KEYID;
    m_SigningTime = m_Xades->signingTime;
    m_SigPolicyId = m_Xades->signaturePolicyId;
    m_EssCerts.swap(m_Xades->signingCertificates);
    m_StatusEssCert = m_Xades->hasSigningCertificate ? DataVerifyStatus::INDETERMINATE : DataVerifyStatus::NOT_PRESENT;
    m_CadesXlInfo.statusCertRefs = DataVerifyStatus::NOT_PRESENT;
    m_CadesXlInfo.statusRevocationRefs = DataVerifyStatus::NOT_PRESENT;
    if (!m_Xades->hasSigningCertificate && !m_Xades->isKeyInfoSigned()) {
        //  Who the signer is, is told by the data anybody can change to another certificate of the same key
        addWarning("THE SIGNATURE HAS NO SIGNED REFERENCE TO THE SIGNING CERTIFICATE");
    }

    //  The validation data
    for (const auto& it : m_Xades->certValues) {
        if (it->property) {
            m_CadesXlInfo.certValues.push_back(ba_copy_with_alloc(it->encoded.get(), 0, 0));
        }
    }
    for (const auto& it : m_Xades->crlValues) {
        m_SdataRevocation->crls.push_back(ba_copy_with_alloc(it, 0, 0));
    }
    for (const auto& it : m_Xades->tsCrlValues) {
        m_TsCrls.push_back(ba_copy_with_alloc(it, 0, 0));
    }
    for (const auto& it : m_Xades->ocspValues) {
        if (!add_basic_ocsp_response(it, m_SdataRevocation->ocspVals)) addWarning(WARN_OCSP_NOT_DECODED);
    }
    for (const auto& it : m_Xades->tsOcspValues) {
        if (!add_basic_ocsp_response(it, m_TsOcspVals)) addWarning(WARN_OCSP_NOT_DECODED);
    }

    //  The time-stamps, of several authorities as well
    for (size_t i = 0; i < m_Xades->timeStamps.size(); i++) {
        for (const auto& it : m_Xades->timeStamps[i]->tokens) {
            switch (m_Xades->timeStamps[i]->kind) {
            case Xades::TimeStamp::Kind::ALL_DATA_OBJECTS:
            case Xades::TimeStamp::Kind::INDIVIDUAL_DATA_OBJECTS:
                addTimeStamp(m_ContentTSs, it, i, false);
                break;
            case Xades::TimeStamp::Kind::SIGNATURE:
                addTimeStamp(m_SignatureTSs, it, i, false);
                break;
            case Xades::TimeStamp::Kind::ARCHIVE:
                addTimeStamp(m_ArchiveTSs, it, i, false);
                break;
            default:
                addWarning("AN ARCHIVE TIME-STAMP IS NOT VERIFIED AND IS NOT USED");
                break;
            }
        }
    }

cleanup:
    return ret;
}

void VerifiedSignerInfo::verifyXadesReferences (
        const Xades::ExternalContents& contents
)
{
    m_StatusMessageDigest = m_Xades->verifyReferences(contents);
    addXadesWarnings();
    if ((m_StatusMessageDigest == DigestVerifyStatus::VALID) || (m_StatusMessageDigest == DigestVerifyStatus::INVALID)) return;

    m_LastError = RET_UAPKI_CONTENT_NOT_PRESENT;
    for (const auto* references : { &m_Xades->references, &m_Xades->manifestReferences }) {
        for (const auto& it : *references) {
            if (it->error != RET_OK) m_LastError = it->error;
        }
    }
}

void VerifiedSignerInfo::addXadesWarnings (void)
{
    for (const auto& it : m_Xades->warnings) {
        addWarning(it);
    }
}

//  The signing certificate is the one the signed properties name by its digest: of ds:KeyInfo, of the certificate
//  values, of the certificate cache; none of them - it is not identified (EN 319 102-1, 5.2.3.4). Without the property - the
//  certificate of ds:KeyInfo the signature is verified with
Cert::CerItem* VerifiedSignerInfo::findXadesSigner (
        const vector<Cert::CerItem*>& keyInfoCerts
)
{
    const auto is_signer = [this](const Cert::CerItem* cerItem) {
        return (UapkiNS::Verify::verifySignature(
            m_SignerInfo.getSignatureAlgorithm().algorithm.c_str(),
            m_SignerInfo.getSignedAttrsEncoded(),
            false,
            cerItem->getSpki(),
            m_SignerInfo.getSignature(),
            nullptr,
            m_SignerInfo.getSignatureAlgorithm().baParameters
        ) == RET_OK);
    };
    if (!m_Xades->hasSigningCertificate) {
        const auto signer = std::find_if(keyInfoCerts.begin(), keyInfoCerts.end(), is_signer);
        return (signer != keyInfoCerts.end()) ? *signer : (keyInfoCerts.empty() ? nullptr : keyInfoCerts[0]);
    }
    if (m_EssCerts.empty()) return nullptr;

    //  The certificates the property names, wherever they are: of the signature and of the cache
    vector<Cert::CerItem*> candidates = keyInfoCerts;
    candidates.insert(candidates.end(), m_ListAddedCerts.certValues.begin(), m_ListAddedCerts.certValues.end());
    getCerStore()->getCertsIf([](const Cert::CerItem&) { return true; }, candidates);
    vector<Cert::CerItem*> named(m_EssCerts.size(), nullptr);
    for (size_t i = 0; i < m_EssCerts.size(); i++) {
        for (const auto& it : candidates) {
            const UapkiNS::EssCertId* cer_esscertid = nullptr;
            if (
                (it->generateEssCertId(m_EssCerts[i].hashAlgorithm, &cer_esscertid) == RET_OK) &&
                (ba_cmp(m_EssCerts[i].baHashValue, cer_esscertid->baHashValue) == 0)
            ) {
                named[i] = it;
                break;
            }
        }
    }

    //  The first one is the signing one (EN 319 132-1, 5.2.2); in the old SigningCertificate it may be another one - the one whose
    //  key verifies the signature: it becomes the first
    if ((named.size() == 1) || (named[0] && is_signer(named[0]))) return named[0];
    for (size_t i = 1; i < named.size(); i++) {
        if (!named[i] || !is_signer(named[i])) continue;
        std::swap(m_EssCerts[0].hashAlgorithm.algorithm, m_EssCerts[i].hashAlgorithm.algorithm);
        std::swap(m_EssCerts[0].hashAlgorithm.baParameters, m_EssCerts[i].hashAlgorithm.baParameters);
        std::swap(m_EssCerts[0].baHashValue, m_EssCerts[i].baHashValue);
        std::swap(m_EssCerts[0].issuerSerial.baIssuer, m_EssCerts[i].issuerSerial.baIssuer);
        std::swap(m_EssCerts[0].issuerSerial.baSerialNumber, m_EssCerts[i].issuerSerial.baSerialNumber);
        return named[i];
    }
    return named[0];
}

int VerifiedSignerInfo::verifyXadesSignature (
        const vector<Cert::CerItem*>& keyInfoCerts
)
{
    int ret = RET_OK;

    m_CerSigner = findXadesSigner(keyInfoCerts);
    if (!m_CerSigner) {
        m_LastError = RET_UAPKI_CERT_NOT_FOUND;
        m_StatusSignature = SignatureVerifyStatus::INDETERMINATE;
        return RET_OK;
    }

    //  A value that has not the form of a signature is a wrong one (EN 319 102-1, 5.2.7.4, 4))
    ret = m_Xades->isValueMalformed ? RET_VERIFY_FAILED : UapkiNS::Verify::verifySignature(
        m_SignerInfo.getSignatureAlgorithm().algorithm.c_str(),
        m_SignerInfo.getSignedAttrsEncoded(),
        false,
        m_CerSigner->getSpki(),
        m_SignerInfo.getSignature(),
        nullptr,
        m_SignerInfo.getSignatureAlgorithm().baParameters
    );
    m_StatusSignature = (ret == RET_OK) ? SignatureVerifyStatus::VALID
        : ((ret == RET_VERIFY_FAILED) ? SignatureVerifyStatus::INVALID : SignatureVerifyStatus::FAILED);
    return ret;
}

int VerifiedSignerInfo::verifyXadesTimeStamps (
        const Xades::ExternalContents& contents
)
{
    for (const auto* stamps : { &m_ContentTSs, &m_SignatureTSs, &m_ArchiveTSs }) {
        for (const auto& it : *stamps) {
            if (!it->isPresent()) continue;

            //  The token first: its message imprint is of all the signed data, and anybody can add a time-stamp to a signature
            int ret = verifyTimeStampSignature(*it);
            if (ret != RET_OK) return ret;

            //  The message imprint that is not computed (a wrong token, no external data, only their digest) is not proven to be
            //  wrong
            const bool is_token_valid = (it->statusSignature == SignatureVerifyStatus::VALID) && (it->statusEssCert == DataVerifyStatus::VALID);
            SmartBA sba_imprint;
            ContentHasher imprint;
            if ((is_token_valid || !it->cerSigner) && (it->verifyTstInfo() == RET_OK)) {
                ret = m_Xades->messageImprint(*m_Xades->timeStamps[it->attrIndex], hash_from_oid(it->hashAlgo.c_str()), contents, &sba_imprint);
                if (ret == RET_OK) {
                    (void)imprint.setContent(sba_imprint.get(), false);
                }
                else if (ret == RET_UAPKI_NOT_SUPPORTED) {
                    addWarning("THE MESSAGE IMPRINT OF A TIME-STAMP IS NOT COMPUTED, IS NOT SUPPORTED: " + m_Xades->notSupported());
                }
            }
            const int ret_digest = it->verifyDigest(imprint, true);
            if (it->error == RET_OK) it->error = (ret_digest != RET_OK) ? ret_digest : ret;
            ret = expectTsaCert(*it);
            if (ret != RET_OK) return ret;
        }
    }
    return RET_OK;
}

//  A value that is not a time-stamp token: the attribute is not used, the signature is reported
void VerifiedSignerInfo::addTimeStamp (
        vector<shared_ptr<AttrTimeStamp>>& timeStamps,
        const ByteArray* baToken,
        const size_t attrIndex,
        const bool isV2
)
{
    //  A signature may be given any number of tokens, each of them takes time
    static const size_t MAX_TIME_STAMPS = 200;
    if (timeStamps.size() >= MAX_TIME_STAMPS) {
        addWarning("THE SIGNATURE HAS TOO MANY TIME-STAMPS, NOT ALL OF THEM ARE USED");
        return;
    }

    const shared_ptr<AttrTimeStamp> time_stamp = make_shared<AttrTimeStamp>();
    time_stamp->parseFailed = (time_stamp->parse(baToken) != RET_OK);
    time_stamp->attrIndex = attrIndex;
    time_stamp->isV2 = isV2;
    timeStamps.push_back(time_stamp);
}

int VerifiedSignerInfo::parseSignedAttrs (
        const vector<Attribute>& signedAattrs
)
{
    //  An attribute that is malformed: "the SVA shall proceed as if the attribute was not present" (ETSI EN 319 102-1, 5.2.8.4.1)
    m_StatusEssCert = DataVerifyStatus::NOT_PRESENT;
    for (const auto& it : signedAattrs) {
        if (it.type == string(OID_PKCS9_SIGNING_TIME)) {
            if (AttributeHelper::decodeSigningTime(it.baValues, m_SigningTime) != RET_OK) {
                addWarning("THE SIGNING TIME IS NOT DECODED AND IS NOT USED");
            }
        }
        else if (it.type == string(OID_PKCS9_SIG_POLICY_ID)) {
            if (AttributeHelper::decodeSignaturePolicy(it.baValues, m_SigPolicyId) != RET_OK) {
                addWarning("THE SIGNATURE POLICY IS NOT DECODED AND IS NOT USED");
            }
        }
        else if (it.type == string(OID_PKCS9_ALGORITHM_PROTECTION)) {
            AlgorithmIdentifier digest_algorithm, signature_algorithm;
            if (AttributeHelper::decodeAlgorithmProtection(it.baValues, digest_algorithm, signature_algorithm) != RET_OK) {
                addWarning("THE ALGORITHM PROTECTION ATTRIBUTE IS NOT DECODED AND IS NOT USED");
                continue;
            }
            m_IsAlgorithmsProtected = same_algorithm(digest_algorithm, m_SignerInfo.getDigestAlgorithm()) &&
                same_algorithm(signature_algorithm, m_SignerInfo.getSignatureAlgorithm());
        }
        else if (it.type == string(OID_PKCS9_CONTENT_TIMESTAMP)) {
            addTimeStamp(m_ContentTSs, it.baValues, 0, false);
        }
        else if (it.type == string(OID_PKCS9_SIGNING_CERTIFICATE_V2)) {
            vector<EssCertId> ess_certs;
            if (AttributeHelper::decodeSigningCertificate(it.baValues, ess_certs) != RET_OK) {
                addWarning("THE SIGNING CERTIFICATE ATTRIBUTE IS NOT DECODED AND IS NOT USED");
                continue;
            }
            m_EssCerts.swap(ess_certs);
            m_StatusEssCert = DataVerifyStatus::INDETERMINATE;
        }
        else if (
            (it.type == string(OID_PKCS9_SIGNING_CERTIFICATE)) &&
            (m_StatusEssCert == DataVerifyStatus::NOT_PRESENT)
        ) {
            //  ESSCertID (RFC 2634) is ESSCertIDv2 without hashAlgorithm, the hash is SHA-1
            vector<EssCertId> ess_certs;
            if (AttributeHelper::decodeSigningCertificate(it.baValues, ess_certs) != RET_OK) {
                addWarning("THE SIGNING CERTIFICATE ATTRIBUTE IS NOT DECODED AND IS NOT USED");
                continue;
            }
            m_EssCerts.swap(ess_certs);
            for (auto& it_esscertid : m_EssCerts) {
                it_esscertid.hashAlgorithm.algorithm = string(OID_SHA1);
            }
            m_StatusEssCert = DataVerifyStatus::INDETERMINATE;
        }
    }
    return RET_OK;
}

int VerifiedSignerInfo::parseUnsignedAttrs (
        const vector<Attribute>& unsignedAttrs
)
{
    m_CadesXlInfo.statusCertRefs = DataVerifyStatus::NOT_PRESENT;
    m_CadesXlInfo.statusRevocationRefs = DataVerifyStatus::NOT_PRESENT;
    size_t attr_index = (size_t)-1;
    for (const auto& it : unsignedAttrs) {
        attr_index++;
        if (it.type == string(OID_PKCS9_TIMESTAMP_TOKEN)) {
            addTimeStamp(m_SignatureTSs, it.baValues, attr_index, false);
        }
        //  The references are unsigned validation material (ETSI EN 319 102-1, 5.1.3): not decoded - not used,
        //  as a signature time-stamp that is not valid, and the signature is verified without them
        else if (it.type == string(OID_PKCS9_CERTIFICATE_REFS)) {
            if (m_CadesXlInfo.parseCertificateRefs(it.baValues) != RET_OK) {
                m_ChainWarnings.push_back("THE CERTIFICATE REFERENCES ARE NOT DECODED AND ARE NOT USED");
            }
        }
        else if (it.type == string(OID_PKCS9_REVOCATION_REFS)) {
            if (m_CadesXlInfo.parseRevocationRefs(it.baValues) != RET_OK) {
                m_CadesXlInfo.statusRevocationRefs = DataVerifyStatus::FAILED;
                m_ChainWarnings.push_back("THE REVOCATION REFERENCES ARE NOT DECODED AND ARE NOT USED");
            }
        }
        else if (it.type == string(OID_PKCS9_CERT_VALUES)) {
            if (m_CadesXlInfo.parseCertValues(it.baValues) != RET_OK) {
                m_ChainWarnings.push_back("THE CERTIFICATE VALUES ARE NOT DECODED AND ARE NOT USED");
            }
        }
        else if (it.type == string(OID_PKCS9_REVOCATION_VALUES)) {
            if (m_CadesXlInfo.parseRevocationValues(it.baValues) != RET_OK) {
                m_ChainWarnings.push_back("THE REVOCATION VALUES ARE NOT DECODED AND ARE NOT USED");
            }
        }
        else if ((it.type == string(OID_ETSI_ARCHIVE_TIMESTAMP_V3)) || (it.type == string(OID_PKCS9_ARCHIVE_TIMESTAMP_V2))) {
            addTimeStamp(m_ArchiveTSs, it.baValues, attr_index, (it.type == string(OID_PKCS9_ARCHIVE_TIMESTAMP_V2)));
        }
        else if (it.type == string(OID_PKCS9_COUNTERSIGNATURE)) {
            //  EN 319 102-1, 5.2.8.4.2.6: a countersignature may be verified, its result is not the one of the signature
            addWarning("A COUNTERSIGNATURE IS NOT VERIFIED");
        }
    }
    std::stable_sort(m_ArchiveTSs.begin(), m_ArchiveTSs.end(), [](const shared_ptr<AttrTimeStamp>& a, const shared_ptr<AttrTimeStamp>& b) {
        return (a->isPresent() != b->isPresent()) ? a->isPresent() : (a->msGenTime < b->msGenTime);
    });
    return RET_OK;
}

//  The certificate of the TSA the token names: ESSCertIDv2, else ESSCertID (SHA-1)
static bool tsa_cert_id (
        const Pkcs7::SignedDataParser::SignerInfo& signerInfo,
        vector<EssCertId>& essCertIds
)
{
    for (const char* oid : { OID_PKCS9_SIGNING_CERTIFICATE_V2, OID_PKCS9_SIGNING_CERTIFICATE }) {
        for (const auto& it : signerInfo.getSignedAttrs()) {
            if (it.type != string(oid)) continue;
            essCertIds.clear();
            if ((AttributeHelper::decodeSigningCertificate(it.baValues, essCertIds) != RET_OK) || essCertIds.empty()) return false;
            if (oid == string(OID_PKCS9_SIGNING_CERTIFICATE)) {
                essCertIds[0].hashAlgorithm.algorithm = string(OID_SHA1);
            }
            return true;
        }
    }
    return false;
}

bool tokenNamesCert (
        const Pkcs7::SignedDataParser::SignerInfo& signerInfo,
        Cert::CerItem* cerItem
)
{
    vector<EssCertId> ess_certids;
    return tsa_cert_id(signerInfo, ess_certids) && is_named_by(cerItem, ess_certids[0]);
}

//  The signature of the token and its certificate. What is wrong is told by the statuses of the time-stamp and does not stop
//  the verification of the signature; an error is returned only when the library itself cannot go on
int VerifiedSignerInfo::verifyAttrTimestamp (
        AttrTimeStamp& attrTS
)
{
    const int ret = verifyTimeStampSignature(attrTS);
    return (ret == RET_OK) ? expectTsaCert(attrTS) : ret;
}

//  The certificate of the TSA is not known. The message imprint does not match: the token is not used whatever its signature (ETSI
//  EN 319 102-1, 5.5.4 3) a)), so the certificate is not looked for and its absence is no error
int VerifiedSignerInfo::expectTsaCert (
        AttrTimeStamp& attrTS
)
{
    if (attrTS.cerSigner || (attrTS.statusDigest == DigestVerifyStatus::INVALID)) return RET_OK;
    attrTS.error = RET_UAPKI_CERT_NOT_FOUND;
    return addExpectedCertBySID(CertEntity::TSP, attrTS.signerInfo.getSidEncoded());
}

int VerifiedSignerInfo::verifyTimeStampSignature (
        AttrTimeStamp& attrTS
)
{
    const Pkcs7::SignedDataParser::SignerInfo& signer_info = attrTS.signerInfo;
    vector<EssCertId> ess_certids;
    const bool has_certid = tsa_cert_id(signer_info, ess_certids);

    //  The certificates of the token are in the store (tspCertToStore)
    if (!has_certid) ess_certids.clear();
    attrTS.cerSigner = select_signer(*getCerStore(), signer_info, ess_certids, vector<Cert::CerItem*>());
    if (!attrTS.cerSigner && has_certid) {
        //  The token names another certificate than its SignerIdentifier: not valid
        attrTS.cerSigner = select_signer(*getCerStore(), signer_info, vector<EssCertId>(), vector<Cert::CerItem*>());
    }
    int ret = attrTS.cerSigner ? RET_OK : RET_UAPKI_CERT_NOT_FOUND;
    if (ret == RET_OK) {
        //  "the actual identification of the entity that signed the response will always occur through the use of the
        //  certificate identifier" (RFC 5816, 2.2.2)
        attrTS.statusEssCert = (has_certid && is_named_by(attrTS.cerSigner, ess_certids[0])) ? DataVerifyStatus::VALID : DataVerifyStatus::INVALID;
        ret = verify_signer_info(signer_info, *attrTS.cerSigner);
        if ((ret == RET_OK) && (attrTS.statusEssCert != DataVerifyStatus::VALID)) {
            attrTS.error = RET_UAPKI_INVALID_ATTRIBUTE;
        }
    }
    switch (ret) {
    case RET_OK:
        attrTS.statusSignature = SignatureVerifyStatus::VALID;
        break;
    case RET_VERIFY_FAILED:
        attrTS.statusSignature = SignatureVerifyStatus::INVALID;
        break;
    case RET_UAPKI_CERT_NOT_FOUND:
        attrTS.statusSignature = SignatureVerifyStatus::INDETERMINATE;
        return RET_OK;
    case RET_MEMORY_ALLOC_ERROR:
    case RET_UAPKI_GENERAL_ERROR:
        return ret;
    default:
        attrTS.statusSignature = SignatureVerifyStatus::FAILED;
        break;
    }
    if ((ret != RET_OK) && (attrTS.error == RET_OK)) {
        attrTS.error = ret;
    }
    return RET_OK;
}


VerifySignedDoc::VerifySignedDoc (
        LibraryConfig* iLibConfig,
        Cert::CerStore* iCerStore,
        Crl::CrlStore* iCrlStore,
        const Doc::Verify::VerifyOptions& iVerifyOptions
)
    : libConfig(iLibConfig)
    , cerStore(iCerStore)
    , crlStore(iCrlStore)
    , validateTime(TimeUtil::mtimeNow())
    , verifyOptions(iVerifyOptions)
    , refContentHasher(nullptr)
    , isOtherData(false)
    , isNotCompared(false)
    , sdataRevocation(std::make_shared<SignedDataRevocation>())
{
}

VerifySignedDoc::~VerifySignedDoc (void)
{
}

int VerifySignedDoc::parse (
        const ByteArray* baSignature
)
{
    const int ret = sdataParser.parse(baSignature);
    if (ret != RET_OK) return ret;
    revocation_info_choices(sdataParser.getCrls(), sdataRevocation->crls, sdataRevocation->ocspVals);
    return (sdataParser.getCountSignerInfos() > 0) ? RET_OK : RET_UAPKI_INVALID_STRUCT;
}

int VerifySignedDoc::getContent (
        ContentHasher& contentHasher,
        const bool isDigest
)
{
    int ret = RET_OK;
    refContentHasher = &contentHasher;
    if (sdataParser.getEncapContentInfo().baEncapContent) {
        SmartBA sba_givendigest;
        if (isDigest && contentHasher.isPresent()) {
            ret = contentHasher.getBytes(&sba_givendigest);
            if (ret != RET_OK) return ret;
        }
        contentHasher.reset();
        ret = contentHasher.setContent(sdataParser.getEncapContentInfo().baEncapContent, false);
        if ((ret == RET_OK) && !sba_givendigest.empty()) {
            //  The digest is of the same data: by the given algorithm, else by one of the algorithms of the signature
            vector<string> algorithms = sdataParser.getDigestAlgorithms();
            if (verifyOptions.digestAlgo != HASH_ALG_UNDEFINED) {
                algorithms.assign(1, hash_to_oid(verifyOptions.digestAlgo));
            }
            bool is_same = false, is_other = false;
            for (const auto& it : algorithms) {
                SmartBA sba_hash;
                //  id-shake256-len (RFC 8419, 2.3) is SHAKE256 of 512 bits; its parameter is checked with the SignerInfo
                const HashAlg hash_alg = oid_is_equal(OID_SHA3_SHAKE256_LEN, it.c_str()) ? HASH_ALG_SHAKE256 : hash_from_oid(it.c_str());
                if (::hash(hash_alg, sdataParser.getEncapContentInfo().baEncapContent, &sba_hash) != RET_OK) continue;
                is_same = is_same || (ba_cmp(sba_hash.get(), sba_givendigest.get()) == 0);
                is_other = is_other || (sba_hash.size() == sba_givendigest.size());
            }
            //  A digest of the length no algorithm of the signature has proves nothing about the data (EN 319 102-1, 5.2.7.4)
            isOtherData = !is_same && (is_other || (verifyOptions.digestAlgo != HASH_ALG_UNDEFINED));
            isNotCompared = !is_same && !isOtherData;
        }
    }
    return ret;
}

int VerifySignedDoc::addCertsToStore (void)
{
    int ret = RET_OK;
    vector<Cert::CerStore::AddedCerItem> added_ceritems;

    DO(cerStore->addCerts(
        Cert::NOT_TRUSTED,
        Cert::NOT_PERMANENT,
        sdataParser.getCerts(),
        added_ceritems
    ));
    for (const auto& it : added_ceritems) {
        if (it.cerItem) {
            addedCerts.push_back(it.cerItem);
        }
    }

cleanup:
    return ret;
}

void VerifySignedDoc::detectCertSources (void)
{
    for (auto& it_vsi : verifiedSignerInfos) {
        vector<const VerifiedSignerInfo*> infos = tsa_infos(it_vsi, false);
        infos.push_back(&it_vsi);
        for (const auto& it_info : infos) {
            for (auto& it_cci : it_info->getCertChainItems()) {
                const ByteArray* cert_id = it_cci->getSubjectCertId();
                //  A certificate that came with any object of the signature (the signature itself, one of its time-stamps) is of the signature
                const bool is_found = Cert::findCertByCertId(addedCerts, cert_id) ||
                    std::any_of(infos.begin(), infos.end(), [cert_id](const VerifiedSignerInfo* it) {
                        return Cert::findCertByCertId(it->getListAddedCerts().fromSignature, cert_id) != nullptr;
                    });
                it_cci->setDataSource((is_found) ? DataSource::SIGNATURE : DataSource::STORE);
            }
        }
    }
}

int VerifySignedDoc::getLastError (void)
{
    for (size_t i = 0; i < verifiedSignerInfos.size(); i++) {
        const bool is_asked = (verifyOptions.verifySignerInfoIndex < 0) || (verifyOptions.verifySignerInfoIndex == (int)i);
        if (is_asked && (verifiedSignerInfos[i].getLastError() != RET_OK)) return verifiedSignerInfos[i].getLastError();
    }
    return RET_OK;
}


const char* ValidationPolicy::NAME_UKRAINE_DEFAULT = "UkraineDefault";
const char* ValidationPolicy::NAME_ETSI_STRICT = "EtsiStrict";
const char* ValidationPolicy::NAME_CUSTOM = "custom";

const char* validationStatusToStr (
        const ValidationStatus validationStatus
)
{
    static const char* VALIDATION_STATUS_STRINGS[4] = {
        "UNDEFINED",
        "INDETERMINATE",
        "TOTAL-FAILED",
        "TOTAL-VALID"
    };
    return VALIDATION_STATUS_STRINGS[((uint32_t)validationStatus < 4) ? (uint32_t)validationStatus : 0];
}   //  validationStatusToStr

VerifyOptions::ValidationType validationTypeFromStr (
    const string& validationType
)
{
    VerifyOptions::ValidationType rv_type = VerifyOptions::ValidationType::UNDEFINED;
    if (validationType.empty() || (validationType == string("STRUCT"))) {
        rv_type = VerifyOptions::ValidationType::STRUCT;
    }
    else if (validationType == string("CHAIN")) {
        rv_type = VerifyOptions::ValidationType::CHAIN;
    }
    else if (validationType == string("FULL")) {
        rv_type = VerifyOptions::ValidationType::FULL;
    }
    else if (validationType == string("FULL-ETSI")) {
        rv_type = VerifyOptions::ValidationType::FULL_ETSI;
    }
    return rv_type;
}   //  validationTypeFromStr


}   //  end namespace Verify

}   //  end namespace Doc

}   //  end namespace UapkiNS
