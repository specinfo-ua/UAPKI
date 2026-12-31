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

#define FILE_MARKER "uapki/cer-item.cpp"

#include <string.h>
#include "cer-item.h"
#include "ba-utils.h"
#include "cert-path-constraints.h"
#include "dstu-ns.h"
#include "extension-helper.h"
#include "macros-internal.h"
#include "oid-utils.h"
#include "oids.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include "uapki-ns-verify.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


namespace UapkiNS {

namespace Cert {


#ifdef DEBUG_CERITEM_INFO
string debug_ceritem_info_get_commonname (const Name_t& name)
{
    string rv_s;
    if (name.present != Name_PR_rdnSequence) return rv_s;

    for (size_t i = 0; i < name.choice.rdnSequence.list.count; i++) {
        const RelativeDistinguishedName_t* rdname_src = name.choice.rdnSequence.list.array[i];
        for (size_t j = 0; j < rdname_src->list.count; j++) {
            const AttributeTypeAndValue_t* attr = rdname_src->list.array[j];
            if (OID_is_equal_oid(&attr->type, OID_X520_CommonName)) {
                const int ret = Util::decodeAnyString(attr->value.buf, (const size_t)attr->value.size, rv_s);
                if (ret == RET_OK) break;
            }
        }
    }
    return rv_s;
}   //  debug_ceritem_info_get_commonname

void debug_ceritem_info (CerItem& cerItem)
{
    cerItem.devsSubject = debug_ceritem_info_get_commonname(cerItem.getCert()->tbsCertificate.subject);
    cerItem.devsIssuerAndSn = Util::baToHex(cerItem.getSerialNumber())
        + string("; ") + debug_ceritem_info_get_commonname(cerItem.getCert()->tbsCertificate.issuer);
    cerItem.devsValidity = TimeUtil::mtimeToFtime(cerItem.getNotBefore())
        + string(" - ") + TimeUtil::mtimeToFtime(cerItem.getNotAfter());
}   //  debug_ceritem_info
#endif

static int basicconstrains_from_extns (
    const Extensions_t* extns,
    CertExtKeyUsage& certExtKeyUsage
)
{
    bool ca = false, critical = false;
    int pathlen_constraint = -1;
    const int ret = ExtensionHelper::getBasicConstrains(extns, critical, ca, pathlen_constraint);
    if (ret == RET_OK) {
        certExtKeyUsage.set(ExtKeyUsageMask::CA_EXTN_PRESENT);
        if (critical) {
            certExtKeyUsage.set(ExtKeyUsageMask::CA_EXTN_CRITICAL);
        }
        if (ca) {
            certExtKeyUsage.set(ExtKeyUsageMask::CA);
        };
        if (pathlen_constraint >= 0) {
            certExtKeyUsage.setPathLenConstraint(pathlen_constraint);
        }
    }
    else if (ret != RET_UAPKI_EXTENSION_NOT_PRESENT) {
        return ret;
    }

    return RET_OK;
}   //  basicconstrains_from_extns

static size_t der_tl_size (
        const size_t len
)
{
    size_t rv_size = 2;
    if (len >= 0x80) {
        for (size_t v = len; v > 0xFF; v >>= 8) rv_size++;
        rv_size++;
    }
    return rv_size;
}   //  der_tl_size

static uint8_t* der_write_tl (
        uint8_t* p,
        const uint8_t tag,
        const size_t len
)
{
    *p++ = tag;
    if (len < 0x80) {
        *p++ = (uint8_t)len;
    }
    else {
        size_t n = 1;
        for (size_t v = len; v > 0xFF; v >>= 8) n++;
        *p++ = (uint8_t)(0x80 | n);
        for (size_t i = n; i > 0; i--) {
            *p++ = (uint8_t)(len >> (8 * (i - 1)));
        }
    }
    return p;
}   //  der_write_tl

//  Number of superfluous leading sign-extension octets, the same rule as INTEGER_encode_der
static size_t integer_canonical_shift (
        const INTEGER_t& value
)
{
    size_t shift = 0;
    if (value.buf && (value.size > 1)) {
        const uint8_t* buf = value.buf;
        const uint8_t* end1 = buf + value.size - 1;
        for (; buf < end1; buf++) {
            if ((buf[0] == 0x00) && ((buf[1] & 0x80) == 0)) continue;
            if ((buf[0] == 0xFF) && ((buf[1] & 0x80) != 0)) continue;
            break;
        }
        shift = (size_t)(buf - value.buf);
    }
    return shift;
}   //  integer_canonical_shift

static int encode_issuer_and_sn (
        const ByteArray* baIssuer,
        const INTEGER_t& serialNumber,
        ByteArray** baIssuerAndSN
)
{
    if (!baIssuer || !baIssuerAndSN) return RET_UAPKI_INVALID_PARAMETER;

    const size_t sn_shift = integer_canonical_shift(serialNumber);
    const uint8_t* sn_buf = (serialNumber.buf) ? serialNumber.buf + sn_shift : nullptr;
    const size_t sn_len = (serialNumber.buf) ? (size_t)serialNumber.size - sn_shift : 0;
    const size_t issuer_len = ba_get_len(baIssuer);
    const size_t content_len = issuer_len + der_tl_size(sn_len) + sn_len;

    ByteArray* ba_encoded = ba_alloc_by_len(der_tl_size(content_len) + content_len);
    if (!ba_encoded) return RET_UAPKI_GENERAL_ERROR;

    uint8_t* p = ba_get_buf(ba_encoded);
    p = der_write_tl(p, 0x30, content_len);
    memcpy(p, ba_get_buf_const(baIssuer), issuer_len);
    p += issuer_len;
    p = der_write_tl(p, 0x02, sn_len);
    if (sn_len > 0) {
        memcpy(p, sn_buf, sn_len);
    }
    *baIssuerAndSN = ba_encoded;
    return RET_OK;
}   //  encode_issuer_and_sn

//  Extensions that may be critical: the ones the library processes, all that RFC 5280, 4.2 requires an application to
//  recognize among them
static const vector<const char*> KNOWN_EXTENSIONS = {
    OID_X509v3_KeyUsage,
    OID_X509v3_CertificatePolicies,
    OID_X509v3_SubjectAlternativeName,
    OID_X509v3_BasicConstraints,
    OID_X509v3_NameConstraints,         //  cert-path-constraints.cpp
    OID_X509v3_PolicyConstraints,       //  cert-path-constraints.cpp
    OID_X509v3_PolicyMappings,          //  cert-path-constraints.cpp
    OID_X509v3_InhibitAnyPolicy,        //  cert-path-constraints.cpp
    OID_X509v3_ExtendedKeyUsage,
    OID_X509v3_CRLDistributionPoints,
    OID_PKIX_QcStatements,              //  a qualified certificate (ETSI EN 319 412-5)
    OID_PKIX_OcspNoCheck,               //  no revocation check
    OID_X509v3_NoRevAvail,              //  no revocation check
    OID_ETSI_EXT_VALASSURED_ST_CERTS    //  no revocation check
};

//  RFC 9608, 3: with noRevAvail no id-ad-ocsp is allowed, whatever its accessLocation is
static bool has_ocsp_access (
    const Extensions_t* extns
)
{
    SmartBA sba_value;
    if (Util::extnValueFromExtensions(extns, OID_PKIX_AuthorityInfoAccess, nullptr, &sba_value) != RET_OK) return false;
    SubjectInfoAccess_t* info_access = (SubjectInfoAccess_t*)asn_decode_ba_with_alloc(get_SubjectInfoAccess_desc(), sba_value.get());
    bool rv = false;
    for (int i = 0; info_access && (i < info_access->list.count); i++) {
        rv |= OID_is_equal_oid(&info_access->list.array[i]->accessMethod, OID_PKIX_OCSP);
    }
    asn_free(get_SubjectInfoAccess_desc(), info_access);
    return rv;
}   //  has_ocsp_access

static int extkeyusage_from_extns (
    const Extensions_t* extns,
    CertExtKeyUsage& certExtKeyUsage
)
{
    vector<string> key_purposeids;
    const int ret = ExtensionHelper::getExtendedKeyUsage(extns, key_purposeids);
    if (ret == RET_OK) {
        for (const auto& it : key_purposeids) {
            if (oid_is_equal(it.c_str(), OID_PKIX_KpOcspSigning)) {
                certExtKeyUsage.set(ExtKeyUsageMask::OCSP);
            }
            else if (oid_is_equal(it.c_str(), OID_PKIX_KpTspSigning)) {
                certExtKeyUsage.set(ExtKeyUsageMask::TSP);
            }
            else if (oid_is_equal(it.c_str(), OID_IIT_KEYPURPOSE_CMP_SIGNING)) {
                certExtKeyUsage.set(ExtKeyUsageMask::CMP);
            }
            else {
                certExtKeyUsage.set(ExtKeyUsageMask::UNKNOWN);
            }
        }
    }
    else if (ret != RET_UAPKI_EXTENSION_NOT_PRESENT) {
        return ret;
    }

    return RET_OK;
}   //  extkeyusage_from_extns

static size_t publickey_size (
        const size_t len,
        const bool isDstu
) {
    //  DSTU public key encapsulated to OCTET_STRING
    return len - (isDstu ? 2 : 0);
}   //  publickey_size

static int scan_and_parse_uris (
        const Extensions_t& extns,
        CerItem::Uris& uris
)
{
    int ret = RET_OK;
    for (int i = 0; i < extns.list.count; i++) {
        const Extension_t* extn = extns.list.array[i];
        if (OID_is_equal_oid(&extn->extnID, OID_X509v3_CRLDistributionPoints)) {
            SmartBA sba_extnvalue;
            DO(asn_OCTSTRING2ba(&extn->extnValue, &sba_extnvalue));
            DO(ExtensionHelper::decodeDistributionPoints(sba_extnvalue.get(), uris.fullCrl));
        }
        else if (OID_is_equal_oid(&extn->extnID, OID_X509v3_FreshestCRL)) {
            SmartBA sba_extnvalue;
            DO(asn_OCTSTRING2ba(&extn->extnValue, &sba_extnvalue));
            DO(ExtensionHelper::decodeDistributionPoints(sba_extnvalue.get(), uris.deltaCrl));
        }
        else if (OID_is_equal_oid(&extn->extnID, OID_PKIX_AuthorityInfoAccess)) {
            SmartBA sba_extnvalue;
            DO(asn_OCTSTRING2ba(&extn->extnValue, &sba_extnvalue));
            DO(ExtensionHelper::decodeAccessDescriptions(sba_extnvalue.get(), OID_PKIX_OCSP, uris.ocsp));
        }
        else if (OID_is_equal_oid(&extn->extnID, OID_PKIX_SubjectInfoAccess)) {
            SmartBA sba_extnvalue;
            DO(asn_OCTSTRING2ba(&extn->extnValue, &sba_extnvalue));
            DO(ExtensionHelper::decodeAccessDescriptions(sba_extnvalue.get(), OID_PKIX_TimeStamping, uris.tsp));
        }
    }

cleanup:
    return ret;
}   //  scan_and_parse_uris


CertStatusInfo::CertStatusInfo (
        const ValidationType validationType
)
    : type(validationType)
    , needUpdate(true)
    , baResult(nullptr)
    , status(UapkiNS::CertStatus::UNDEFINED)
    , validTime(0)
    , thisUpdate(0)
    , nextUpdate(0)
{
}

CertStatusInfo::~CertStatusInfo (void)
{
    reset();
}

bool CertStatusInfo::isExpired (
        const uint64_t time
)
{
    needUpdate = (time > validTime);
    return needUpdate;
}

void CertStatusInfo::reset (void)
{
    ba_free(baResult);
    baResult = nullptr;
    status = UapkiNS::CertStatus::UNDEFINED;
    validTime = 0;
    thisUpdate = 0;
    nextUpdate = 0;
}

int CertStatusInfo::set (
        const UapkiNS::CertStatus aStatus,
        const uint64_t aValidTime,
        const ByteArray* aResult,
        const uint64_t aThisUpdate,
        const uint64_t aNextUpdate
)
{
    reset();
    this->needUpdate = false;
    this->status = aStatus;
    this->validTime = aValidTime;
    this->thisUpdate = aThisUpdate;
    this->nextUpdate = aNextUpdate;
    this->baResult = ba_copy_with_alloc(aResult, 0, 0);
    return (this->baResult) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}


CerItem::CerItem (void)
    : m_Encoded(nullptr)
    , m_Cert(nullptr)
    , m_AuthorityKeyId(nullptr)
    , m_CertId(nullptr)
    , m_IssuerAndSN(nullptr)
    , m_SerialNumber(nullptr)
    , m_KeyId(nullptr)
    , m_Issuer(nullptr)
    , m_Subject(nullptr)
    , m_Spki(nullptr)
    , m_AlgoKeyId(HashAlg::HASH_ALG_UNDEFINED)
    , m_NotBefore(0)
    , m_NotAfter(0)
    , m_KeyUsage(0)
    , m_PublicKeySize(0)
    , m_SelfSigned(false)
    , m_UnknownCriticalExtension(false)
    , m_AuthorityKeyIdExtn(false)
    , m_NoRevocationCheck(false)
    , m_OcspNoCheckExtn(false)
    , m_NoRevAvailExtn(false)
    , m_NoRevAvailMisused(false)
    , m_TrustedInit(false)
    , m_TrustListSigner(false)
    , m_VerifyStatus(VerifyStatus::UNDEFINED)
    , m_VerifyError(RET_OK)
    , m_CertStatusByCrl(ValidationType::CRL)
    , m_CertStatusByOcsp(ValidationType::OCSP)
    , m_InBundle(false)
    , m_MarkedToRemove(false)
    , m_UniqueKeyId(true)
    , m_DocumentId(0)
{
}

CerItem::~CerItem (void)
{
    ba_free((ByteArray*)m_Encoded);
    asn_free(get_Certificate_desc(), (Certificate_t*)m_Cert);
    ba_free((ByteArray*)m_AuthorityKeyId);
    ba_free((ByteArray*)m_CertId);
    ba_free((ByteArray*)m_IssuerAndSN);
    ba_free((ByteArray*)m_SerialNumber);
    ba_free((ByteArray*)m_KeyId);
    ba_free((ByteArray*)m_Issuer);
    ba_free((ByteArray*)m_Subject);
    ba_free((ByteArray*)m_Spki);
    m_AlgoKeyId = HashAlg::HASH_ALG_UNDEFINED;
    m_NotBefore = 0;
    m_NotAfter = 0;
    m_KeyUsage = 0;
    m_CertExtKeyUsage.reset();
    m_PublicKeySize = 0;
    m_VerifyStatus = VerifyStatus::UNDEFINED;
    for (auto& it : m_EssCertIds) {
        delete it;
    }
}

int CerItem::generateEssCertId (
        const UapkiNS::AlgorithmIdentifier& aidDigest,
        const UapkiNS::EssCertId** essCertId
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!aidDigest.isPresent() || !essCertId) return RET_UAPKI_INVALID_PARAMETER;

    for (const auto& it : m_EssCertIds) {
        if (it->hashAlgorithm.algorithm == aidDigest.algorithm) {
            *essCertId = it;
            return RET_OK;
        }
    }

    const HashAlg hash_alg = hash_from_oid(aidDigest.algorithm.c_str());
    if (hash_alg == HashAlg::HASH_ALG_UNDEFINED) return RET_UAPKI_UNSUPPORTED_ALG;

    SmartBA sba_hashvalue;
    int ret = ::hash(hash_alg, m_Encoded, &sba_hashvalue);
    if (ret != RET_OK) return ret;

    UapkiNS::EssCertId* ess_certid = new UapkiNS::EssCertId();
    if (!ess_certid) return RET_UAPKI_GENERAL_ERROR;

    if (!ess_certid->hashAlgorithm.copy(aidDigest)) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }
    ess_certid->baHashValue = sba_hashvalue.pop();
    DO(issuerToGeneralNames(m_Issuer, &ess_certid->issuerSerial.baIssuer));
    ess_certid->issuerSerial.baSerialNumber = ba_copy_with_alloc(m_SerialNumber, 0, 0);
    if (!ess_certid->issuerSerial.baSerialNumber) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    m_EssCertIds.push_back(ess_certid);
    *essCertId = ess_certid;
    ess_certid = nullptr;

cleanup:
    delete ess_certid;
    return ret;
}

void CerItem::markToRemove (
        const bool marked
)
{
    m_MarkedToRemove = marked;
}

bool CerItem::setFileName (
        const std::string& fileName
)
{
    lock_guard<mutex> lock(m_Mutex);

    m_FileName = fileName;
    return (!m_FileName.empty());
}

void CerItem::setTrusted (
        const bool trusted
)
{
    m_TrustedInit = trusted;
}

bool CerItem::isTrusted (void) const
{
    return isTrustedAt(0);
}

bool CerItem::trustPeriod (
        uint64_t& msStart,
        uint64_t& msSunset
) const
{
    //  A certificate of a trusted list is a trust anchor from the time a service of the certificate was first
    //  provided until its sunset date (ETSI EN 319 102-1, 3.1 and 5.2.6.4: the time until when the trust anchor
    //  is considered reliable): the end of the last period a service was provided in; msSunset is 0 while a
    //  service is provided. The breaks between the periods are not told apart here - they tell the quality of
    //  a signature, not the trust in the path
    msStart = msSunset = 0;
    const std::shared_ptr<const TrustServices> services = getTrustServices();
    if (!services) return false;

    const uint64_t now = TimeUtil::mtimeNow();
    bool was_provided = false, is_provided = false;
    for (const auto& it : *services) {
        for (const auto& it_period : it.periods) {
            //  A status that starts later than now is not in effect yet
            if (!TrustService::isActiveStatus(it_period.status) || (it_period.msFrom > now)) continue;
            if (!was_provided || (it_period.msFrom < msStart)) {
                msStart = it_period.msFrom;
            }
            was_provided = true;
            if (it_period.msTo == 0) {
                is_provided = true;
            }
            else if (it_period.msTo > msSunset) {
                msSunset = it_period.msTo;
            }
        }
    }
    if (is_provided) {
        msSunset = 0;
    }
    return was_provided;
}

bool CerItem::isTrustedAt (
        const uint64_t msTime
) const
{
    if (m_TrustedInit) return true;

    uint64_t start = 0, sunset = 0;
    if (!trustPeriod(start, sunset)) return false;
    const uint64_t time = (msTime > 0) ? msTime : TimeUtil::mtimeNow();
    return (time >= start) && ((sunset == 0) || (time < sunset));
}

bool CerItem::wasTrusted (void) const
{
    uint64_t start = 0, sunset = 0;
    return m_TrustedInit || trustPeriod(start, sunset);
}

bool CerItem::isTrustAnchorCandidate (void) const
{
    if (m_TrustedInit) return true;
    const std::shared_ptr<const TrustServices> services = getTrustServices();
    return services && !services->empty();
}

bool CerItem::hasActiveTrustService (
        const char* typeMark,
        const uint64_t msTime
) const
{
    const std::shared_ptr<const TrustServices> services = getTrustServices();
    if (!services) return false;
    for (const auto& it : *services) {
        if (it.type.find(typeMark) == std::string::npos) continue;
        const TrustService::Period* period = it.periodAt(msTime);
        if (period && TrustService::isActiveStatus(period->status)) return true;
    }
    return false;
}

uint64_t CerItem::expiredCertsSince (
        const uint64_t msTime
) const
{
    const std::shared_ptr<const TrustServices> services = getTrustServices();
    if (!services) return 0;
    for (const auto& it : *services) {
        const TrustService::Period* period = (it.isCa() || (it.type.find("Certstatus/") != std::string::npos)) ? it.periodAt(msTime) : nullptr;
        if (period && (period->msExpiredCertsSince > 0)) return period->msExpiredCertsSince;
    }
    return 0;
}

void CerItem::setTrustServices (
        const std::shared_ptr<const TrustServices>& trustServices
)
{
    //  The trust by a list is decided at a time (isTrustedAt): by the status of the services then
    std::atomic_store(&m_TrustServices, trustServices);
    //  A certificate of a trusted list is not a temporary one (see CerStore::removeMarkedCerts)
    if (trustServices) {
        m_MarkedToRemove = false;
    }
}

const TrustService::Period* TrustService::periodAt (const uint64_t msTime) const
{
    for (const auto& it : periods) {
        if ((msTime >= it.msFrom) && ((it.msTo == 0) || (msTime < it.msTo))) return &it;
    }
    return nullptr;
}

bool TrustService::isActiveStatus (const std::string& status)
{
    //  ETSI TS 119 612, 5.5.4 (granted, recognisedatnationallevel) and the statuses used before eIDAS
    return (status == "granted") || (status == "recognisedatnationallevel") || (status == "undersupervision") ||
        (status == "supervisionincessation") || (status == "accredited") || (status == "setbynationallaw");
}

bool TrustService::isCa (void) const
{
    //  "CA/QC", "CA/PKC", "National-CA/QC", "MR-CA/QC", "NationalRootCA-QC"
    return (type.find("CA/") != std::string::npos) || (type.find("RootCA") != std::string::npos);
}

bool TrustService::sameProvider (const TrustService& other) const
{
    if (listId != other.listId) return false;
    if (!tspId.empty() && !other.tspId.empty()) return (tspId == other.tspId);
    return !tspName.empty() && CertValidator::sameText(tspName, other.tspName);
}

void CerItem::setUniqueKeyId (
    const bool uniqueKeyId
)
{
    m_UniqueKeyId = uniqueKeyId;
}

int CerItem::verify (
        const CerItem* cerIssuer,
        VerifyStatus* verifyStatus
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!cerIssuer) return RET_OK;
    //  A trust anchor is not verified by a signature (RFC 5280, 6.1): the certificate is trusted itself
    if ((cerIssuer == this) && !m_SelfSigned && isTrustAnchorCandidate()) {
        if (verifyStatus) *verifyStatus = VerifyStatus::VALID;
        return RET_OK;
    }
    //  RFC 5280, 6.1.4 (n): "If a key usage extension is present, verify that the keyCertSign bit is set"
    const bool may_sign_certs = (cerIssuer->getKeyUsage() == 0) || cerIssuer->keyUsageByBit(KeyUsage_keyCertSign);
    std::string issuerKey((const char*)ba_get_buf_const(cerIssuer->getSpki()), ba_get_len(cerIssuer->getSpki()));
    issuerKey.push_back(may_sign_certs ? 1 : 0);
    if (m_VerifyIssuer != issuerKey) {
        m_VerifyError = verifySignatureBy(cerIssuer->getSpki());
        m_VerifyIssuer = issuerKey;
        switch (m_VerifyError) {
        case RET_OK:
            m_VerifyStatus = may_sign_certs ? VerifyStatus::VALID : VerifyStatus::VALID_WITHOUT_KEYUSAGE;
            break;
        case RET_VERIFY_FAILED:
            m_VerifyStatus = VerifyStatus::INVALID;
            break;
        default:
            m_VerifyStatus = VerifyStatus::FAILED;
            break;
        }
    }
    if (verifyStatus) *verifyStatus = m_VerifyStatus;
    return m_VerifyError;
}

int CerItem::verifySignatureBy (
        const ByteArray* baIssuerSpki
) const
{
    int ret = RET_OK;
    SmartBA sba_signparams, sba_signvalue, sba_tbs;
    string s_signalgo;

    X509Tbs_t* x509_tbs = (X509Tbs_t*)asn_decode_ba_with_alloc(get_X509Tbs_desc(), m_Encoded);
    if (!x509_tbs) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    if (!sba_tbs.set(ba_alloc_from_uint8(x509_tbs->tbsData.buf, x509_tbs->tbsData.size))) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    //  RFC 5280, 4.1.1.2: "This field MUST contain the same algorithm identifier as the signature field in the sequence
    //  tbsCertificate"; only that one is signed. The identifier is the algorithm with its parameters
    if (!Util::equalAlgorithmIdentifier(m_Cert->tbsCertificate.signature, m_Cert->signatureAlgorithm)) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    DO(Util::oidFromAsn1(&m_Cert->signatureAlgorithm.algorithm, s_signalgo));
    if (
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, s_signalgo.c_str()) ||
        oid_is_parent(OID_DSTU4145_WITH_GOST3411, s_signalgo.c_str())
    ) {
        DO(Util::bitStringEncapOctetFromAsn1(&m_Cert->signature, &sba_signvalue));
    }
    else {
        DO(asn_BITSTRING2ba(&m_Cert->signature, &sba_signvalue));
    }

    //  The parameters of the signature algorithm: RSASSA-PSS
    if (m_Cert->signatureAlgorithm.parameters) {
        (void)sba_signparams.set(ba_alloc_from_uint8(m_Cert->signatureAlgorithm.parameters->buf, (size_t)m_Cert->signatureAlgorithm.parameters->size));
    }
    ret = Verify::verifySignature(
        s_signalgo.c_str(),
        sba_tbs.get(),
        false,
        baIssuerSpki,
        sba_signvalue.get(),
        nullptr,
        sba_signparams.get()
    );

cleanup:
    asn_free(get_X509Tbs_desc(), x509_tbs);
    return ret;
}

int CerItem::checkValidity (
        const uint64_t validateTime
) const
{
    if ((m_NotBefore == 0) || (m_NotAfter == 0)) return RET_UAPKI_TIME_ERROR;

    if (m_NotBefore > validateTime) return RET_UAPKI_CERT_VALIDITY_NOT_BEFORE_ERROR;

    if (m_NotAfter < validateTime) return RET_UAPKI_CERT_VALIDITY_NOT_AFTER_ERROR;

    return RET_OK;
}

HashAlg CerItem::getOcspHashAlgo (void) const
{
    string s_signalgo;

    //  The hash algorithm the CA signed the certificate with: the CA supports it. A signature algorithm that names
    //  no hash algorithm by its identifier (RSASSA-PSS, EdDSA) or is not known - SHA-1, which every OCSP responder
    //  is to support (RFC 6960, 4.3)
    if (!m_Cert || (Util::oidFromAsn1(&m_Cert->signatureAlgorithm.algorithm, s_signalgo) != RET_OK)) return HASH_ALG_SHA1;
    const HashAlg hash_alg = hash_from_oid(s_signalgo.c_str());
    return (hash_alg != HASH_ALG_UNDEFINED) ? hash_alg : HASH_ALG_SHA1;
}

string CerItem::generateFileName (void) const
{
    //  The files of the certificates of one key are side by side; a part of the certId (64 bits of SHA-256 of the whole
    //  certificate) makes the name of every certificate its own, also when the issuer and the serial number are the same
    static const size_t KEYID_LEN = 8, CERTID_LEN = 16;
    return Util::baToHex(m_KeyId).substr(0, KEYID_LEN) + string("-") + Util::baToHex(m_CertId).substr(0, CERTID_LEN) + string(CER_EXT);
}

int CerItem::getIssuerAndSN (
        ByteArray** baIssuerAndSN
) const
{
    if (!baIssuerAndSN) return RET_UAPKI_INVALID_PARAMETER;
    *baIssuerAndSN = ba_copy_with_alloc(m_IssuerAndSN, 0, 0);
    return *baIssuerAndSN ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

bool CerItem::keyUsageByBit (
        const uint32_t bitNum
) const
{
    const uint32_t masked_bit = (uint32_t)(1 << bitNum);
    return ((m_KeyUsage & masked_bit) > 0);
}

bool CerItem::keyUsageAllowsSigning (void) const
{
    return (m_KeyUsage == 0) || keyUsageByBit(KeyUsage_digitalSignature) || keyUsageByBit(KeyUsage_nonRepudiation);
}


bool addCertIfUnique (
        vector<CerItem*>& cerItems,
        CerItem* cerItem
)
{
    if (!cerItem) return false;

    for (const auto& it : cerItems) {
        if (ba_cmp(cerItem->getCertId(), it->getCertId()) == 0) return false;
    }
    cerItems.push_back(cerItem);
    return true;
}

int calcKeyId (
        const HashAlg algoKeyId,
        const ByteArray* baPubkey,
        ByteArray** baKeyId
)
{
    int ret = RET_OK;
    const ByteArray* ref_ba = nullptr;
    ByteArray* ba_encappubkey = nullptr;

    CHECK_PARAM(baPubkey != nullptr);
    CHECK_PARAM(baKeyId != nullptr);

    switch (algoKeyId) {
    case HASH_ALG_DSTU7564_256:
    case HASH_ALG_GOST34311:
        DO(Util::encodeOctetString(baPubkey, &ba_encappubkey));
        ref_ba = ba_encappubkey;
        break;
    default:
        ref_ba = baPubkey;
    }

    DO(::hash(algoKeyId, ref_ba, baKeyId));

cleanup:
    ba_free(ba_encappubkey);
    return ret;
}

int encodeIssuerAndSN (
        const ByteArray* baIssuer,
        const ByteArray* baSerialNumber,
        ByteArray** baIssuerAndSN
)
{
    int ret = RET_OK;
    IssuerAndSerialNumber_t* issuer_and_sn = nullptr;

    if (!baIssuer || !baSerialNumber || !baIssuerAndSN) return RET_UAPKI_INVALID_PARAMETER;

    CHECK_NOT_NULL(issuer_and_sn = (IssuerAndSerialNumber_t*)calloc(1, sizeof(IssuerAndSerialNumber_t)));

    DO(asn_decode_ba(get_Name_desc(), &issuer_and_sn->issuer, baIssuer));
    DO(asn_ba2INTEGER(baSerialNumber, &issuer_and_sn->serialNumber));

    DO(asn_encode_ba(get_IssuerAndSerialNumber_desc(), issuer_and_sn, baIssuerAndSN));

cleanup:
    asn_free(get_IssuerAndSerialNumber_desc(), issuer_and_sn);
    return ret;
}

CerItem* findCertByCertId (
        const vector<CerItem*>& cerItems,
        const ByteArray* baCertId
)
{
    for (size_t i = 0; i < cerItems.size(); i++) {
        if (ba_cmp(baCertId, cerItems[i]->getCertId()) == 0) {
            return cerItems[i];
        }
    }
    return nullptr;
}

int issuerFromGeneralNames (
        const ByteArray* baEncoded,
        ByteArray** baIssuer
)
{
    int ret = RET_OK;
    GeneralNames_t* general_names = nullptr;
    bool is_found = false;

    if (!baEncoded || !baIssuer) return RET_UAPKI_INVALID_PARAMETER;

    CHECK_NOT_NULL(general_names = (GeneralNames_t*)asn_decode_ba_with_alloc(get_GeneralNames_desc(), baEncoded));

    for (int i = 0; i < general_names->list.count; i++) {
        GeneralName_t& general_name = *general_names->list.array[i];
        if (general_name.present == GeneralName_PR_directoryName) {
            DO(asn_encode_ba(get_Name_desc(), &general_name.choice.directoryName, baIssuer));
            is_found = true;
            break;
        }
    }

    if (!is_found) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }

cleanup:
    asn_free(get_GeneralNames_desc(), general_names);
    return ret;
}

int issuerToGeneralNames (
        const ByteArray* baIssuer,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    GeneralName_t* general_name = nullptr;
    GeneralNames_t* general_names = nullptr;

    if (!baIssuer || !baEncoded) return RET_UAPKI_INVALID_PARAMETER;

    ASN_ALLOC_TYPE(general_name, GeneralName_t);
    general_name->present = GeneralName_PR_directoryName;
    DO(asn_decode_ba(get_Name_desc(), &general_name->choice.directoryName, baIssuer));

    ASN_ALLOC_TYPE(general_names, GeneralNames_t);
    DO(ASN_SET_ADD(&general_names->list, (void*)general_name));
    general_name = nullptr;

    DO(asn_encode_ba(get_GeneralNames_desc(), general_names, baEncoded));

cleanup:
    asn_free(get_GeneralName_desc(), general_name);
    asn_free(get_GeneralNames_desc(), general_names);
    return ret;
}

int keyIdFromSID (
        const ByteArray* baEncoded,
        ByteArray** baKeyId
)
{
    int ret = RET_OK;
    SignerIdentifier_t* sid = nullptr;

    if ((ba_get_len(baEncoded) < 3) || !baKeyId) return RET_UAPKI_INVALID_PARAMETER;

    CHECK_NOT_NULL(sid = (SignerIdentifier_t*)asn_decode_ba_with_alloc(get_SignerIdentifier_desc(), baEncoded));
    if (sid->present == SignerIdentifier_PR_subjectKeyIdentifier) {
        DO(asn_OCTSTRING2ba(&sid->choice.subjectKeyIdentifier, baKeyId));
    }
    else {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }

cleanup:
    asn_free(get_SignerIdentifier_desc(), sid);
    return ret;
}

int keyIdToSID (
        const ByteArray* baKeyId,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    SignerIdentifier_t* sid = nullptr;

    if ((ba_get_len(baKeyId) == 0) || !baEncoded) return RET_UAPKI_INVALID_PARAMETER;

    ASN_ALLOC_TYPE(sid, SignerIdentifier_t);
    sid->present = SignerIdentifier_PR_subjectKeyIdentifier;
    DO(asn_ba2OCTSTRING(baKeyId, &sid->choice.subjectKeyIdentifier));

    DO(asn_encode_ba(get_SignerIdentifier_desc(), sid, baEncoded));

cleanup:
    asn_free(get_SignerIdentifier_desc(), sid);
    return ret;
}

int parseCert (
        const ByteArray* baEncoded,
        CerItem** cerItem
)
{
    if (!baEncoded || !cerItem) return RET_UAPKI_INVALID_PARAMETER;

    Certificate_t* cert = (Certificate_t*)asn_decode_ba_with_alloc(get_Certificate_desc(), baEncoded);
    if (!cert || !cert->tbsCertificate.extensions) {
        asn_free(get_Certificate_desc(), cert);
        return RET_UAPKI_INVALID_STRUCT;
    }

    int ret = RET_OK;
    TBSCertificate_t& tbs = cert->tbsCertificate;
    Extensions_t* extns = tbs.extensions;
    SmartBA sba_authoritykeyid;
    SmartBA sba_certid, sba_issuerandsn;
    SmartBA sba_encoded;
    SmartBA sba_issuer;
    SmartBA sba_keyid;
    SmartBA sba_keyid2;
    SmartBA sba_pubkey;
    SmartBA sba_serialnum;
    SmartBA sba_spki;
    SmartBA sba_subject;
    CerItem* cer_item = nullptr;
    HashAlg algo_keyid = HASH_ALG_SHA1;
    string s_keyalgo;
    uint64_t not_after = 0, not_before = 0;
    uint32_t key_usage = 0;
    CertExtKeyUsage cert_extkeyusage;
    CerItem::Uris uris;
    bool is_dstu, is_selfsigned;
    bool has_authoritykeyid = false;
    size_t sn_shift = 0;

    DO(asn_INTEGER2ba(&tbs.serialNumber, &sba_serialnum));
    DO(asn_encode_ba(get_Name_desc(), &tbs.issuer, &sba_issuer));
    DO(Util::pkixTimeFromAsn1(&tbs.validity.notBefore, not_before));
    DO(Util::pkixTimeFromAsn1(&tbs.validity.notAfter, not_after));
    DO(asn_encode_ba(get_Name_desc(), &tbs.subject, &sba_subject));
    DO(asn_encode_ba(get_SubjectPublicKeyInfo_desc(), &tbs.subjectPublicKeyInfo, &sba_spki));
    DO(Util::oidFromAsn1(&tbs.subjectPublicKeyInfo.algorithm.algorithm, s_keyalgo));
    sn_shift = integer_canonical_shift(tbs.serialNumber);
    if (sn_shift > 0) {
        tbs.serialNumber.size -= (int)sn_shift;
        memmove(tbs.serialNumber.buf, tbs.serialNumber.buf + sn_shift, (size_t)tbs.serialNumber.size);
    }
    DO(encode_issuer_and_sn(sba_issuer.get(), tbs.serialNumber, &sba_issuerandsn));
    DO(::hash(HASH_ALG_SHA256, baEncoded, &sba_certid));
    DO(asn_BITSTRING2ba(&tbs.subjectPublicKeyInfo.subjectPublicKey, &sba_pubkey));

    is_dstu = DstuNS::isDstu4145family(s_keyalgo);
    ret = ExtensionHelper::getSubjectKeyId(extns, &sba_keyid);
    if (ret == RET_OK) {
        if (is_dstu) {
            // if calcKeyId(GOST34311) equal subjectKeyId then algo_keyid set old-keyId-algo(GOST34311) else - new-keyId-algo(DSTU7564_256)
            DO(::hash(HASH_ALG_GOST34311, sba_pubkey.get(), &sba_keyid2));
            algo_keyid = (ba_cmp(sba_keyid.get(), sba_keyid2.get()) == 0) ? HASH_ALG_GOST34311 : HASH_ALG_DSTU7564_256;
        }
    }
    else {
        if (ret == RET_UAPKI_EXTENSION_NOT_PRESENT) {
            if (is_dstu) {
                algo_keyid = HASH_ALG_GOST34311;
            }
            // Note: use hash() instead calcKeyId() because calcKeyId() required unwrapped publicKey value
            DO(::hash(algo_keyid, sba_pubkey.get(), &sba_keyid));
            ret = RET_OK;
        }
        else {
            SET_ERROR(ret);
        }
    }

    ret = ExtensionHelper::getKeyUsage(extns, key_usage);
    if (ret != RET_OK) {
        if (ret == RET_UAPKI_EXTENSION_NOT_PRESENT) {
            key_usage = 0;
            ret = RET_OK;
        }
        else {
            SET_ERROR(ret);
        }
    }
    DO(basicconstrains_from_extns(extns, cert_extkeyusage));
    DO(extkeyusage_from_extns(extns, cert_extkeyusage));
    //  Required attribute authorityKeyIdentifier
    ret = ExtensionHelper::getAuthorityKeyId(extns, &sba_authoritykeyid);
    has_authoritykeyid = (ret == RET_OK);
    if (ret == RET_UAPKI_EXTENSION_NOT_PRESENT) {
        if (!sba_authoritykeyid.set(ba_alloc_from_uint8(sba_keyid.buf(), sba_keyid.size()))) {
            SET_ERROR(RET_UAPKI_GENERAL_ERROR);
        }
    }
    if (cert_extkeyusage.isOcsp()) {
        //  RFC 6960, 4.2.2.2.1: only for an authorized responder, "the value of the extension SHALL be NULL"
        SmartBA sba_tmpvalue;
        if (
            (Util::extnValueFromExtensions(extns, OID_PKIX_OcspNoCheck, nullptr, &sba_tmpvalue) == RET_OK) &&
            (sba_tmpvalue.size() == 2) && (sba_tmpvalue.buf()[0] == 0x05) && (sba_tmpvalue.buf()[1] == 0x00)
        ) {
            cert_extkeyusage.set(ExtKeyUsageMask::OCSP_NO_CHECK);
        }
    }

    is_selfsigned = (ba_cmp(sba_keyid.get(), sba_authoritykeyid.get()) == 0) &&
        (ba_cmp(sba_subject.get(), sba_issuer.get()) == 0);

    DO(scan_and_parse_uris(*extns, uris));

    if (!sba_encoded.set(ba_copy_with_alloc(baEncoded, 0, 0))) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    cer_item = new CerItem();
    if (!cer_item) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    cer_item->m_Encoded = sba_encoded.pop();
    cer_item->m_Cert = cert;
    cer_item->m_AuthorityKeyId = sba_authoritykeyid.pop();
    cer_item->m_AuthorityKeyIdExtn = has_authoritykeyid;
    cer_item->m_CertId = sba_certid.pop();
    cer_item->m_IssuerAndSN = sba_issuerandsn.pop();
    cer_item->m_KeyAlgo = s_keyalgo;
    cer_item->m_SerialNumber = sba_serialnum.pop();
    cer_item->m_KeyId = sba_keyid.pop();
    cer_item->m_Issuer = sba_issuer.pop();
    cer_item->m_Subject = sba_subject.pop();
    cer_item->m_Spki = sba_spki.pop();
    cer_item->m_AlgoKeyId = algo_keyid;
    cer_item->m_NotBefore = not_before;
    cer_item->m_NotAfter = not_after;
    cer_item->m_KeyUsage = key_usage;
    cer_item->m_CertExtKeyUsage = cert_extkeyusage;
    cer_item->m_PublicKeySize = publickey_size(sba_pubkey.size(), is_dstu);
    cer_item->m_SelfSigned = is_selfsigned;
    cer_item->m_UnknownCriticalExtension = Util::hasUnknownCriticalExtension(extns, KNOWN_EXTENSIONS);
    for (const char* oid_extn : { OID_PKIX_OcspNoCheck, OID_ETSI_EXT_VALASSURED_ST_CERTS, OID_X509v3_NoRevAvail }) {
        SmartBA sba_tmpvalue;
        if (Util::extnValueFromExtensions(extns, oid_extn, nullptr, &sba_tmpvalue) == RET_OK) {
            if (oid_is_equal(oid_extn, OID_PKIX_OcspNoCheck)) {
                cer_item->m_OcspNoCheckExtn = true;
                continue;
            }
            if (oid_is_equal(oid_extn, OID_X509v3_NoRevAvail)) {
                cer_item->m_NoRevAvailExtn = true;
                cer_item->m_NoRevAvailMisused = cert_extkeyusage.isCa() || has_ocsp_access(extns) ||
                    Util::extensionFromExtensions(extns, OID_X509v3_CRLDistributionPoints) ||
                    Util::extensionFromExtensions(extns, OID_X509v3_FreshestCRL);
                if (cer_item->m_NoRevAvailMisused) continue;
            }
            cer_item->m_NoRevocationCheck = true;
        }
    }
    cer_item->m_Uris = uris;

    cert = nullptr;

    *cerItem = cer_item;
#ifdef DEBUG_CERITEM_INFO
    debug_ceritem_info(*cer_item);
#endif
    cer_item = nullptr;

cleanup:
    asn_free(get_Certificate_desc(), cert);
    delete cer_item;
    return ret;
}

int parseIssuerAndSN (
        const ByteArray* baEncoded,
        ByteArray** baIssuer,
        ByteArray** baSerialNumber
)
{
    int ret = RET_OK;
    IssuerAndSerialNumber_t* issuer_and_sn = nullptr;
    SmartBA sba_issuer, sba_serialnumber;

    if ((ba_get_len(baEncoded) < 3) || !baIssuer || !baSerialNumber) return RET_UAPKI_INVALID_PARAMETER;

    issuer_and_sn = (IssuerAndSerialNumber_t*)asn_decode_ba_with_alloc(get_IssuerAndSerialNumber_desc(), baEncoded);
    if (!issuer_and_sn) return RET_UAPKI_INVALID_PARAMETER;

    DO(asn_encode_ba(get_Name_desc(), &issuer_and_sn->issuer, &sba_issuer));
    DO(asn_INTEGER2ba(&issuer_and_sn->serialNumber, &sba_serialnumber));
    *baIssuer = sba_issuer.pop();
    *baSerialNumber = sba_serialnumber.pop();

cleanup:
    asn_free(get_IssuerAndSerialNumber_desc(), issuer_and_sn);
    return ret;
}

int parseSID (
        const ByteArray* baEncoded,
        ByteArray** baIssuer,
        ByteArray** baSerialNumber,
        ByteArray** baKeyId
)
{
    int ret = RET_OK;
    SignerIdentifier_t* sid = nullptr;
    SmartBA sba_issuer, sba_serialnumber;

    if ((ba_get_len(baEncoded) < 3) || !baIssuer || !baSerialNumber || !baKeyId) return RET_UAPKI_INVALID_PARAMETER;

    CHECK_NOT_NULL(sid = (SignerIdentifier_t*)asn_decode_ba_with_alloc(get_SignerIdentifier_desc(), baEncoded));
    switch (sid->present) {
    case SignerIdentifier_PR_issuerAndSerialNumber:
        DO(asn_encode_ba(get_Name_desc(), &sid->choice.issuerAndSerialNumber.issuer, &sba_issuer));
        DO(asn_INTEGER2ba(&sid->choice.issuerAndSerialNumber.serialNumber, &sba_serialnumber));
        *baIssuer = sba_issuer.pop();
        *baSerialNumber = sba_serialnumber.pop();
        break;
    case SignerIdentifier_PR_subjectKeyIdentifier:
        DO(asn_OCTSTRING2ba(&sid->choice.subjectKeyIdentifier, baKeyId));
        break;
    default:
        break;
    }

cleanup:
    asn_free(get_SignerIdentifier_desc(), sid);
    return ret;
}

ValidationType validationTypeFromStr (
        const string& validationType
)
{
    ValidationType rv_type = ValidationType::UNDEFINED;
    if (validationType.empty() || (validationType == string("NONE"))) {
        rv_type = ValidationType::NONE;
    }
    else if (validationType == string("CHAIN")) {
        rv_type = ValidationType::CHAIN;
    }
    else if (validationType == string("CRL")) {
        rv_type = ValidationType::CRL;
    }
    else if (validationType == string("OCSP")) {
        rv_type = ValidationType::OCSP;
    }
    return rv_type;
}

const char* verifyStatusToStr (
        const VerifyStatus status
)
{
    static const char* VERIFY_STATUS_STRINGS[6] = {
        "UNDEFINED",
        "INDETERMINATE",
        "FAILED",
        "INVALID",
        "VALID WITHOUT KEYUSAGE",
        "VALID"
    };
    return VERIFY_STATUS_STRINGS[((uint32_t)status < 6) ? (uint32_t)status : 0];
}


}   //  end namespace Cert

}   //  end namespace UapkiNS
