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

#define FILE_MARKER "uapki/crl-item.cpp"

#include <algorithm>
#include <map>
#include <string.h>
#include <iterator>
#include "crl-item.h"
#include "ba-utils.h"
#include "dirent-internal.h"
#include "extension-helper.h"
#include "macros-internal.h"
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

namespace Crl {


static const char* CERT_STATUS_STRINGS[4] = {
    "UNDEFINED", "GOOD", "REVOKED", "UNKNOWN"
};

static const char* CRL_REASON_STRINGS[12] = {
    "UNDEFINED", "UNSPECIFIED", "KEY_COMPROMISE", "CA_COMPROMISE", "AFFILIATION_CHANGED",
    "SUPERSEDED", "CESSATION_OF_OPERATION", "CERTIFICATE_HOLD", "", "REMOVE_FROM_CRL",
    "PRIVILEGE_WITHDRAWN", "AA_COMPROMISE"
};


static int add_revokedcert (
        const uint8_t* bufEncoded,
        size_t lenEncoded,
        size_t offset,
        vector<const RevokedCertItem*>& revokedItems
)
{
    if (offset >= lenEncoded) return RET_UAPKI_INVALID_STRUCT;

    bufEncoded += offset;
    lenEncoded -= offset;

    uint32_t tag;
    size_t hlen, vlen;
    bool ok = Util::decodeAsn1Header(bufEncoded, lenEncoded, tag, hlen, vlen);
    if (!ok || (tag != 0x30) || (hlen + vlen > lenEncoded)) return RET_UAPKI_INVALID_STRUCT;

    RevokedCertificate_t* revoked_cert = (RevokedCertificate_t*)asn_decode_with_alloc(get_RevokedCertificate_desc(), bufEncoded, hlen + vlen);
    if (!revoked_cert) return RET_UAPKI_INVALID_STRUCT;

    int ret = RET_OK;
    uint64_t invalidity_date = 0, revocation_date = 0;
    UapkiNS::CrlReason crl_reason = UapkiNS::CrlReason::UNDEFINED;
    const RevokedCertItem* revcert_item = nullptr;

    DO(Util::pkixTimeFromAsn1(&revoked_cert->revocationDate, revocation_date));
    if (revoked_cert->crlEntryExtensions) {
        uint32_t u32_crlreason = 0;
        ret = ExtensionHelper::getCrlReason(revoked_cert->crlEntryExtensions, u32_crlreason);
        if (ret == RET_OK) {
            crl_reason = (UapkiNS::CrlReason)u32_crlreason;
        }
        //  An entry without reasonCode (RFC 5280, 5.3.1: the extension is optional) is a revoked certificate as well
        ret = RET_OK;
        (void)ExtensionHelper::getCrlInvalidityDate(revoked_cert->crlEntryExtensions, invalidity_date);
    }

    revcert_item = new RevokedCertItem(revocation_date, crl_reason, invalidity_date);
    if (revcert_item) {
        revokedItems.push_back(revcert_item);
    }

cleanup:
    asn_free(get_RevokedCertificate_desc(), revoked_cert);
    return ret;
}   //  add_revokedcert

static int encode_crlid (
        const TBSCertListAlt_t& tbs,
        const ByteArray* baCrlNumber,
        ByteArray** baIssuerAndSN
)
{
    int ret = RET_OK;
    IssuerAndSerialNumber_t* issuer_and_sn = (IssuerAndSerialNumber_t*)calloc(1, sizeof(IssuerAndSerialNumber_t));
    if (!issuer_and_sn) return RET_UAPKI_GENERAL_ERROR;

    DO(asn_copy(get_Name_desc(), &tbs.issuer, &issuer_and_sn->issuer));
    DO(asn_ba2INTEGER(baCrlNumber, &issuer_and_sn->serialNumber));

    DO(asn_encode_ba(get_IssuerAndSerialNumber_desc(), issuer_and_sn, baIssuerAndSN));

cleanup:
    asn_free(get_IssuerAndSerialNumber_desc(), issuer_and_sn);
    return ret;
}   //  encode_crlid

static int encode_crlidentifier (
        const TBSCertListAlt_t& tbs,
        const ByteArray* baCrlNumber,
        ByteArray** baCrlIdentifier
)
{
    int ret = RET_OK;
    CrlIdentifier_t* crl_identifier = nullptr;
    ByteArray* ba_crlissuedtime = nullptr;

    CHECK_NOT_NULL(crl_identifier = (CrlIdentifier_t*)calloc(1, sizeof(CrlIdentifier_t)));

    DO(asn_copy(get_Name_desc(), &tbs.issuer, &crl_identifier->crlissuer));
    switch (tbs.thisUpdate.present) {
    case PKIXTime_PR_utcTime:
        DO(asn_OCTSTRING2ba(&tbs.thisUpdate.choice.utcTime, &ba_crlissuedtime));
        DO(asn_ba2OCTSTRING(ba_crlissuedtime, &crl_identifier->crlIssuedTime));
        break;
    case PKIXTime_PR_generalTime:
        DO(asn_OCTSTRING2ba(&tbs.thisUpdate.choice.generalTime, &ba_crlissuedtime));
        DO(asn_bytes2OCTSTRING(&crl_identifier->crlIssuedTime, ba_get_buf_const(ba_crlissuedtime) + 2, ba_get_len(ba_crlissuedtime) - 2));
        break;
    default:
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    if (baCrlNumber) {
        CHECK_NOT_NULL(crl_identifier->crlNumber = (INTEGER_t*)calloc(1, sizeof(INTEGER_t)));
        DO(asn_ba2INTEGER(baCrlNumber, crl_identifier->crlNumber));
    }

    DO(asn_encode_ba(get_CrlIdentifier_desc(), crl_identifier, baCrlIdentifier));

cleanup:
    asn_free(get_CrlIdentifier_desc(), crl_identifier);
    ba_free(ba_crlissuedtime);
    return ret;
}   //  encode_crlidentifier

//  The entries of the certificate. The serial numbers are compared as numbers: a CA may write one with extra leading octets, also a
//  negative one (RFC 5280, 4.1.2.2)
static vector<size_t> find_equal_sn (
        const uint8_t* bufEncoded,
        const size_t lenEncoded,
        const INTEGER_t& serialNumber,
        const vector<RevokedCertOffset>& revokedCertOffsets
)
{
    vector<size_t> rv_offsets;
    for (const auto& it : revokedCertOffsets) {
        const uint8_t* buf = bufEncoded + it.offsetSn;
        const size_t len = lenEncoded - it.offsetSn;
        uint32_t tag = 0;
        size_t hlen = 0, vlen = 0;
        if (!Util::decodeAsn1Header(buf, len, tag, hlen, vlen) || (tag != 0x02) || (hlen + vlen > len)) continue;

        buf += hlen;
        while ((vlen > 1) && (((buf[0] == 0x00) && (buf[1] < 0x80)) || ((buf[0] == 0xff) && (buf[1] >= 0x80)))) {
            buf++;
            vlen--;
        }
        if ((vlen == (size_t)serialNumber.size) && (memcmp(buf, serialNumber.buf, vlen) == 0)) {
            rv_offsets.push_back(it.offset);
        }
    }
    return rv_offsets;
}   //  find_equal_sn


CrlItem::CrlItem (
        const Type iType
)
    : m_Version(0)
    , m_Type(iType)
    , m_Encoded(nullptr)
    , m_TbsCrl(nullptr)
    , m_CrlId(nullptr)
    , m_Fingerprint(nullptr)
    , m_Issuer(nullptr)
    , m_SignHashAlgo(HASH_ALG_UNDEFINED)
    , m_ThisUpdate(0)
    , m_NextUpdate(0)
    , m_ExpiredCertsOnCrl(0)
    , m_AuthorityKeyId(nullptr)
    , m_CrlNumber(nullptr)
    , m_DeltaCrl(nullptr)
    , m_UnknownCriticalExtension(false)
    , m_StatusSign(Cert::VerifyStatus::UNDEFINED)
    , m_VerifyError(RET_OK)
    , m_CrlIdentifier(nullptr)
    , m_Actuality(Actuality::UNDEFINED)
    , m_MarkedToRemove(false)
{}

CrlItem::~CrlItem (void)
{
    ba_free((ByteArray*)m_Encoded);
    asn_free(get_TBSCertListAlt_desc(), (TBSCertListAlt_t*)m_TbsCrl);
    ba_free((ByteArray*)m_CrlId);
    ba_free((ByteArray*)m_Fingerprint);
    ba_free((ByteArray*)m_Issuer);
    m_ThisUpdate = 0;
    m_NextUpdate = 0;
    ba_free((ByteArray*)m_AuthorityKeyId);
    ba_free((ByteArray*)m_CrlNumber);
    ba_free((ByteArray*)m_DeltaCrl);
    m_StatusSign = Cert::VerifyStatus::UNDEFINED;
    ba_free((ByteArray*)m_CrlIdentifier);
    for (auto& it : m_CrlHashes) {
        delete it;
    }
}

int CrlItem::generateHash (
        const UapkiNS::AlgorithmIdentifier& aidDigest,
        const UapkiNS::OtherHash** crlHash
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!aidDigest.isPresent() || !crlHash) return RET_UAPKI_INVALID_PARAMETER;

    for (const auto& it : m_CrlHashes) {
        if (it->hashAlgorithm.algorithm == aidDigest.algorithm) {
            *crlHash = it;
            return RET_OK;
        }
    }

    const HashAlg hash_alg = hash_from_oid(aidDigest.algorithm.c_str());
    if (hash_alg == HashAlg::HASH_ALG_UNDEFINED) return RET_UAPKI_UNSUPPORTED_ALG;

    SmartBA sba_hashvalue;
    const int ret = ::hash(hash_alg, m_Encoded, &sba_hashvalue);
    if (ret != RET_OK) return ret;

    UapkiNS::OtherHash* crl_hash = new UapkiNS::OtherHash();
    if (!crl_hash) return RET_UAPKI_GENERAL_ERROR;
    
    if (!crl_hash->hashAlgorithm.copy(aidDigest)) {
        delete crl_hash;
        return RET_UAPKI_GENERAL_ERROR;
    }
    crl_hash->baHashValue = sba_hashvalue.pop();

    m_CrlHashes.push_back(crl_hash);
    *crlHash = crl_hash;
    return RET_OK;
}

int CrlItem::saveToFile (const string& dirName)
{
    lock_guard<mutex> lock(m_Mutex);

    const string s_fullpath = dirName + m_FileName;
    return ba_to_file(m_Encoded, s_fullpath.c_str());
}

void CrlItem::setActuality (
        const Actuality actuality
)
{
    m_Actuality = actuality;
}

bool CrlItem::setFileName (
        const string& fileName
)
{
    lock_guard<mutex> lock(m_Mutex);

    m_FileName = fileName;
    return (!m_FileName.empty());
}

int CrlItem::verify (
        const Cert::CerItem* cerCrlSigner,
        const bool force
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!cerCrlSigner) return RET_OK;
    const std::string issuerKey((const char*)ba_get_buf_const(cerCrlSigner->getSpki()),
                               ba_get_len(cerCrlSigner->getSpki()));
    if (!force && (m_VerifyIssuer == issuerKey)) return m_VerifyError;
    Cert::VerifyStatus status = Cert::VerifyStatus::FAILED;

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

    DO(Util::oidFromAsn1(&x509_tbs->signAlgo.algorithm, s_signalgo));
    if (
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, s_signalgo.c_str()) ||
        oid_is_parent(OID_DSTU4145_WITH_GOST3411, s_signalgo.c_str())
    ) {
        DO(Util::bitStringEncapOctetFromAsn1(&x509_tbs->signValue, &sba_signvalue));
    }
    else {
        DO(asn_BITSTRING2ba(&x509_tbs->signValue, &sba_signvalue));
    }

    //  The parameters of the signature algorithm: RSASSA-PSS
    if (x509_tbs->signAlgo.parameters) {
        (void)sba_signparams.set(ba_alloc_from_uint8(x509_tbs->signAlgo.parameters->buf, (size_t)x509_tbs->signAlgo.parameters->size));
    }
    ret = Verify::verifySignature(
        s_signalgo.c_str(),
        sba_tbs.get(),
        false,
        cerCrlSigner->getSpki(),
        sba_signvalue.get(),
        nullptr,
        sba_signparams.get()
    );
    switch (ret) {
    case RET_OK:
        status = Cert::VerifyStatus::VALID;
        break;
    case RET_VERIFY_FAILED:
        status = Cert::VerifyStatus::INVALID;
        break;
    default:
        status = Cert::VerifyStatus::FAILED;
        break;
    }

cleanup:
    m_VerifyIssuer = issuerKey;
    m_VerifyError = ret;
    //  Verified once, it stays so: the next certificate that is tried may only pretend to be the signer
    if (m_StatusSign.load() != Cert::VerifyStatus::VALID) {
        m_StatusSign.store(status);
    }
    asn_free(get_X509Tbs_desc(), x509_tbs);
    return ret;
}

string CrlItem::generateFileName (void) const
{
    string rv_s;
    const string s_authkeyid = Util::baToHex(m_AuthorityKeyId);
    const string s_crlnumber = Util::baToHex(m_CrlNumber);
    if (s_authkeyid.empty() || s_crlnumber.empty()) return rv_s;

    string s_crltype;
    switch (m_Type) {
    case Type::FULL:  s_crltype = "-full-";  break;
    case Type::DELTA: s_crltype = "-delta-"; break;
    default:          s_crltype = "-";       break;
    }

    string s_segment;
    if (m_Idp.present) {
        //  FNV-1a of issuingDistributionPoint: stable between builds and platforms
        uint32_t h = 2166136261u;
        for (const unsigned char c : m_Idp.encoded) {
            h = (h ^ c) * 16777619u;
        }
        static const char HEX[] = "0123456789ABCDEF";
        for (int shift = 28; shift >= 0; shift -= 4) {
            s_segment.push_back(HEX[(h >> shift) & 0x0F]);
        }
        s_segment.push_back('-');
    }

    rv_s = s_authkeyid + s_crltype + s_segment + s_crlnumber + string(CRL_EXT);
    return rv_s;
}

bool CrlItem::coversCert (
        const Cert::CerItem* cerSubject
) const
{
    if (!cerSubject) return false;
    //  RFC 5280, 5.2: "the application MUST NOT use that CRL to determine the status of certificates". The entries are not
    //  looked through for their critical extensions: a CRL may have hundreds of thousands of them
    if (m_UnknownCriticalExtension) return false;
    if (!m_Idp.present) return true;    //  A complete CRL of the issuer

    if (m_Idp.indirectCrl || m_Idp.onlySomeReasons || m_Idp.onlyContainsAttributeCerts) return false;

    const bool is_ca = cerSubject->getCertExtKeyUsage().isCa();
    if (m_Idp.onlyContainsUserCerts && is_ca) return false;
    if (m_Idp.onlyContainsCaCerts && !is_ca) return false;

    if (m_Idp.nameRelativeToCrlIssuer) return false;
    if (!m_Idp.hasDistributionPoint) return true;   //  The segment is only by the kind

    //  One of the distribution points of the certificate is the one of this CRL. A point named another way than by a URI
    //  is not compared: it is not known that the certificate belongs to its segment
    //  A delta CRL has the point of the full one (RFC 5280, 5.2.4); some CAs write its own address (freshestCRL) there
    const auto is_of_cert = [this](const vector<string>& uris) {
        return std::any_of(uris.begin(), uris.end(), [this](const string& it) {
            return (std::find(m_Idp.uris.begin(), m_Idp.uris.end(), it) != m_Idp.uris.end());
        });
    };
    return is_of_cert(cerSubject->getUris().fullCrl) || ((m_Type == Type::DELTA) && is_of_cert(cerSubject->getUris().deltaCrl));
}

//  IssuingDistributionPoint ::= SEQUENCE {
//      distributionPoint [0] DistributionPointName OPTIONAL, onlyContainsUserCerts [1] BOOLEAN DEFAULT FALSE,
//      onlyContainsCACerts [2] BOOLEAN DEFAULT FALSE, onlySomeReasons [3] ReasonFlags OPTIONAL,
//      indirectCRL [4] BOOLEAN DEFAULT FALSE, onlyContainsAttributeCerts [5] BOOLEAN DEFAULT FALSE }
static int parse_idp (
        const ByteArray* baEncoded,
        CrlItem::IssuingDistributionPoint& idp
)
{
    const uint8_t* buf = ba_get_buf_const(baEncoded);
    size_t len = ba_get_len(baEncoded);
    uint32_t tag = 0;
    size_t hlen = 0, vlen = 0;

    if (!buf || !Util::decodeAsn1Header(buf, len, tag, hlen, vlen) || (tag != 0x30) || (hlen + vlen != len)) return RET_UAPKI_INVALID_STRUCT;
    idp.present = true;
    idp.encoded.assign((const char*)buf, len);
    buf += hlen;
    len = vlen;

    while (len > 0) {
        if (!Util::decodeAsn1Header(buf, len, tag, hlen, vlen) || (hlen + vlen > len)) return RET_UAPKI_INVALID_STRUCT;
        const uint8_t* value = buf + hlen;
        const bool is_true = (vlen == 1) && (value[0] != 0);
        switch (tag) {
        case 0xA0: {
            DistributionPointName_t* dp_name = (DistributionPointName_t*)asn_decode_with_alloc(get_DistributionPointName_desc(), value, vlen);
            if (!dp_name) return RET_UAPKI_INVALID_STRUCT;
            idp.hasDistributionPoint = true;
            if (dp_name->present == DistributionPointName_PR_fullName) {
                for (int i = 0; i < dp_name->choice.fullName.list.count; i++) {
                    const GeneralName_t* general_name = dp_name->choice.fullName.list.array[i];
                    if ((general_name->present == GeneralName_PR_uniformResourceIdentifier) &&
                        (general_name->choice.uniformResourceIdentifier.size > 0)) {
                        idp.uris.push_back(string(
                            (const char*)general_name->choice.uniformResourceIdentifier.buf,
                            (size_t)general_name->choice.uniformResourceIdentifier.size
                        ));
                    }
                }
            }
            else {
                idp.nameRelativeToCrlIssuer = true;
            }
            asn_free(get_DistributionPointName_desc(), dp_name);
            break;
        }
        case 0x81: idp.onlyContainsUserCerts = is_true; break;
        case 0x82: idp.onlyContainsCaCerts = is_true; break;
        case 0x83: idp.onlySomeReasons = true; break;
        case 0x84: idp.indirectCrl = is_true; break;
        case 0x85: idp.onlyContainsAttributeCerts = is_true; break;
        default: return RET_UAPKI_INVALID_STRUCT;
        }
        buf += hlen + vlen;
        len -= hlen + vlen;
    }
    return RET_OK;
}

int CrlItem::parsedRevokedCert (
        const size_t index,
        ByteArray** baSerialNumber,
        uint64_t& revocationDate,
        UapkiNS::CrlReason& crlReason,
        uint64_t& invalidityDate
) const
{
    if (index >= m_RevokedCertOffsets.size()) return RET_UAPKI_INVALID_PARAMETER;

    const uint8_t* buf = m_TbsCrl->revokedCertificates.buf + m_RevokedCertOffsets[index].offset;
    uint32_t tag;
    size_t hlen, vlen;

    if (!Util::decodeAsn1Header(buf, 6, tag, hlen, vlen)) return RET_UAPKI_INVALID_STRUCT;

    int ret = RET_OK;
    RevokedCertificate_t* revoked_cert = (RevokedCertificate_t*)asn_decode_with_alloc(get_RevokedCertificate_desc(), buf, hlen + vlen);
    if (!revoked_cert) return RET_UAPKI_INVALID_STRUCT;

    revocationDate = invalidityDate = 0;
    crlReason = UapkiNS::CrlReason::UNDEFINED;

    DO(asn_INTEGER2ba(&revoked_cert->userCertificate, baSerialNumber));
    DO(Util::pkixTimeFromAsn1(&revoked_cert->revocationDate, revocationDate));

    if (revoked_cert->crlEntryExtensions) {
        uint32_t u32_crlreason = 0;
        ret = ExtensionHelper::getCrlReason(revoked_cert->crlEntryExtensions, u32_crlreason);
        if (ret == RET_OK) {
            crlReason = (CrlReason)u32_crlreason;
        }
        ret = RET_OK;
        (void)ExtensionHelper::getCrlInvalidityDate(revoked_cert->crlEntryExtensions, invalidityDate);
    }

cleanup:
    asn_free(get_RevokedCertificate_desc(), revoked_cert);
    return ret;
}

int CrlItem::revokedCerts (
        const Cert::CerItem* cerSubject,
        vector<const RevokedCertItem*>& revokedItems
)
{
    if (!cerSubject) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    if (m_RevokedCertOffsets.empty()) return RET_OK;

    const vector<size_t> offsets = find_equal_sn(
        m_TbsCrl->revokedCertificates.buf,
        (size_t)m_TbsCrl->revokedCertificates.size,
        cerSubject->getCert()->tbsCertificate.serialNumber,
        m_RevokedCertOffsets
    );
    for (const auto& it : offsets) {
        DO(add_revokedcert(
            m_TbsCrl->revokedCertificates.buf,
            (size_t)m_TbsCrl->revokedCertificates.size,
            it,
            revokedItems
        ));
    }

cleanup:
    return ret;
}



const char* certStatusToStr (
        const UapkiNS::CertStatus status
)
{
    int32_t idx = (int32_t)status + 1;
    return CERT_STATUS_STRINGS[(idx < 4) ? idx : 0];
}

const char* crlReasonToStr (
        const UapkiNS::CrlReason reason
)
{
    int32_t idx = (int32_t)reason + 1;
    return CRL_REASON_STRINGS[(idx < 12) ? idx : 0];
}

int decodeCrlIdentifier (
        const ByteArray* baEncoded,
        ByteArray** baIssuer,
        uint64_t& msIssuedTime,
        ByteArray** baCrlNumber
)
{
    int ret = RET_OK;
    CrlIdentifier_t* crl_identifier = nullptr;

    CHECK_NOT_NULL(crl_identifier = (CrlIdentifier_t*)asn_decode_ba_with_alloc(get_CrlIdentifier_desc(), baEncoded));

    //  =crlIssuer=
    DO(asn_encode_ba(get_Name_desc(), &crl_identifier->crlissuer, baIssuer));
    //  =crlIssuedTime=
    DO(Util::utcTimeFromAsn1(&crl_identifier->crlIssuedTime, msIssuedTime));
    //  =crlNumber= (optional)
    if (crl_identifier->crlNumber) {
        DO(asn_INTEGER2ba(crl_identifier->crlNumber, baCrlNumber));
    }

cleanup:
    asn_free(get_CrlIdentifier_desc(), crl_identifier);
    return ret;
}

const RevokedCertItem* findNearBefore (
        const vector<const RevokedCertItem*>& revokedItems,
        const uint64_t validateTime
)
{
    const RevokedCertItem* rv_item = nullptr;
    if (!revokedItems.empty()) {
        //  Search first near
        for (auto& it : revokedItems) {
            if (validateTime >= it->revocationDate) {
                rv_item = it;
                break;
            }
        }

        //  Search nearest
        if (rv_item) {
            uint64_t near_date = rv_item->revocationDate;
            for (auto& it : revokedItems) {
                if (it != rv_item) {
                    const uint64_t cur_date = it->revocationDate;
                    //  Of the same date - the later one: the entries of the delta CRL follow the ones of the full CRL
                    if ((validateTime >= cur_date) && (cur_date >= near_date)) {
                        near_date = cur_date;
                        rv_item = it;
                    }
                }
            }
        }
    }
    return rv_item;
}

vector<const RevokedCertItem*> entriesInForce (
        const vector<const RevokedCertItem*>& revokedItems
)
{
    if (revokedItems.empty() || (revokedItems.back()->crlReason != UapkiNS::CrlReason::REMOVE_FROM_CRL)) return revokedItems;

    vector<const RevokedCertItem*> rv_items;
    std::copy_if(revokedItems.begin(), revokedItems.end(), std::back_inserter(rv_items), [](const RevokedCertItem* it) { return it->isFinal(); });
    return rv_items;
}

bool findRevokedCert (
        const vector<const RevokedCertItem*>& revokedItems,
        const uint64_t validateTime,
        UapkiNS::CertStatus& status,
        RevokedCertItem& revokedCertItem
)
{
    bool rv_isfound = false;
    if (revokedItems.empty()) {
        status = UapkiNS::CertStatus::GOOD;
    }
    else {
        const RevokedCertItem* revcert_before = findNearBefore(entriesInForce(revokedItems), validateTime);
        if (revcert_before) {
            DEBUG_OUTCON(printf("revocationDate: %lld  crlReason: %i  invalidityDate: %lld\n",
                revcert_before->revocationDate, revcert_before->crlReason, revcert_before->invalidityDate));
            //  RFC 5280: a certificate listed in a CRL is revoked, the reason code is optional
            status = UapkiNS::CertStatus::REVOKED;
            revokedCertItem.revocationDate = revcert_before->revocationDate;
            revokedCertItem.crlReason = (revcert_before->crlReason == UapkiNS::CrlReason::UNDEFINED)
                ? UapkiNS::CrlReason::UNSPECIFIED : revcert_before->crlReason;
            revokedCertItem.invalidityDate = revcert_before->invalidityDate;
            rv_isfound = true;
        }
        else {
            status = UapkiNS::CertStatus::GOOD;
        }
    }
    return rv_isfound;
}

int parseRevokedCerts (
        std::vector<RevokedCertOffset>& Offsets,
        const uint8_t* bufEncoded,
        const size_t lenEncoded
)
{
    Offsets.clear();
    if (!bufEncoded || (lenEncoded == 0)) return RET_OK;

    uint32_t tag;
    size_t hlen, vlen, offset;
    bool ok = Util::decodeAsn1Header(bufEncoded, lenEncoded, tag, hlen, vlen);
    if (!ok || (tag != 0x30) || ((hlen + vlen) > lenEncoded)) return RET_UAPKI_INVALID_STRUCT;
    if (vlen == 0) return RET_OK;

    bufEncoded += hlen;
    offset = hlen;

    size_t hlen2, vlen2, size2;
    ok = Util::decodeAsn1Header(bufEncoded, vlen, tag, hlen2, vlen2);
    if (!ok || (tag != 0x30) || (vlen2 < 4)) return RET_UAPKI_INVALID_STRUCT;

    size2 = hlen2 + vlen2;
    //  An entry is inside the list (the length of an entry is not checked by the decoder of the list)
    if (size2 > vlen) return RET_UAPKI_INVALID_STRUCT;
    RevokedCertificate_t* revoked_cert = (RevokedCertificate_t*)asn_decode_with_alloc(get_RevokedCertificate_desc(), bufEncoded, size2);
    if (!revoked_cert) return RET_UAPKI_INVALID_STRUCT;
    asn_free(get_RevokedCertificate_desc(), revoked_cert);
    revoked_cert = nullptr;

    size_t reserved_size = (lenEncoded / (size2)) + 1;
    Offsets.reserve(reserved_size);
    Offsets.push_back(RevokedCertOffset(offset, offset + hlen2));
    bufEncoded += size2;
    offset += size2;
    vlen -= size2;

    while (vlen > 2) {
        ok = Util::decodeAsn1Header(bufEncoded, vlen, tag, hlen2, vlen2);
        if (!ok || (tag != 0x30) || (vlen2 < 4)) {
            return RET_UAPKI_INVALID_STRUCT;
        }

        size2 = hlen2 + vlen2;
        if (size2 > vlen) return RET_UAPKI_INVALID_STRUCT;
        Offsets.push_back(RevokedCertOffset(offset, offset + hlen2));
        bufEncoded += size2;
        offset += size2;
        vlen -= size2;
    }

    return 0;
}

int parseCrl (
        const ByteArray* baEncoded,
        CrlItem** crlItem
)
{
    if (!baEncoded || !crlItem) return RET_UAPKI_INVALID_PARAMETER;

    X509Tbs_t* x509_tbs = (X509Tbs_t*)asn_decode_ba_with_alloc(get_X509Tbs_desc(), baEncoded);
    if (!x509_tbs || (x509_tbs->tbsData.size < 12)) {
        asn_free(get_X509Tbs_desc(), x509_tbs);
        return RET_UAPKI_INVALID_STRUCT;
    }

    int ret = RET_OK;
    Extensions_t* extns = nullptr;
    unsigned long version = 0;
    SmartBA sba_authoritykeyid;
    SmartBA sba_crlid, sba_fingerprint;
    SmartBA sba_crlident;
    SmartBA sba_crlnumber;
    SmartBA sba_deltacrl;
    SmartBA sba_issuer;
    CrlItem* crl_item = nullptr;
    Type crl_type = Type::UNDEFINED;
    uint64_t this_update = 0, next_update = 0, expired_certs_oncrl = 0;
    vector<RevokedCertOffset> revcert_offsets;
    UapkiNS::AlgorithmIdentifier sign_algo;
    CrlItem::Uris uris;
    CrlItem::IssuingDistributionPoint idp;

    TBSCertListAlt_t* tbs = (TBSCertListAlt_t*)asn_decode_with_alloc(get_TBSCertListAlt_desc(), x509_tbs->tbsData.buf, x509_tbs->tbsData.size);
    if (!tbs) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }

    if (tbs->version) {
        DO(asn_INTEGER2ulong(tbs->version, &version));
    }
    if (version < 1) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT_VERSION);
    }
    //  RFC 5280, 5.1.1.2: the same algorithm identifier, with its parameters
    if (!Util::equalAlgorithmIdentifier(tbs->signature, x509_tbs->signAlgo)) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    DO(asn_encode_ba(get_Name_desc(), &tbs->issuer, &sba_issuer));
    DO(Util::pkixTimeFromAsn1(&tbs->thisUpdate, this_update));
    DO(Util::pkixTimeFromAsn1(&tbs->nextUpdate, next_update));

    if (
        !tbs->crlExtensions && (tbs->revokedCertificates.size > 0) &&
        (tbs->revokedCertificates.buf[0] == 0xA0)
    ) {
        //  No revoked certificates (revokedCertificates is OPTIONAL, RFC 5280): the ANY took [0] crlExtensions
        uint32_t tag = 0;
        size_t hlen = 0, vlen = 0;
        if (
            !Util::decodeAsn1Header(tbs->revokedCertificates.buf, (size_t)tbs->revokedCertificates.size, tag, hlen, vlen) ||
            (hlen + vlen != (size_t)tbs->revokedCertificates.size)
        ) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
        tbs->crlExtensions = (Extensions_t*)asn_decode_with_alloc(get_Extensions_desc(), tbs->revokedCertificates.buf + hlen, vlen);
        if (!tbs->crlExtensions) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
        tbs->revokedCertificates.size = 0;
    }
    DO(parseRevokedCerts(revcert_offsets, tbs->revokedCertificates.buf, (size_t)tbs->revokedCertificates.size));

    extns = tbs->crlExtensions;
    DO(ExtensionHelper::getAuthorityKeyId(extns, &sba_authoritykeyid));
    DO(ExtensionHelper::getCrlNumber(extns, &sba_crlnumber));
    ret = ExtensionHelper::getDeltaCrlIndicator(extns, &sba_deltacrl);
    switch (ret) {
    case RET_OK:
        crl_type = Type::DELTA;
        break;
    case RET_UAPKI_EXTENSION_NOT_PRESENT:
        crl_type = Type::FULL;
        break;
    default:
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    DO(encode_crlid(*tbs, sba_crlnumber.get(), &sba_crlid));
    DO(encode_crlidentifier(*tbs, sba_crlnumber.get(), &sba_crlident));
    ret = ExtensionHelper::getCrlUris(extns, OID_X509v3_CRLDistributionPoints, uris.fullCrl);
    if ((ret != RET_OK) && (ret != RET_UAPKI_EXTENSION_NOT_PRESENT)) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    ret = ExtensionHelper::getCrlUris(extns, OID_X509v3_FreshestCRL, uris.deltaCrl);
    if ((ret != RET_OK) && (ret != RET_UAPKI_EXTENSION_NOT_PRESENT)) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    {
        SmartBA sba_idp;
        ret = Util::extnValueFromExtensions(extns, OID_X509v3_CRLIssuingDistributionPoint, nullptr, &sba_idp);
        if (ret == RET_OK) {
            DO(parse_idp(sba_idp.get(), idp));
        }
        else if (ret != RET_UAPKI_EXTENSION_NOT_PRESENT) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
    }
    {   //  Parsed once here, not for each certificate checked
        SmartBA sba_expiredcerts;
        ret = Util::extnValueFromExtensions(extns, OID_X509v3_ExpiredCertsOnCRL, nullptr, &sba_expiredcerts);
        if (ret == RET_OK) {
            DO(Util::decodePkixTime(sba_expiredcerts.get(), expired_certs_oncrl));
        }
        else if (ret != RET_UAPKI_EXTENSION_NOT_PRESENT) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
    }
    ret = RET_OK;

    DO(Util::algorithmIdentifierFromAsn1(tbs->signature, sign_algo));
    DO(::hash(HASH_ALG_SHA256, baEncoded, &sba_fingerprint));
    crl_item = new CrlItem(crl_type);
    if (crl_item) {
        crl_item->m_Encoded = baEncoded;
        crl_item->m_Version = (uint32_t)version;
        crl_item->m_TbsCrl = tbs;
        crl_item->m_CrlId = sba_crlid.pop();
        crl_item->m_Fingerprint = sba_fingerprint.pop();
        crl_item->m_Issuer = sba_issuer.pop();
        crl_item->m_ThisUpdate = this_update;
        crl_item->m_SignHashAlgo = Verify::signatureHashAlgo(sign_algo.algorithm.c_str(), sign_algo.baParameters);
        crl_item->m_NextUpdate = next_update;
        crl_item->m_ExpiredCertsOnCrl = expired_certs_oncrl;
        crl_item->m_RevokedCertOffsets = revcert_offsets;
        crl_item->m_AuthorityKeyId = sba_authoritykeyid.pop();
        crl_item->m_CrlNumber = sba_crlnumber.pop();
        crl_item->m_DeltaCrl = sba_deltacrl.pop();
        crl_item->m_CrlIdentifier = sba_crlident.pop();
        crl_item->m_Uris = uris;
        crl_item->m_Idp = idp;
        crl_item->m_UnknownCriticalExtension = Util::hasUnknownCriticalExtension(extns, {
            OID_X509v3_AuthorityKeyIdentifier, OID_X509v3_CRLNumber, OID_X509v3_DeltaCRLIndicator,
            OID_X509v3_CRLIssuingDistributionPoint, OID_X509v3_FreshestCRL, OID_X509v3_ExpiredCertsOnCRL
        });

        tbs = nullptr;

        *crlItem = crl_item;
        crl_item = nullptr;
    }

cleanup:
    asn_free(get_TBSCertListAlt_desc(), tbs);
    asn_free(get_X509Tbs_desc(), x509_tbs);
    delete crl_item;
    return ret;
}


}   //  end namespace Crl

}   //  end namespace UapkiNS
