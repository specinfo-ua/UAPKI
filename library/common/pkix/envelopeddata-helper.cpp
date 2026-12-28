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

#define FILE_MARKER "common/pkix/envelopeddata-helper.cpp"

#include "envelopeddata-helper.h"
#include "api-json-internal.h"
#include "der-helper.h"
#include "dstu-ns.h"
#include "oid-utils.h"
#include "uapki-ns-util.h"
#include <stdio.h>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


namespace UapkiNS {

namespace Pkcs7 {

EnvelopedDataBuilder::EnvelopedDataBuilder (void)
    : m_EnvData(nullptr)
{
    DEBUG_OUTCON(puts("EnvelopedDataBuilder::EnvelopedDataBuilder()"));
}

EnvelopedDataBuilder::~EnvelopedDataBuilder (void)
{
    DEBUG_OUTCON(puts("EnvelopedDataBuilder::~EnvelopedDataBuilder()"));
    asn_free(get_EnvelopedData_desc(), m_EnvData);
    for (size_t i = 0; i < m_RecipientInfos.size(); i++) {
        RecipientInfoBase* recip_info = m_RecipientInfos[i];
        switch (recip_info->getRecipientInfoType()) {
        case RecipientInfo_PR_kari:
            delete (KeyAgreeRecipientInfo*)recip_info;
            break;
        default:
            delete recip_info;
            break;
        }
        recip_info = nullptr;
    }
}

int EnvelopedDataBuilder::init (
        const uint32_t version
)
{
    if (version > 5) return RET_UAPKI_INVALID_PARAMETER;

    m_EnvData = (EnvelopedData_t*)calloc(1, sizeof(EnvelopedData_t));
    if (!m_EnvData) return RET_UAPKI_GENERAL_ERROR;

    const int ret = asn_ulong2INTEGER(&m_EnvData->version, (unsigned long)version);
    return ret;
}

int EnvelopedDataBuilder::setVersion (
        const uint32_t version
)
{
    if (!m_EnvData || (version > 5)) return RET_UAPKI_INVALID_PARAMETER;

    return asn_ulong2INTEGER(&m_EnvData->version, (unsigned long)version);
}

int EnvelopedDataBuilder::addKeyTransRecipientInfo (
        const ByteArray* baIssuerAndSN,
        const UapkiNS::AlgorithmIdentifier& aidKeyEncryptionAlgoId,
        const ByteArray* baEncryptedKey
)
{
    int ret = RET_OK;
    RecipientInfo_t* recip_info = nullptr;
    RecipientInfoBase* recipinfo_item = nullptr;

    if (!m_EnvData || !baIssuerAndSN || !aidKeyEncryptionAlgoId.isPresent() || !baEncryptedKey) return RET_UAPKI_INVALID_PARAMETER;

    ASN_ALLOC_TYPE(recip_info, RecipientInfo_t);
    recip_info->present = RecipientInfo_PR_ktri;

    //  =version=, =rid=
    DO(asn_ulong2INTEGER(&recip_info->choice.ktri.version, 0));
    recip_info->choice.ktri.rid.present = RecipientIdentifier_PR_issuerAndSerialNumber;
    DO(asn_decode_ba(get_IssuerAndSerialNumber_desc(), &recip_info->choice.ktri.rid.choice.issuerAndSerialNumber, baIssuerAndSN));

    //  =keyEncryptionAlgorithm=
    DO(Util::algorithmIdentifierToAsn1(recip_info->choice.ktri.keyEncryptionAlgorithm, aidKeyEncryptionAlgoId));

    //  =encryptedKey=
    DO(asn_ba2OCTSTRING(baEncryptedKey, &recip_info->choice.ktri.encryptedKey));

    recipinfo_item = new RecipientInfoBase(RecipientInfo_PR_ktri);
    ASN_SET_ADD(&m_EnvData->recipientInfos, recip_info);
    recip_info = nullptr;

    m_RecipientInfos.push_back(recipinfo_item);
    recipinfo_item = nullptr;

cleanup:
    asn_free(get_RecipientInfo_desc(), recip_info);
    delete recipinfo_item;
    return ret;
}

//  INTEGER (1..65535)
static vector<uint8_t> der_uint16 (
        const size_t value
)
{
    vector<uint8_t> body;
    if (value >= 0x8000) body.push_back(0x00);
    if (value >= 0x80) body.push_back((uint8_t)(value >> 8));
    body.push_back((uint8_t)value);
    return Der::wrap(0x02, body);
}

int EnvelopedDataBuilder::addKemRecipientInfo (
        const ByteArray* baIssuerAndSN,
        const UapkiNS::AlgorithmIdentifier& aidKem,
        const ByteArray* baKemCt,
        const UapkiNS::AlgorithmIdentifier& aidKdf,
        const size_t kekLength,
        const UapkiNS::AlgorithmIdentifier& aidWrap,
        const ByteArray* baEncryptedKey
)
{
    int ret = RET_OK;
    RecipientInfo_t* recip_info = nullptr;
    RecipientInfoBase* recipinfo_item = nullptr;
    SmartBA sba_kem, sba_kdf, sba_wrap, sba_kemri;
    vector<uint8_t> body, kemri;
    const auto append = [&body](const uint8_t* buf, const size_t len) {
        body.insert(body.end(), buf, buf + len);
    };
    const auto append_ba = [&append](const ByteArray* ba) {
        append(ba_get_buf_const(ba), ba_get_len(ba));
    };
    const auto append_octets = [&append](const ByteArray* ba) {
        const vector<uint8_t> octets = Der::wrap(0x04, vector<uint8_t>(ba_get_buf_const(ba), ba_get_buf_const(ba) + ba_get_len(ba)));
        append(octets.data(), octets.size());
    };

    if (
        !m_EnvData || !baIssuerAndSN || !aidKem.isPresent() || !baKemCt || !aidKdf.isPresent() ||
        (kekLength == 0) || (kekLength > 0xFFFF) || !aidWrap.isPresent() || !baEncryptedKey
    ) return RET_UAPKI_INVALID_PARAMETER;

    DO(Util::encodeAlgorithmIdentifier(aidKem.algorithm, aidKem.baParameters, &sba_kem));
    DO(Util::encodeAlgorithmIdentifier(aidKdf.algorithm, aidKdf.baParameters, &sba_kdf));
    DO(Util::encodeAlgorithmIdentifier(aidWrap.algorithm, aidWrap.baParameters, &sba_wrap));

    //  version, rid, kem, kemct, kdf, kekLength, wrap, encryptedKey
    {
        const vector<uint8_t> version = { 0x02, 0x01, 0x00 };
        const vector<uint8_t> kek_length = der_uint16(kekLength);
        append(version.data(), version.size());
        append_ba(baIssuerAndSN);
        append_ba(sba_kem.get());
        append_octets(baKemCt);
        append_ba(sba_kdf.get());
        append(kek_length.data(), kek_length.size());
        append_ba(sba_wrap.get());
        append_octets(baEncryptedKey);
    }
    kemri = Der::wrap(0x30, body);
    if (!sba_kemri.set(ba_alloc_from_uint8(kemri.data(), kemri.size()))) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    ASN_ALLOC_TYPE(recip_info, RecipientInfo_t);
    recip_info->present = RecipientInfo_PR_ori;
    DO(Util::oidToAsn1(&recip_info->choice.ori.oriType, OID_ORI_KEM));
    DO(asn_decode_ba(get_ANY_desc(), &recip_info->choice.ori.oriValue, sba_kemri.get()));

    recipinfo_item = new RecipientInfoBase(RecipientInfo_PR_ori);
    ASN_SET_ADD(&m_EnvData->recipientInfos, recip_info);
    recip_info = nullptr;

    m_RecipientInfos.push_back(recipinfo_item);
    recipinfo_item = nullptr;

cleanup:
    asn_free(get_RecipientInfo_desc(), recip_info);
    delete recipinfo_item;
    return ret;
}

int EnvelopedDataBuilder::addOriginatorCert (
        const ByteArray* baCertEncoded
)
{
    int ret = RET_OK;
    CertificateChoices_t* cert = nullptr;

    if (!m_EnvData || !baCertEncoded) return RET_UAPKI_INVALID_PARAMETER;

    if (!m_EnvData->originatorInfo) {
        ASN_ALLOC_TYPE(m_EnvData->originatorInfo, OriginatorInfo_t);
    }
    if (!m_EnvData->originatorInfo->certs) {
        ASN_ALLOC_TYPE(m_EnvData->originatorInfo->certs, CertificateSet);
    }

    ASN_ALLOC_TYPE(cert, CertificateChoices_t);
    cert->present = CertificateChoices_PR_certificate;
    DO(asn_decode_ba(get_Certificate_desc(), &cert->choice.certificate, baCertEncoded));

    ASN_SET_ADD(m_EnvData->originatorInfo->certs, cert);
    cert = nullptr;

cleanup:
    asn_free(get_CertificateChoices_desc(), cert);
    return ret;
}

int EnvelopedDataBuilder::addOriginatorCrl (
        const ByteArray* baCrlEncoded
)
{
    int ret = RET_OK;
    RevocationInfoChoice_t* crl = nullptr;

    if (!m_EnvData || !baCrlEncoded) return RET_UAPKI_INVALID_PARAMETER;

    if (!m_EnvData->originatorInfo) {
        ASN_ALLOC_TYPE(m_EnvData->originatorInfo, OriginatorInfo_t);
    }
    if (!m_EnvData->originatorInfo->crls) {
        ASN_ALLOC_TYPE(m_EnvData->originatorInfo->crls, RevocationInfoChoices);
    }

    ASN_ALLOC_TYPE(crl, RevocationInfoChoice_t);
    crl->present = RevocationInfoChoice_PR_crl;
    DO(asn_decode_ba(get_CertificateList_desc(), &crl->choice.crl, baCrlEncoded));

    ASN_SET_ADD(m_EnvData->originatorInfo->crls, crl);
    crl = nullptr;

cleanup:
    asn_free(get_RevocationInfoChoice_desc(), crl);
    return ret;
}

int EnvelopedDataBuilder::addRecipientInfo (
        const RecipientInfo_PR recipInfoType
)
{
    int ret = RET_OK;
    RecipientInfo_t* recip_info = nullptr;
    RecipientInfoBase* recipinfo_item = nullptr;

    ASN_ALLOC_TYPE(recip_info, RecipientInfo_t);

    recip_info->present = recipInfoType;
    switch (recipInfoType) {
    case RecipientInfo_PR_kari:
        recipinfo_item = new KeyAgreeRecipientInfo(&recip_info->choice.kari);
        break;
    //case RecipientInfo_PR_ktri: case RecipientInfo_PR_kekri: case RecipientInfo_PR_pwri: case RecipientInfo_PR_ori:
    default:
        SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
    }
    if (!recipinfo_item) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    ASN_SET_ADD(&m_EnvData->recipientInfos, recip_info);
    recip_info = nullptr;

    m_RecipientInfos.push_back(recipinfo_item);
    recipinfo_item = nullptr;

cleanup:
    asn_free(get_RecipientInfo_desc(), recip_info);
    if (recipinfo_item) {
        switch (recipInfoType) {
        case RecipientInfo_PR_kari:
            delete (KeyAgreeRecipientInfo*)recipinfo_item;
            break;
        default:
            //TODO:
            break;
        }
    }
    return ret;
}

EnvelopedDataBuilder::KeyAgreeRecipientInfo* EnvelopedDataBuilder::getKeyAgreeRecipientInfo (
        const size_t index
) const
{
    if (index >= m_RecipientInfos.size()) return nullptr;

    if (m_RecipientInfos[index]->getRecipientInfoType() != RecipientInfo_PR_kari) return nullptr;

    return (KeyAgreeRecipientInfo*)m_RecipientInfos[index];
}

int EnvelopedDataBuilder::setEncryptedContentInfo (
        const string& contentType,
        const UapkiNS::AlgorithmIdentifier& aidContentEncryptionAlgoId
)
{
    int ret = RET_OK;

    if (!m_EnvData || contentType.empty()) return RET_UAPKI_INVALID_PARAMETER;

    //  =contentType=
    DO(asn_set_oid_from_text(contentType.c_str(), &m_EnvData->encryptedContentInfo.contentType));

    //  =contentEncryptionAlgorithm=
    DO(asn_set_oid_from_text(aidContentEncryptionAlgoId.algorithm.c_str(),
        &m_EnvData->encryptedContentInfo.contentEncryptionAlgorithm.algorithm));
    if (aidContentEncryptionAlgoId.baParameters) {
        CHECK_NOT_NULL(m_EnvData->encryptedContentInfo.contentEncryptionAlgorithm.parameters =
            (ANY_t*)asn_decode_ba_with_alloc(get_ANY_desc(), aidContentEncryptionAlgoId.baParameters));
    }

    //  =encryptedContent=: see encode()

cleanup:
    return ret;
}

int EnvelopedDataBuilder::addUnprotectedAttr (
        const UapkiNS::Attribute& unprotectedAttrs
)
{
    int ret = RET_OK;

    if (!m_EnvData || !unprotectedAttrs.isPresent()) return RET_UAPKI_INVALID_PARAMETER;

    if (!m_EnvData->unprotectedAttrs) {
        ASN_ALLOC_TYPE(m_EnvData->unprotectedAttrs, Attributes_t);
    }

    DO(Util::addToAttributes(m_EnvData->unprotectedAttrs, unprotectedAttrs.type.c_str(), unprotectedAttrs.baValues));

cleanup:
    return ret;
}

//  ContentInfo.contentType of an envelope: id-envelopedData, 1.2.840.113549.1.7.3
static const uint8_t DER_OID_ENVELOPED_DATA[] = {
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x03
};

static void append (
        vector<uint8_t>& dst,
        const vector<uint8_t>& src
)
{
    dst.insert(dst.end(), src.begin(), src.end());
}

int EnvelopedDataBuilder::encode (
        const bool hasContent,
        const size_t lenContent,
        vector<uint8_t>& header,
        vector<uint8_t>& tail
)
{
    int ret = RET_OK;
    SmartBA sba_encoded;
    vector<Der::Element> env_data;
    vector<uint8_t> before;
    //  Puts what is written into a TLV: its length covers the content and the tail
    const auto enclose = [&header, &tail, lenContent](const uint8_t tag) {
        const vector<uint8_t> outer = Der::header(tag, header.size() + lenContent + tail.size());
        header.insert(header.begin(), outer.begin(), outer.end());
    };

    if (!m_EnvData) return RET_UAPKI_INVALID_PARAMETER;

    //  EnvelopedData { version, originatorInfo [0], recipientInfos, encryptedContentInfo, unprotectedAttrs [1] }:
    //  encryptedContentInfo is the only SEQUENCE, it is { contentType, contentEncryptionAlgorithm } so far
    DO(asn_encode_ba(get_EnvelopedData_desc(), m_EnvData, &sba_encoded));
    if (!Der::childrenBer(sba_encoded.buf(), sba_encoded.size(), env_data)) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    header.clear();
    tail.clear();
    for (const auto& it : env_data) {
        if (it.ptr[0] == 0x30) {
            header.assign(it.ptr + it.lenHeader, it.ptr + it.lenTotal);
            if (hasContent) {
                append(header, Der::header(0x80, lenContent));
            }
            enclose(0x30);
        }
        else {
            vector<uint8_t>& part = header.empty() ? before : tail;
            part.insert(part.end(), it.ptr, it.ptr + it.lenTotal);
        }
    }

    //  ContentInfo { contentType, [0] { EnvelopedData } }
    header.insert(header.begin(), before.begin(), before.end());
    enclose(0x30);
    enclose(0xA0);
    header.insert(header.begin(), DER_OID_ENVELOPED_DATA, DER_OID_ENVELOPED_DATA + sizeof(DER_OID_ENVELOPED_DATA));
    enclose(0x30);

cleanup:
    return ret;
}



EnvelopedDataBuilder::RecipientInfoBase::RecipientInfoBase (
        const RecipientInfo_PR iRecipInfoType
)
    : m_RecipInfoType(iRecipInfoType)
{
    DEBUG_OUTCON(printf("EnvelopedDataBuilder::RecipientInfoBase::RecipientInfoBase(%d)\n", m_RecipInfoType));
}

EnvelopedDataBuilder::RecipientInfoBase::~RecipientInfoBase (void)
{
    DEBUG_OUTCON(puts("EnvelopedDataBuilder::RecipientInfoBase::~RecipientInfoBase()"));
}



EnvelopedDataBuilder::KeyAgreeRecipientInfo::KeyAgreeRecipientInfo (
        KeyAgreeRecipientInfo_t* iRefKari
)
    : RecipientInfoBase(RecipientInfo_PR_kari)
    , m_RefKari(iRefKari)
{
    DEBUG_OUTCON(puts("EnvelopedDataBuilder::KeyAgreeRecipientInfo::KeyAgreeRecipientInfo()"));
}

EnvelopedDataBuilder::KeyAgreeRecipientInfo::~KeyAgreeRecipientInfo (void)
{
    DEBUG_OUTCON(puts("EnvelopedDataBuilder::KeyAgreeRecipientInfo::KeyAgreeRecipientInfo()"));
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::setVersion (
        const uint32_t version
)
{
    if (!m_RefKari) return RET_UAPKI_INVALID_PARAMETER;

    return asn_ulong2INTEGER(&m_RefKari->version, (unsigned long)version);
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::setOriginatorByIssuerAndSN (
        const ByteArray* baIssuerAndSN
)
{
    if (!m_RefKari || !baIssuerAndSN) return RET_UAPKI_INVALID_PARAMETER;

    m_RefKari->originator.present = OriginatorIdentifierOrKey_PR_issuerAndSerialNumber;
    return asn_decode_ba(get_IssuerAndSerialNumber_desc(), &m_RefKari->originator.choice.issuerAndSerialNumber, baIssuerAndSN);
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::setOriginatorBySubjectKeyId (
        const ByteArray* baSubjectKeyId
)
{
    if (!m_RefKari || !baSubjectKeyId) return RET_UAPKI_INVALID_PARAMETER;

    m_RefKari->originator.present = OriginatorIdentifierOrKey_PR_subjectKeyIdentifier;
    return asn_ba2OCTSTRING(baSubjectKeyId, &m_RefKari->originator.choice.subjectKeyIdentifier);
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::setOriginatorByPublicKey (
        const UapkiNS::AlgorithmIdentifier& aidOriginator,
        const ByteArray* baPublicKey
)
{
    if (!m_RefKari || !aidOriginator.isPresent() || !baPublicKey) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    OriginatorPublicKey_t& origin_pubkey = m_RefKari->originator.choice.originatorKey;
    m_RefKari->originator.present = OriginatorIdentifierOrKey_PR_originatorKey;

    //  =algorithm(algorithm, parameters)=
    DO(asn_set_oid_from_text(aidOriginator.algorithm.c_str(), &origin_pubkey.algorithm.algorithm));
    if (aidOriginator.baParameters) {
        CHECK_NOT_NULL(origin_pubkey.algorithm.parameters =
            (ANY_t*)asn_decode_ba_with_alloc(get_ANY_desc(), aidOriginator.baParameters));
    }

    //  =publicKey=
    if (DstuNS::isDstu4145family(aidOriginator.algorithm.c_str())) {
        DO(DstuNS::ba2BitStringEncapOctet(baPublicKey, &origin_pubkey.publicKey));
    }
    else {
        DO(asn_ba2BITSTRING(baPublicKey, &origin_pubkey.publicKey));
    }

cleanup:
    return ret;
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::setOriginatorByPublicKey (
        const ByteArray* baSPKI
)
{
    if (!m_RefKari || !baSPKI) return RET_UAPKI_INVALID_PARAMETER;

    m_RefKari->originator.present = OriginatorIdentifierOrKey_PR_originatorKey;
    return asn_decode_ba(get_OriginatorPublicKey_desc(), &m_RefKari->originator.choice.originatorKey, baSPKI);
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::setUkm (
        const ByteArray* baUkm
)
{
    if (!m_RefKari) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;

    ASN_ALLOC_TYPE(m_RefKari->ukm, UserKeyingMaterial_t);

    DO(asn_ba2OCTSTRING(baUkm, m_RefKari->ukm));

cleanup:
    return ret;
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::setKeyEncryptionAlgorithm (
        const UapkiNS::AlgorithmIdentifier& aidKeyEncryptionAlgoId
)
{
    if (!m_RefKari || !aidKeyEncryptionAlgoId.isPresent()) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;

    //  =algorithm=
    DO(asn_set_oid_from_text(aidKeyEncryptionAlgoId.algorithm.c_str(), &m_RefKari->keyEncryptionAlgorithm.algorithm));

    //  =parameters=
    if (aidKeyEncryptionAlgoId.baParameters) {
        CHECK_NOT_NULL(m_RefKari->keyEncryptionAlgorithm.parameters =
            (ANY_t*)asn_decode_ba_with_alloc(get_ANY_desc(), aidKeyEncryptionAlgoId.baParameters));
    }

cleanup:
    return ret;
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::addRecipientEncryptedKey (
        const RecipientEncryptedKey& recipEncryptedKey
)
{
    if (!m_RefKari || !recipEncryptedKey.baRid || !recipEncryptedKey.baEncryptedKey) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    RecipientEncryptedKey_t* recip_encrkey = nullptr;

    ASN_ALLOC_TYPE(recip_encrkey, RecipientEncryptedKey_t);

    //  =rid=
    DO(asn_decode_ba(get_KeyAgreeRecipientIdentifier_desc(), &recip_encrkey->rid, recipEncryptedKey.baRid));

    //  =encryptedKey=
    DO(asn_ba2OCTSTRING(recipEncryptedKey.baEncryptedKey, &recip_encrkey->encryptedKey));

    ASN_SEQUENCE_ADD(&m_RefKari->recipientEncryptedKeys, recip_encrkey);
    recip_encrkey = nullptr;

cleanup:
    asn_free(get_RecipientEncryptedKey_desc(), recip_encrkey);
    return ret;
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::addRecipientEncryptedKeyByIssuerAndSN (
        const ByteArray* baIssuerAndSN,
        const ByteArray* baEncryptedKey
)
{
    if (!m_RefKari || !baIssuerAndSN || !baEncryptedKey) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    RecipientEncryptedKey_t* recip_encrkey = nullptr;

    ASN_ALLOC_TYPE(recip_encrkey, RecipientEncryptedKey_t);

    //  =rid.issuerAndSerialNumber=
    recip_encrkey->rid.present = KeyAgreeRecipientIdentifier_PR_issuerAndSerialNumber;
    DO(asn_decode_ba(get_IssuerAndSerialNumber_desc(), &recip_encrkey->rid.choice.issuerAndSerialNumber, baIssuerAndSN));

    //  =encryptedKey=
    DO(asn_ba2OCTSTRING(baEncryptedKey, &recip_encrkey->encryptedKey));

    ASN_SEQUENCE_ADD(&m_RefKari->recipientEncryptedKeys, recip_encrkey);
    recip_encrkey = nullptr;

cleanup:
    asn_free(get_RecipientEncryptedKey_desc(), recip_encrkey);
    return ret;
}

int EnvelopedDataBuilder::KeyAgreeRecipientInfo::addRecipientEncryptedKeyByRecipientKeyId (
        const ByteArray* baSubjectKeyId,
        const ByteArray* baEncryptedKey,
        const uint64_t date,
        const ByteArray* baOtherKeyAttribute
)
{
    if (!m_RefKari || !baSubjectKeyId || !baEncryptedKey) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    RecipientEncryptedKey_t* recip_encrkey = nullptr;

    ASN_ALLOC_TYPE(recip_encrkey, RecipientEncryptedKey_t);

    recip_encrkey->rid.present = KeyAgreeRecipientIdentifier_PR_rKeyId;
    {   //  =rid.rKeyId=
        RecipientKeyIdentifier_t& recip_keyid = recip_encrkey->rid.choice.rKeyId;

        //  =subjectKeyIdentifier=
        DO(asn_ba2OCTSTRING(baSubjectKeyId, &recip_keyid.subjectKeyIdentifier));

        //  =date= (optional)
        if (date > 0) {
            ASN_ALLOC_TYPE(recip_keyid.date, GeneralizedTime_t);
            DO(asn_time2GT(recip_keyid.date, date, nullptr));
        }

        //  =other= (optional)
        if (baOtherKeyAttribute) {
            CHECK_NOT_NULL(recip_keyid.other = (OtherKeyAttribute_t*)asn_decode_ba_with_alloc(get_OtherKeyAttribute_desc(), baOtherKeyAttribute));
        }
    }

    //  =encryptedKey=
    DO(asn_ba2OCTSTRING(baEncryptedKey, &recip_encrkey->encryptedKey));

    ASN_SEQUENCE_ADD(&m_RefKari->recipientEncryptedKeys, recip_encrkey);
    recip_encrkey = nullptr;

cleanup:
    asn_free(get_RecipientEncryptedKey_desc(), recip_encrkey);
    return ret;
}



EnvelopedDataParser::EnvelopedDataParser (void)
    : m_EnvData(nullptr)
    , m_Version(0)
{
    DEBUG_OUTCON(puts("EnvelopedDataParser::EnvelopedDataParser()"));
}

EnvelopedDataParser::~EnvelopedDataParser (void)
{
    DEBUG_OUTCON(puts("EnvelopedDataParser::~EnvelopedDataParser()"));
    asn_free(get_EnvelopedData_desc(), m_EnvData);
}

//  EnvelopedData without the field encryptedContent, for the generated decoder, and this field where it lies: its
//  octets are not copied. An envelope written as a stream has the indefinite lengths and the content in segments
static int cut_encrypted_content (
        const uint8_t* encoded,
        const size_t len,
        vector<uint8_t>& envelopedData,
        Der::Element& encryptedContent
)
{
    vector<Der::Element> cinfo, content, env_data;
    vector<uint8_t> env_body;

    //  ContentInfo { contentType, [0] { EnvelopedData } }
    if (!Der::childrenBer(encoded, len, cinfo) || (encoded[0] != 0x30)) return RET_UAPKI_INVALID_STRUCT;
    if (
        (cinfo.size() != 2) || (cinfo[1].ptr[0] != 0xA0) ||
        (cinfo[0].lenTotal != sizeof(DER_OID_ENVELOPED_DATA)) ||
        (memcmp(cinfo[0].ptr, DER_OID_ENVELOPED_DATA, sizeof(DER_OID_ENVELOPED_DATA)) != 0)
    ) return RET_UAPKI_INVALID_CONTENT_INFO;
    if (
        !Der::childrenBer(cinfo[1].ptr, cinfo[1].lenTotal, content) || (content.size() != 1) || (content[0].ptr[0] != 0x30) ||
        !Der::childrenBer(content[0].ptr, content[0].lenTotal, env_data)
    ) return RET_UAPKI_INVALID_STRUCT;

    //  EnvelopedData: encryptedContentInfo is the only SEQUENCE, encryptedContent [0] is its third field
    for (const auto& it : env_data) {
        if (it.ptr[0] == 0x30) {
            vector<Der::Element> info;
            vector<uint8_t> info_body;
            if (!Der::childrenBer(it.ptr, it.lenTotal, info)) return RET_UAPKI_INVALID_STRUCT;
            if ((info.size() == 3) && ((info[2].ptr[0] == 0x80) || (info[2].ptr[0] == 0xA0))) {
                encryptedContent = info[2];
                info.pop_back();
            }
            for (const auto& field : info) {
                info_body.insert(info_body.end(), field.ptr, field.ptr + field.lenTotal);
            }
            append(env_body, Der::wrap(0x30, info_body));
        }
        else {
            env_body.insert(env_body.end(), it.ptr, it.ptr + it.lenTotal);
        }
    }

    envelopedData = Der::wrap(0x30, env_body);
    return RET_OK;
}

int EnvelopedDataParser::parse (
        const uint8_t* encoded,
        const size_t len
)
{
    int ret = RET_OK;
    vector<uint8_t> enveloped_data;
    SmartBA sba_envdata;
    long version = 0;

    DO(cut_encrypted_content(encoded, len, enveloped_data, m_EncryptedContentInfo.encryptedContent));
    if (!sba_envdata.set(ba_alloc_from_uint8(enveloped_data.data(), enveloped_data.size()))) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }
    CHECK_NOT_NULL(m_EnvData = (EnvelopedData_t*)asn_decode_ba_with_alloc(get_EnvelopedData_desc(), sba_envdata.get()));

    //  =version=
    DO(asn_INTEGER2long(&m_EnvData->version, &version));
    m_Version = (uint32_t)version;

    //  =originatorInfo= (optional)
    if (m_EnvData->originatorInfo) {
        DO(parseOriginatorInfo(*m_EnvData->originatorInfo, m_OriginatorInfo));
    }

    //  =recipientInfos=
    if (m_EnvData->recipientInfos.list.count > 0) {
        m_RecipientInfoTypes.resize((size_t)m_EnvData->recipientInfos.list.count);
        for (size_t i = 0; i < m_RecipientInfoTypes.size(); i++) {
            RecipientInfo_t* recip_info = m_EnvData->recipientInfos.list.array[i];
            m_RecipientInfoTypes[i] = recip_info->present;
        }
    }
    else {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }

    //  =encryptedContentInfo=
    DO(parseEncryptedContentInfo(m_EnvData->encryptedContentInfo, m_EncryptedContentInfo));

    //  =unprotectedAttrs= (optional)
    if (m_EnvData->unprotectedAttrs && (m_EnvData->unprotectedAttrs->list.count > 0)) {
        DO(parseUnprotectedAttrs(m_EnvData->unprotectedAttrs, m_UnprotectedAttrs));
    }

cleanup:
    return ret;
}

int EnvelopedDataParser::parseKeyAgreeRecipientInfo (
        const size_t index,
        KeyAgreeRecipientInfo& kari
)
{
    if (index >= (size_t)m_EnvData->recipientInfos.list.count) return RET_INDEX_OUT_OF_RANGE;

    const RecipientInfo_t* recip_info = m_EnvData->recipientInfos.list.array[index];
    if (recip_info->present != RecipientInfo_PR_kari) return RET_UAPKI_INVALID_STRUCT;

    return kari.parse(recip_info->choice.kari);
}

int EnvelopedDataParser::parseKeyTransRecipientInfo (
        const size_t index,
        KeyTransRecipientInfo& ktri
)
{
    if (index >= (size_t)m_EnvData->recipientInfos.list.count) return RET_INDEX_OUT_OF_RANGE;

    const RecipientInfo_t* recip_info = m_EnvData->recipientInfos.list.array[index];
    if (recip_info->present != RecipientInfo_PR_ktri) return RET_UAPKI_INVALID_STRUCT;

    int ret = RET_OK;
    const KeyTransRecipientInfo_t& src = recip_info->choice.ktri;
    long version = 0;

    //  =version=
    DO(asn_INTEGER2long(&src.version, &version));
    ktri.version = (uint32_t)version;

    //  =rid=
    ktri.ridType = src.rid.present;
    switch (src.rid.present) {
    case RecipientIdentifier_PR_issuerAndSerialNumber:
        DO(asn_encode_ba(get_Name_desc(), &src.rid.choice.issuerAndSerialNumber.issuer, &ktri.baIssuer));
        DO(asn_INTEGER2ba(&src.rid.choice.issuerAndSerialNumber.serialNumber, &ktri.baSerialNumber));
        break;
    case RecipientIdentifier_PR_subjectKeyIdentifier:
        DO(asn_OCTSTRING2ba(&src.rid.choice.subjectKeyIdentifier, &ktri.baSubjectKeyId));
        break;
    default:
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }

    //  =keyEncryptionAlgorithm=
    DO(Util::oidFromAsn1(&src.keyEncryptionAlgorithm.algorithm, ktri.keyEncryptionAlgorithm.algorithm));
    if (src.keyEncryptionAlgorithm.parameters) {
        const ANY_t* any_param = src.keyEncryptionAlgorithm.parameters;
        CHECK_NOT_NULL(ktri.keyEncryptionAlgorithm.baParameters = ba_alloc_from_uint8(any_param->buf, any_param->size));
    }

    //  =encryptedKey=
    DO(asn_OCTSTRING2ba(&src.encryptedKey, &ktri.baEncryptedKey));

cleanup:
    return ret;
}

//  An encoded AlgorithmIdentifier: the identifier and the parameters as they are
static int parse_algid (
        const vector<uint8_t>& encoded,
        UapkiNS::AlgorithmIdentifier& aid
)
{
    int ret = RET_OK;
    SmartBA sba_encoded;
    AlgorithmIdentifier_t* asn_aid = nullptr;

    if (!sba_encoded.set(ba_alloc_from_uint8(encoded.data(), encoded.size()))) return RET_UAPKI_GENERAL_ERROR;
    asn_aid = (AlgorithmIdentifier_t*)asn_decode_ba_with_alloc(get_AlgorithmIdentifier_desc(), sba_encoded.get());
    if (!asn_aid) return RET_UAPKI_INVALID_STRUCT;

    DO(Util::oidFromAsn1(&asn_aid->algorithm, aid.algorithm));
    if (asn_aid->parameters) {
        CHECK_NOT_NULL(aid.baParameters = ba_alloc_from_uint8(asn_aid->parameters->buf, asn_aid->parameters->size));
    }

cleanup:
    asn_free(get_AlgorithmIdentifier_desc(), asn_aid);
    return ret;
}

//  The content of a primitive element
static ByteArray* der_content (
        const vector<uint8_t>& element
)
{
    size_t header = 0, content = 0;
    if (!Der::read(element.data(), element.size(), header, content)) return nullptr;
    return ba_alloc_from_uint8(element.data() + header, content);
}

int EnvelopedDataParser::parseKemRecipientInfo (
        const size_t index,
        KemRecipientInfo& kemri
)
{
    if (index >= (size_t)m_EnvData->recipientInfos.list.count) return RET_INDEX_OUT_OF_RANGE;

    const RecipientInfo_t* recip_info = m_EnvData->recipientInfos.list.array[index];
    if (recip_info->present != RecipientInfo_PR_ori) return RET_UAPKI_INVALID_STRUCT;
    if (!OID_is_equal_oid(&recip_info->choice.ori.oriType, OID_ORI_KEM)) return RET_UAPKI_NOT_SUPPORTED;

    int ret = RET_OK;
    const ANY_t& value = recip_info->choice.ori.oriValue;
    vector<vector<uint8_t>> items;
    SmartBA sba_rid, sba_keklength;
    size_t idx = 0;

    //  version, rid, kem, kemct, kdf, kekLength, ukm [0] OPTIONAL, wrap, encryptedKey
    if (
        !value.buf || (value.size < 2) || (value.buf[0] != 0x30) || !Der::children(value.buf, (size_t)value.size, items) ||
        ((items.size() != 8) && (items.size() != 9))
    ) return RET_UAPKI_INVALID_STRUCT;
    const bool has_ukm = (items.size() == 9);
    const uint8_t tags[9] = { 0x02, items[1][0], 0x30, 0x04, 0x30, 0x02, 0xA0, 0x30, 0x04 };
    for (size_t i = 0; i < items.size(); i++) {
        if (items[i][0] != tags[(has_ukm || (i < 6)) ? i : i + 1]) return RET_UAPKI_INVALID_STRUCT;
    }

    //  =version=: always 0
    if ((items[idx].size() != 3) || (items[idx][2] != 0x00)) return RET_UAPKI_INVALID_STRUCT;
    kemri.version = 0;
    idx++;

    //  =rid=: issuerAndSerialNumber or subjectKeyIdentifier [0]
    if (items[idx][0] == 0x30) {
        IssuerAndSerialNumber_t* issuer_sn = nullptr;
        if (!sba_rid.set(ba_alloc_from_uint8(items[idx].data(), items[idx].size()))) return RET_UAPKI_GENERAL_ERROR;
        issuer_sn = (IssuerAndSerialNumber_t*)asn_decode_ba_with_alloc(get_IssuerAndSerialNumber_desc(), sba_rid.get());
        if (!issuer_sn) return RET_UAPKI_INVALID_STRUCT;
        kemri.ridType = RecipientIdentifier_PR_issuerAndSerialNumber;
        ret = asn_encode_ba(get_Name_desc(), &issuer_sn->issuer, &kemri.baIssuer);
        if (ret == RET_OK) {
            ret = asn_INTEGER2ba(&issuer_sn->serialNumber, &kemri.baSerialNumber);
        }
        asn_free(get_IssuerAndSerialNumber_desc(), issuer_sn);
        if (ret != RET_OK) return ret;
    }
    else if (items[idx][0] == 0x80) {
        kemri.ridType = RecipientIdentifier_PR_subjectKeyIdentifier;
        CHECK_NOT_NULL(kemri.baSubjectKeyId = der_content(items[idx]));
    }
    else {
        return RET_UAPKI_INVALID_STRUCT;
    }
    idx++;

    //  =kem=, =kemct=, =kdf=
    DO(parse_algid(items[idx++], kemri.kem));
    CHECK_NOT_NULL(kemri.baKemCt = der_content(items[idx++]));
    DO(parse_algid(items[idx++], kemri.kdf));

    //  =kekLength=: 1..65535
    if (!sba_keklength.set(der_content(items[idx++])) || (sba_keklength.size() == 0) || (sba_keklength.size() > 3) || (sba_keklength.buf()[0] & 0x80)) {
        return RET_UAPKI_INVALID_STRUCT;
    }
    for (size_t i = 0; i < sba_keklength.size(); i++) {
        kemri.kekLength = (kemri.kekLength << 8) | sba_keklength.buf()[i];
    }
    if ((kemri.kekLength == 0) || (kemri.kekLength > 0xFFFF)) return RET_UAPKI_INVALID_STRUCT;

    //  =ukm= (optional): [0] EXPLICIT OCTET STRING
    if (has_ukm) {
        vector<vector<uint8_t>> ukm;
        if (!Der::children(items[idx].data(), items[idx].size(), ukm) || (ukm.size() != 1) || (ukm[0][0] != 0x04)) return RET_UAPKI_INVALID_STRUCT;
        CHECK_NOT_NULL(kemri.baUkm = der_content(ukm[0]));
        idx++;
    }

    //  =wrap=, =encryptedKey=
    DO(parse_algid(items[idx++], kemri.keyEncryptionAlgorithm));
    CHECK_NOT_NULL(kemri.baEncryptedKey = der_content(items[idx++]));

cleanup:
    return ret;
}

int EnvelopedDataParser::parseEncryptedContentInfo (
        const EncryptedContentInfo_t& encryptedContentInfo,
        EncryptedContentInfo& parsedECI
)
{
    int ret = RET_OK;

    DO(Util::oidFromAsn1(&encryptedContentInfo.contentType, parsedECI.contentType));

    DO(Util::oidFromAsn1(&encryptedContentInfo.contentEncryptionAlgorithm.algorithm, parsedECI.contentEncryptionAlgo.algorithm));

    if (encryptedContentInfo.contentEncryptionAlgorithm.parameters) {
        const ANY_t* any_param = encryptedContentInfo.contentEncryptionAlgorithm.parameters;
        parsedECI.contentEncryptionAlgo.baParameters = ba_alloc_from_uint8(any_param->buf, any_param->size);
        if (!parsedECI.contentEncryptionAlgo.baParameters) {
            SET_ERROR(RET_UAPKI_GENERAL_ERROR);
        }
    }

cleanup:
    return ret;
}

int EnvelopedDataParser::parseOriginatorInfo (
        const OriginatorInfo_t& originatorInfo,
        OriginatorInfo& parsedOriginatorInfo
)
{
    int ret = RET_OK;

    //  =certs= (optional)
    if (originatorInfo.certs) {
        parsedOriginatorInfo.certs.resize((size_t)originatorInfo.certs->list.count);
        for (size_t i = 0; i < parsedOriginatorInfo.certs.size(); i++) {
            DO(asn_encode_ba(get_CertificateChoices_desc(), originatorInfo.certs->list.array[i], &parsedOriginatorInfo.certs[i]));
        }
    }

    //  =crls= (optional)
    if (originatorInfo.crls) {
        parsedOriginatorInfo.crls.resize((size_t)originatorInfo.crls->list.count);
        for (size_t i = 0; i < parsedOriginatorInfo.crls.size(); i++) {
            DO(asn_encode_ba(get_RevocationInfoChoices_desc(), originatorInfo.crls->list.array[i], &parsedOriginatorInfo.crls[i]));
        }
    }

cleanup:
    return ret;
}

int EnvelopedDataParser::parseUnprotectedAttrs (
        const Attributes_t* attrs,
        vector<UapkiNS::Attribute>& parsedAttrs
)
{
    int ret = RET_OK;

    if (attrs && (attrs->list.count > 0)) {
        parsedAttrs.resize(attrs->list.count);

        for (int i = 0; i < attrs->list.count; i++) {
            const Attribute_t* src_attr = attrs->list.array[i];
            UapkiNS::Attribute& dst_attr = parsedAttrs[i];

            //  =attrType=
            DO(Util::oidFromAsn1(&src_attr->type, dst_attr.type));

            //  =attrValues=
            if (src_attr->value.list.count > 0) {
                const AttributeValue_t* attr_value = src_attr->value.list.array[0];
                dst_attr.baValues = ba_alloc_from_uint8(attr_value->buf, attr_value->size);
            }
            else {
                dst_attr.baValues = ba_alloc();
            }
            if (!dst_attr.baValues) {
                SET_ERROR(RET_MEMORY_ALLOC_ERROR);
            }
        }
    }

cleanup:
    return ret;
}



EnvelopedDataParser::KeyAgreeRecipientIdentifier::KeyAgreeRecipientIdentifier (void)
    : m_KarId(nullptr)
{
    DEBUG_OUTCON(puts("EnvelopedDataParser::KeyAgreeRecipientIdentifier::KeyAgreeRecipientIdentifier()"));
}

EnvelopedDataParser::KeyAgreeRecipientIdentifier::~KeyAgreeRecipientIdentifier (void)
{
    DEBUG_OUTCON(puts("EnvelopedDataParser::KeyAgreeRecipientIdentifier::~KeyAgreeRecipientIdentifier()"));
    asn_free(get_KeyAgreeRecipientIdentifier_desc(), m_KarId);
}

KeyAgreeRecipientIdentifier_PR EnvelopedDataParser::KeyAgreeRecipientIdentifier::getType (void) const
{
    if (!m_KarId) return KeyAgreeRecipientIdentifier_PR_NOTHING;
    return m_KarId->present;
}

int EnvelopedDataParser::KeyAgreeRecipientIdentifier::parse (
        const ByteArray* baEncoded
)
{
    m_KarId = (KeyAgreeRecipientIdentifier_t*)asn_decode_ba_with_alloc(get_KeyAgreeRecipientIdentifier_desc(), baEncoded);
    return (m_KarId) ? RET_OK : RET_INVALID_PARAM;
}

int EnvelopedDataParser::KeyAgreeRecipientIdentifier::toIssuerAndSN (
        ByteArray** baIssuerAndSN
) const
{
    if (m_KarId->present != KeyAgreeRecipientIdentifier_PR_issuerAndSerialNumber) return RET_UAPKI_INVALID_STRUCT;

    return asn_encode_ba(get_IssuerAndSerialNumber_desc(), &m_KarId->choice.issuerAndSerialNumber, baIssuerAndSN);
}

int EnvelopedDataParser::KeyAgreeRecipientIdentifier::toIssuerAndSN (
        ByteArray** baIssuer,
        ByteArray** baSerialNumber
) const
{
    if (m_KarId->present != KeyAgreeRecipientIdentifier_PR_issuerAndSerialNumber) return RET_UAPKI_INVALID_STRUCT;

    //  =issuer=
    int ret = asn_encode_ba(get_Name_desc(), &m_KarId->choice.issuerAndSerialNumber.issuer, baIssuer);
    if (ret != RET_OK) return ret;
    //  =serialNumber=
    ret = asn_INTEGER2ba(&m_KarId->choice.issuerAndSerialNumber.serialNumber, baSerialNumber);
    if (ret != RET_OK) {
        ba_free(*baIssuer);
    }
    return ret;
}

int EnvelopedDataParser::KeyAgreeRecipientIdentifier::toRecipientKeyId (
        ByteArray** baSubjectKeyId
) const
{
    if (m_KarId->present != KeyAgreeRecipientIdentifier_PR_rKeyId) return RET_UAPKI_INVALID_STRUCT;

    //  =subjectKeyIdentifier=
    const int ret = asn_OCTSTRING2ba(&m_KarId->choice.rKeyId.subjectKeyIdentifier, baSubjectKeyId);
    //  =date= (optional) - ignored
    //  =other= (optional) - ignored

    return ret;
}

int EnvelopedDataParser::KeyAgreeRecipientIdentifier::toRecipientKeyId (
        ByteArray** baSubjectKeyId,
        uint64_t& date,
        ByteArray** baOtherKeyAttribute
) const
{
    if (m_KarId->present != KeyAgreeRecipientIdentifier_PR_rKeyId) return RET_UAPKI_INVALID_STRUCT;

    int ret = RET_OK;
    const RecipientKeyIdentifier_t& recip_keyid = m_KarId->choice.rKeyId;

    //  =subjectKeyIdentifier=
    DO(asn_OCTSTRING2ba(&recip_keyid.subjectKeyIdentifier, baSubjectKeyId));

    //  =date= (optional)
    if (recip_keyid.date) {
        DO(Util::genTimeFromAsn1(recip_keyid.date, date));
    }

    //  =other= (optional)
    if (recip_keyid.other) {
        DO(asn_encode_ba(get_OtherKeyAttribute_desc(), &recip_keyid.other, baOtherKeyAttribute));
    }

cleanup:
    return ret;
}



EnvelopedDataParser::KeyAgreeRecipientInfo::KeyAgreeRecipientInfo (void)
    : m_Version(0)
    , m_OriginatorType(OriginatorIdentifierOrKey_PR_NOTHING)
    , m_BaOriginator(nullptr)
    , m_BaUkm(nullptr)
{
    DEBUG_OUTCON(puts("EnvelopedDataParser::KeyAgreeRecipientInfo::KeyAgreeRecipientInfo()"));
}

EnvelopedDataParser::KeyAgreeRecipientInfo::~KeyAgreeRecipientInfo (void)
{
    DEBUG_OUTCON(puts("EnvelopedDataParser::KeyAgreeRecipientInfo::~KeyAgreeRecipientInfo()"));
    ba_free(m_BaOriginator);
    ba_free(m_BaUkm);
}

int EnvelopedDataParser::KeyAgreeRecipientInfo::parse (const KeyAgreeRecipientInfo_t& kari)
{
    int ret = RET_OK;
    long version = 0;

    //  =version=
    DO(asn_INTEGER2long(&kari.version, &version));
    m_Version = (uint32_t)version;
    if (m_Version != 3) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT_VERSION);
    }

    //  =originator=
    m_OriginatorType = kari.originator.present;
    DO(parseOriginator(kari.originator, &m_BaOriginator));

    //  =ukm= (optional)
    if (kari.ukm) {
        DO(asn_OCTSTRING2ba(kari.ukm, &m_BaUkm));
    }

    //  =keyEncryptionAlgorithm=
    DO(Util::oidFromAsn1(&kari.keyEncryptionAlgorithm.algorithm, m_KeyEncryptionAlgorithm.algorithm));
    if (kari.keyEncryptionAlgorithm.parameters) {
        const ANY_t* any_param = kari.keyEncryptionAlgorithm.parameters;
        m_KeyEncryptionAlgorithm.baParameters = ba_alloc_from_uint8(any_param->buf, any_param->size);
        if (!m_KeyEncryptionAlgorithm.baParameters) {
            SET_ERROR(RET_UAPKI_GENERAL_ERROR);
        }
    }

    //  =recipientEncryptedKeys=
    m_RecipientEncryptedKeys.resize((size_t)kari.recipientEncryptedKeys.list.count);
    for (size_t i = 0; i < m_RecipientEncryptedKeys.size(); i++) {
        const RecipientEncryptedKey_t* recip_ekey = kari.recipientEncryptedKeys.list.array[i];
        DO(asn_encode_ba(get_KeyAgreeRecipientIdentifier_desc(), &recip_ekey->rid, &m_RecipientEncryptedKeys[i].baRid));
        DO(asn_OCTSTRING2ba(&recip_ekey->encryptedKey, &m_RecipientEncryptedKeys[i].baEncryptedKey));
    }

cleanup:
    return ret;
}

int EnvelopedDataParser::KeyAgreeRecipientInfo::parseOriginator (
        const OriginatorIdentifierOrKey_t& originatorIdOrKey,
        ByteArray** baEncodedOriginator
)
{
    int ret = RET_OK;

    switch (originatorIdOrKey.present) {
    case OriginatorIdentifierOrKey_PR_issuerAndSerialNumber:
        DO(asn_encode_ba(get_IssuerAndSerialNumber_desc(), &originatorIdOrKey.choice.issuerAndSerialNumber, baEncodedOriginator));
        break;
    case OriginatorIdentifierOrKey_PR_subjectKeyIdentifier:
        DO(asn_OCTSTRING2ba(&originatorIdOrKey.choice.subjectKeyIdentifier, baEncodedOriginator));
        break;
    case OriginatorIdentifierOrKey_PR_originatorKey:
        DO(asn_encode_ba(get_OriginatorPublicKey_desc(), &originatorIdOrKey.choice.originatorKey, baEncodedOriginator));
        break;
    default:
        break;
    }

cleanup:
    return ret;
}


}   //  end namespace Pkcs7

}   //  end namespace UapkiNS