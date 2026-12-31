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

#define FILE_MARKER "uapki/doc-sign.cpp"

#include "doc-sign.h"
#include "doc-verify.h"
#include "uapki-ns-verify.h"
#include "der-helper.h"
#include "api-json-internal.h"
#include "attribute-helper.h"
#include "oid-utils.h"
#include "time-util.h"
#include "uapki-ns-util.h"
#include <algorithm>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif

#define DEBUG_OUTPUT_OUTSTREAM(msg,baData)
#ifndef DEBUG_OUTPUT_OUTSTREAM
DEBUG_OUTPUT_OUTSTREAM_FUNC
#define DEBUG_OUTPUT_OUTSTREAM(msg,baData) debug_output_stream(DEBUG_OUTSTREAM_FOPEN,"DOC-SIGN",msg,baData)
#endif

#if __cplusplus >= 201703L
    #define UAPKI_FALLTHROUGH [[fallthrough]]
#elif defined(__clang__)
    #define UAPKI_FALLTHROUGH [[clang::fallthrough]]
#elif defined(__GNUC__) && (__GNUC__ >= 7)
    #define UAPKI_FALLTHROUGH [[gnu::fallthrough]]
#elif defined(_MSC_VER)
    #define UAPKI_FALLTHROUGH __fallthrough
#else
    #define UAPKI_FALLTHROUGH ((void)0)
#endif

using namespace std;


namespace UapkiNS {

namespace Doc {

namespace Sign {


//  CAdES-XL, CAdES-A: the TSA is trusted by a trusted list, the OCSP response about its certificate is not obtained
static const char* WARNING_TSA_STATUS_NOT_EMBEDDED = "THE REVOCATION STATUS OF THE TSA CERTIFICATE IS NOT EMBEDDED";

static void add_unique_cert (
        vector<CertValidator::CertChainItem*>& certs,
        CertValidator::CertChainItem* item
)
{
    if (!item) return;

    for (const auto& it : certs) {
        if (item->getSubject()->equalCertId(it->getSubjectCertId())) {
            return;
        }
    }

    certs.push_back(item);
}   //  add_unique_cert


//  A signed attribute that occurs once is repeated (RFC 5652, 11.1 - 11.3; RFC 5035, 3 and 5; EN 319 122-1, 5.2.9.1;
//  RFC 6211, 2)
static bool has_repeated_attr (
        const Attributes_t* attrs
)
{
    for (const char* type : {
        OID_PKCS9_CONTENT_TYPE, OID_PKCS9_MESSAGE_DIGEST, OID_PKCS9_SIGNING_TIME,
        OID_PKCS9_SIGNING_CERTIFICATE, OID_PKCS9_SIGNING_CERTIFICATE_V2, OID_PKCS9_SIG_POLICY_ID,
        OID_PKCS9_ALGORITHM_PROTECTION
    }) {
        int count = 0;
        for (int i = 0; i < attrs->list.count; i++) {
            count += OID_is_equal_oid(&attrs->list.array[i]->type, type) ? 1 : 0;
        }
        if (count > 1) return true;
    }
    return false;
}   //  has_repeated_attr


SharedData::SharedData (void)
    : cerSigner(nullptr)
{
}

int SharedData::encodeSignaturePolicy (
        const string& sigPolicyiId
)
{
    //  The hash of the policy is not known: the hash algorithm of the signature and a zero-hash value of its length
    //  (EN 319 122-1, 5.2.9.1)
    return AttributeHelper::encodeSignaturePolicy(sigPolicyiId, aidAux, hash_get_size(hashAux), &encodedSignPolicy);
}

int SharedData::encodeSigningCertificate (void)
{
    int ret = RET_OK;
    const UapkiNS::EssCertId* ess_certid = nullptr;

    CHECK_PARAM(cerSigner != nullptr);

    DO(cerSigner->generateEssCertId(aidAux, &ess_certid));
    DO(AttributeHelper::encodeSigningCertificate(*ess_certid, &encodedSigningCert));

cleanup:
    return ret;
}

int SharedData::paramsBySignatureFormat (void)
{
    switch (signatureFormat) {
    case SignatureFormat::CADES_B_LTA:
    case SignatureFormat::CADES_B_LT:
        //  B-T with signing-time and the signing certificate (EN 319 122-1, table 1), then its validation data
        //  (and archive-time-stamp-v3) by Augment::augmentCms
        //  The content time-stamp is optional in every format (EN 319 122-1, table 1): includeContentTS
        includeCert = true;
        includeTime = true;
        includeSignatureTS = true;
        isCadesFormat = true;
        sidUseKeyId = false;
        break;
    case SignatureFormat::CADES_A:      //  CADES_A  >  CADES_XL
        UAPKI_FALLTHROUGH;
    case SignatureFormat::CADES_XL:     //  CADES_XL >  CADES_C
        UAPKI_FALLTHROUGH;
    case SignatureFormat::CADES_C:      //  CADES_C  >  CADES_T
        includeCert = true;
        isCadesCXA = true;
        UAPKI_FALLTHROUGH;
    case SignatureFormat::CADES_T:      //  CADES_T  >  CADES_BES
        includeSignatureTS = true;
        UAPKI_FALLTHROUGH;
    case SignatureFormat::CADES_BES:
        isCadesFormat = true;
        sidUseKeyId = false;
        break;
    case SignatureFormat::CMS_SID_KEYID:
        sidUseKeyId = true;
        break;
    case SignatureFormat::RAW:
        break;
    default:
        return RET_UAPKI_INVALID_PARAMETER;
    }

    return RET_OK;
}

int SharedData::setupAlgorithms (void)
{
    int ret = RET_OK;

    if (oid_is_equal(OID_RSA_PSS, aidSignature.algorithm.c_str())) {
        //  RSASSA-PSS does not name the hash: it is "digestAlgo" (SHA-256 by default), the same for the data and
        //  for the signature (RFC 4056, 3). The parameters of the signature algorithm: this hash, MGF1 with it,
        //  the salt of its length (RFC 4055, 3.1). The modulus of the key is not less than 2 * hash length + 2 bytes
        hashSignature = aidDigest.algorithm.empty()
            ? HashAlg::HASH_ALG_SHA256 : UapkiNS::Verify::digestAlgoOfRequest(aidDigest);
        if (hashSignature == HashAlg::HASH_ALG_UNDEFINED) {
            SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
        }
        aidDigest.algorithm = string(hash_to_oid(hashSignature));
        ba_free(aidSignature.baParameters);
        aidSignature.baParameters = nullptr;
        DO(UapkiNS::Verify::rsaPssParamsEncode(hashSignature, &aidSignature.baParameters));
    }
    else if (signature_signs_message(aidSignature.algorithm.c_str())) {
        //  ML-DSA (RFC 9882): the message itself is signed. The content is hashed by "digestAlgo", SHA-512 by
        //  default (it suits every parameter set). DSTU 9212 "Vershyna" goes the same way, with the content hashed
        //  by DSTU 7564: 256 bits for the mode 128/64, 512 bits for the others
        if (signature_from_oid(aidSignature.algorithm.c_str()) == SIGN_DSTU9212) {
            hashSignature = oid_is_equal(OID_DSTU9212_128_64, aidSignature.algorithm.c_str())
                ? HashAlg::HASH_ALG_DSTU7564_256 : HashAlg::HASH_ALG_DSTU7564_512;
        }
        else if (signature_from_oid(aidSignature.algorithm.c_str()) == SIGN_SM2DSA) {
            //  SM2: the content is hashed by SM3
            hashSignature = HashAlg::HASH_ALG_SM3;
        }
        else if (oid_is_equal(OID_ED448, aidSignature.algorithm.c_str())) {
            //  Ed448: the content is hashed by SHAKE256 of 64 bytes (RFC 8419, 2.3)
            hashSignature = HashAlg::HASH_ALG_SHAKE256;
        }
        else if (signature_from_oid(aidSignature.algorithm.c_str()) == SIGN_SLH_DSA) {
            //  SLH-DSA: the content is hashed by the hash function of the parameter set (RFC 9814, 4)
            const int params = slhdsa_params_from_oid(aidSignature.algorithm.c_str());
            const bool is_128 = (slhdsa_pubkey_size((SlhdsaParams)params) == 32);
            hashSignature = (params >= SLHDSA_SHAKE_128S)
                ? (is_128 ? HashAlg::HASH_ALG_SHAKE128 : HashAlg::HASH_ALG_SHAKE256)
                : (is_128 ? HashAlg::HASH_ALG_SHA256 : HashAlg::HASH_ALG_SHA512);
        }
        else {
            hashSignature = HashAlg::HASH_ALG_SHA512;
        }
    }
    else {
        hashSignature = hash_from_oid(aidSignature.algorithm.c_str());
    }
    if (hashSignature == HashAlg::HASH_ALG_UNDEFINED) {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }

    if (aidDigest.algorithm.empty() || (signatureFormat == SignatureFormat::RAW)) {
        //  XAdES: the digests of the references are not of SHAKE - its output length is not in the algorithm URI
        const bool is_shake = (hashSignature == HashAlg::HASH_ALG_SHAKE128) || (hashSignature == HashAlg::HASH_ALG_SHAKE256);
        hashDigest = (isXades && is_shake) ? HashAlg::HASH_ALG_SHA512 : hashSignature;
        aidDigest.algorithm = string(hash_to_oid(hashDigest));
    }
    else {
        hashDigest = UapkiNS::Verify::digestAlgoOfRequest(aidDigest);
    }
    if (hashDigest == HashAlg::HASH_ALG_UNDEFINED) {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }
    DO(checkDigestOfSignature(aidSignature.algorithm, hashDigest, !isXades));
    DO(setupAuxDigest());

cleanup:
    return ret;
}

int SharedData::checkDigestOfSignature (
        const string& signAlgo,
        const HashAlg hashDigest,
        const bool isCms
)
{
    //  RFC 8419, 2.3 and 3.1 (EdDSA in CMS): the content is hashed by SHA-512 for Ed25519, by SHAKE256 of 512 bits for Ed448
    if (isCms) {
        if (oid_is_equal(OID_ED25519, signAlgo.c_str()) && (hashDigest != HashAlg::HASH_ALG_SHA512)) return RET_UAPKI_INVALID_PARAMETER;
        if (oid_is_equal(OID_ED448, signAlgo.c_str()) && (hashDigest != HashAlg::HASH_ALG_SHAKE256)) return RET_UAPKI_INVALID_PARAMETER;
    }

    if (signature_from_oid(signAlgo.c_str()) == SIGN_SLH_DSA) {
        //  RFC 9814, 4: the hash of the content is at least twice the hash of the SLH-DSA tree - as long as the public key
        const int params = slhdsa_params_from_oid(signAlgo.c_str());
        if (hash_get_size(hashDigest) < slhdsa_pubkey_size((SlhdsaParams)params)) return RET_UAPKI_INVALID_PARAMETER;
    }
    return RET_OK;
}

int SharedData::setupAuxDigest (void)
{
    return UapkiNS::Verify::auxDigestAlgo(aidDigest, hashAux, aidAux);
}

int SharedData::setupTsp (
        const LibraryConfig::TspParams& tspParams
)
{
    tsp.certReq = tspParams.certReq;
    tsp.nonceLen = tspParams.nonceLen;
    tsp.policyId = tspParams.policyId;
    tspUris(tspParams, cerSigner, tsp.uris, tspFallbackUris);

    if (tsp.uris.empty() && tspFallbackUris.empty()) return RET_UAPKI_TSP_URL_NOT_PRESENT;

    return RET_OK;
}


SigningDoc::SigningDoc (void)
    : sharedData(nullptr)
    , signerInfo(nullptr)
    , isDigest(false)
    , signingTime(0)
    , contentTimeStamp(0)
    , signatureTimeStamp(0)
    , archiveTimeStamp(0)
    , freshnessTime(0)
{
    DEBUG_OUTCON(puts("SigningDoc::SigningDoc()"));
}

SigningDoc::~SigningDoc (void)
{
    DEBUG_OUTCON(puts("SigningDoc::~SigningDoc()"));
    for (auto& it : m_SignedAttrs) {
        delete it;
    }
    for (auto& it : m_UnsignedAttrs) {
        delete it;
    }
}

int SigningDoc::init (
        SharedData* iSharedData
)
{
    sharedData = iSharedData;
    if (!sharedData) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    if (sharedData->signatureFormat != SignatureFormat::RAW) {
        ret = builder.init();
        if (ret != RET_OK) return ret;

        for (size_t i = 0; i < MAX_TIMESTAMPS; i++) {
            (void)certValidatorTs[i].init(sharedData->certValidator);
        }

        ret = builder.addSignerInfo();
        if (ret != RET_OK) return ret;

        signerInfo = builder.getSignerInfo(0);
        if (
            oid_is_equal(OID_ED448, sharedData->aidSignature.algorithm.c_str()) &&
            (sharedData->hashDigest == HashAlg::HASH_ALG_SHAKE256)
        ) {
            //  Ed448 (RFC 8419, 3.1): digestAlgorithm is id-shake256-len with the parameter 512
            static const uint8_t LEN_512[] = { 0x02, 0x02, 0x02, 0x00 };
            const UapkiNS::AlgorithmIdentifier aid_shake256len(
                string(OID_SHA3_SHAKE256_LEN), ba_alloc_from_uint8(LEN_512, sizeof(LEN_512))
            );
            DO(signerInfo->setDigestAlgorithm(aid_shake256len));
        }
        else {
            DO(signerInfo->setDigestAlgorithm(sharedData->aidDigest));
        }

        //  CAdES-A: the archive time-stamp is added to the encoded signature by Augment::addArchiveTimeStamp
        DO(m_ArchiveTsHelper.init(nullptr));

        if (sharedData->includeCert) {
            const ByteArray* ba_certencoded = sharedData->cerSigner->getEncoded();
            DO(builder.addCertificate(ba_certencoded));
            if (m_ArchiveTsHelper.isEnabled()) {
                DO(m_ArchiveTsHelper.addCertificate(ba_certencoded));
            }
        }
    }

cleanup:
    return ret;
}

int SigningDoc::addArchiveAttribute (
        const string& type,
        const ByteArray* baValues
)
{
    const Attribute attr_atsv3(type, baValues);
    return signerInfo->addUnsignedAttr(attr_atsv3);
}

int SigningDoc::addSignedAttribute (
        const string& type,
        const ByteArray* baValues
)
{
    Attribute* attr = new Attribute(type, baValues);
    if (!attr) return RET_UAPKI_GENERAL_ERROR;

    m_SignedAttrs.push_back(attr);
    return RET_OK;
}

int SigningDoc::addTimestamp (
        const TsAttr tsAttr
)
{
    int ret = RET_OK;
    Tsp::TspHelper tsp_helper;
    SmartBA sba_hashvalue;

    DO(tsp_helper.init());

    switch (tsAttr) {
    case TsAttr::CONTENT_TIMESTAMP:
        if (sharedData->hashAux == sharedData->hashDigest) {
            DO(tsp_helper.setMessageImprint(sharedData->aidAux, messageDigest.get()));
        }
        else {
            //  The message-digest is of SHAKE: the content itself is hashed (EN 319 122-1, 5.2.8)
            if (isDigest || !contentHasher.isPresent()) {
                SET_ERROR(RET_UAPKI_CONTENT_NOT_PRESENT);
            }
            DO(contentHasher.digestWithAffixes(sharedData->hashAux, vector<uint8_t>(), vector<uint8_t>(), &sba_hashvalue));
            DO(tsp_helper.setMessageImprint(sharedData->aidAux, sba_hashvalue.get()));
        }
        break;
    case TsAttr::TIMESTAMP_TOKEN:
        DO(digestSignature(&sba_hashvalue));
        DO(tsp_helper.setMessageImprint(sharedData->aidAux, sba_hashvalue.get()));
        break;
    case TsAttr::ARCHIVE_TIMESTAMP:
        DO(tsp_helper.setMessageImprint(sharedData->aidDigest, getAtsHash()));
        break;
    default:
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        break;
    }

    DO(getTimestamp(certValidatorTs[(uint32_t)tsAttr], tsp_helper));

    switch (tsAttr) {
    case TsAttr::CONTENT_TIMESTAMP:
        DO(addSignedAttribute(string(OID_PKCS9_CONTENT_TIMESTAMP), tsp_helper.getTsToken(true)));
        contentTimeStamp = tsp_helper.getGenTime();
        break;
    case TsAttr::TIMESTAMP_TOKEN:
        DO(addUnsignedAttribute(OID_PKCS9_TIMESTAMP_TOKEN, tsp_helper.getTsToken(true)));
        signatureTimeStamp = tsp_helper.getGenTime();
        break;
    case TsAttr::ARCHIVE_TIMESTAMP:
        DO(addArchiveAttribute(OID_ETSI_ARCHIVE_TIMESTAMP_V3, tsp_helper.getTsToken(true)));
        archiveTimeStamp = tsp_helper.getGenTime();
        break;
    default:
        break;
    }

cleanup:
    return ret;
}

int SigningDoc::addUnsignedAttribute (
        const string& type,
        const ByteArray* baValues
)
{
    Attribute* attr = new Attribute(type, baValues);
    if (!attr) return RET_UAPKI_GENERAL_ERROR;

    m_UnsignedAttrs.push_back(attr);
    return RET_OK;
}

int SigningDoc::buildSignedAttributes (void)
{
    int ret = RET_OK;
    const SignAlg sign_alg = signature_from_oid(sharedData->aidSignature.algorithm.c_str());

    //  Add mandatory attrs (CMS/CAdES)
    DO(signerInfo->addSignedAttrContentType(contentType));
    DO(signerInfo->addSignedAttrMessageDigest(messageDigest.get()));
    if (sharedData->includeTime) {
        if (signingTime == 0) {
            signingTime = TimeUtil::mtimeNow();
        }
        DO(signerInfo->addSignedAttrSigningTime(signingTime));
    }

    //  Add CAdES-signed attrs
    if (!sharedData->encodedSigningCert.empty()) {
        DO(signerInfo->addSignedAttr(OID_PKCS9_SIGNING_CERTIFICATE_V2, sharedData->encodedSigningCert.get()));
    }
    if (!sharedData->encodedSignPolicy.empty()) {
        DO(signerInfo->addSignedAttr(OID_PKCS9_SIG_POLICY_ID, sharedData->encodedSignPolicy.get()));
    }
    //  ML-DSA, SLH-DSA: the algorithms of the SignerInfo are protected (RFC 9882, 4; RFC 9814, 5; RFC 6211, 2)
    if ((sign_alg == SIGN_ML_DSA) || (sign_alg == SIGN_SLH_DSA)) {
        SmartBA sba_protection;
        DO(AttributeHelper::encodeAlgorithmProtection(sharedData->aidDigest, sharedData->aidSignature, &sba_protection));
        DO(signerInfo->addSignedAttr(OID_PKCS9_ALGORITHM_PROTECTION, sba_protection.get()));
    }

    //  Add other signed attrs
    for (auto& it : m_SignedAttrs) {
        DO(signerInfo->addSignedAttr(*it));
    }
    if (has_repeated_attr(signerInfo->getSignedAttrs())) {
        SET_ERROR(RET_UAPKI_INVALID_ATTRIBUTE);
    }

    DO(signerInfo->encodeSignedAttrs());

    if (m_ArchiveTsHelper.isEnabled()) {
        DO(m_ArchiveTsHelper.setHashContent(contentType, messageDigest.get()));
    }

cleanup:
    return ret;
}

int SigningDoc::buildSignedData (void)
{
    if (!signerInfo) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;

    DO(builder.setEncapContentInfo(contentType, (sharedData->detachedData) ? nullptr : contentHasher.getContentBytes()));
    DO(signerInfo->encodeUnsignedAttrs());

    DO(builder.encode());

cleanup:
    return ret;
}

int SigningDoc::buildUnsignedAttributes (void)
{
    int ret = RET_OK;

    const vector<CertValidator::CertChainItem*> collected_certs = collectCerts();
    SmartBA sba_certificaterefs, sba_revocationrefs;
    SmartBA sba_certvalues, sba_revocationvalues;

    //  The references and values are of the signer path; the revocation ones: the signing certificate first
    CertValidator::CertChainItem* signer_item = nullptr;
    const vector<CertValidator::CertChainItem*> ca_certs = collectSignerCerts(&signer_item);
    vector<CertValidator::CertChainItem*> revoc_certs;
    if (signer_item) {
        revoc_certs.push_back(signer_item);
    }
    revoc_certs.insert(revoc_certs.end(), ca_certs.begin(), ca_certs.end());
    (void)collected_certs;

    switch (sharedData->signatureFormat) {
    case SignatureFormat::CADES_C:
        if (!ca_certs.empty()) {
            DO(encodeCertificateRefs(ca_certs, &sba_certificaterefs));
        }
        DO(encodeRevocationRefs(revoc_certs, &sba_revocationrefs));
        break;
    case SignatureFormat::CADES_XL:
    case SignatureFormat::CADES_A:
        if (!ca_certs.empty()) {
            DO(encodeCertificateRefs(ca_certs, &sba_certificaterefs));
            DO(encodeCertValues(ca_certs, &sba_certvalues));
        }
        DO(encodeRevocationRefs(revoc_certs, &sba_revocationrefs));
        DO(encodeRevocationValues(revoc_certs, &sba_revocationvalues));
        DO(addTspValidationData());
        break;
    default:
        break;
    }

    //  Add CAdES-unsigned attrs
    if (!sba_certificaterefs.empty()) {
        DO(signerInfo->addUnsignedAttr(OID_PKCS9_CERTIFICATE_REFS, sba_certificaterefs.get()));
    }
    if (!sba_revocationrefs.empty()) {
        DO(signerInfo->addUnsignedAttr(OID_PKCS9_REVOCATION_REFS, sba_revocationrefs.get()));
    }
    if (!sba_certvalues.empty()) {
        DO(signerInfo->addUnsignedAttr(OID_PKCS9_CERT_VALUES, sba_certvalues.get()));
    }
    if (!sba_revocationvalues.empty()) {
        DO(signerInfo->addUnsignedAttr(OID_PKCS9_REVOCATION_VALUES, sba_revocationvalues.get()));
    }

    //  Add other unsigned attrs
    for (const auto& it : m_UnsignedAttrs) {
        DO(signerInfo->addUnsignedAttr(*it));
    }

    if (m_ArchiveTsHelper.isEnabled()) {
        DO(m_ArchiveTsHelper.setSignerInfo(signerInfo->getAsn1Data()));
        DO(m_ArchiveTsHelper.setUnsignedAttrs(signerInfo->getUnsignedAttrs()));
        DO(m_ArchiveTsHelper.calcHash());
    }

cleanup:
    return ret;
}

int SigningDoc::digestMessage (void)
{
    int ret = RET_OK;

    if (!isDigest) {
        DO(contentHasher.digest(sharedData->hashDigest));
        if (!messageDigest.set(ba_copy_with_alloc(contentHasher.getHashValue(), 0, 0))) {
            ret = RET_UAPKI_GENERAL_ERROR;
        }
    }
    else {
        //  RAW by a key that signs the message itself (ML-DSA): it is a message representative, its length is
        //  checked when the key signs
        const bool is_mu = (sharedData->signatureFormat == SignatureFormat::RAW)
            && signature_signs_message(sharedData->aidSignature.algorithm.c_str());
        const size_t hash_size = ba_get_len(contentHasher.getContentBytes());
        if (is_mu ? (hash_size > 0) : (hash_size == hash_get_size(sharedData->hashDigest))) {
            if (!messageDigest.set(ba_copy_with_alloc(contentHasher.getContentBytes(), 0, 0))) {
                ret = RET_UAPKI_GENERAL_ERROR;
            }
        }
        else {
            ret = RET_UAPKI_INVALID_PARAMETER;
        }
    }

cleanup:
    return ret;
}

int SigningDoc::digestSignature (
        ByteArray** baHash
)
{
    int ret = RET_OK;

    CHECK_PARAM(baHash != nullptr);

    DO(::hash(sharedData->hashAux, signature.get(), baHash));

cleanup:
    return ret;
}

int SigningDoc::digestSignedAttributes (void)
{
    int ret = RET_OK;

    DO(::hash(sharedData->hashSignature, signerInfo->getSignedAttrsEncoded(), &hashSignedAttrs));

cleanup:
    return ret;
}

int SigningDoc::getTimestamp (
        CertValidator::CertValidator& certValidator,
        Tsp::TspHelper& tspHelper
)
{
    int ret = RET_OK;
    const LibraryConfig::TspParams& tsp_params = sharedData->tsp;
    SmartBA sba_resp, sba_tstinfo, sba_tstoken;
    Cert::CerItem* cer_signer = nullptr;

    if (tsp_params.nonceLen > 0) {
        DO(tspHelper.genNonce(tsp_params.nonceLen));
    }
    DO(tspHelper.setCertReq(tsp_params.certReq));
    DO(tspHelper.setReqPolicy(tsp_params.policyId));

    DO(tspHelper.encodeRequest());

    DO(requestTimestamp(
        certValidator.getLibConfig()->getHttp(),
        tsp_params.uris,
        sharedData->tspFallbackUris,
        tspHelper,
        tspUri
    ));

    DO(verifySignedData(
        certValidator,
        tspHelper.getTsToken(),
        &cer_signer
    ));

    DO(certValidator.getStatus(
        cer_signer,
        CertValidator::CertEntity::TSP,
        TimeUtil::mtimeNow()
    ));

    if (
        (sharedData->signatureFormat == SignatureFormat::CADES_XL) ||
        (sharedData->signatureFormat == SignatureFormat::CADES_A)
    ) {
        bool is_obtained = false;
        DO(certValidator.obtainTsaAnchorStatus(cer_signer, is_obtained));
        if (!is_obtained) warnTsaStatusNotEmbedded();
    }

    DO(tspHelper.tstInfoIsEqualRequest());

cleanup:
    return ret;
}

void SigningDoc::warnTsaStatusNotEmbedded (void)
{
    if (std::find(warnings.begin(), warnings.end(), WARNING_TSA_STATUS_NOT_EMBEDDED) == warnings.end()) {
        warnings.push_back(WARNING_TSA_STATUS_NOT_EMBEDDED);
    }
}

int SigningDoc::obtainFreshStatus (void)
{
    int ret = RET_OK;
    const uint32_t freshness = sharedData->options.revocationFreshness;

    //  Before signing the status is determined as without the option; the option is about the status after the signature
    //  time-stamp: a signature without it has nothing to obtain
    if (signatureTimeStamp == 0) return RET_OK;

    freshnessTime = CertValidator::freshnessTime(signatureTimeStamp, freshness);
    DO(sharedData->certValidator.obtainFreshStatus(freshnessTime, freshness));
    for (auto& it : certValidatorTs) {
        ret = it.obtainFreshStatus(freshnessTime, freshness);
        //  CAdES-XL and CAdES-A need no status data of a TSA (RFC 5126, 6.2.2 and 6.3.4): data that is not fresh or is not
        //  obtained, for any reason but a revocation, is left out with a warning, as the status of a TSA of a trusted list
        //  that is not obtained
        if (
            (ret != RET_OK) && (ret != RET_UAPKI_CERT_STATUS_REVOKED) && (
                (sharedData->signatureFormat == SignatureFormat::CADES_XL) ||
                (sharedData->signatureFormat == SignatureFormat::CADES_A)
            )
        ) {
            it.dropStatusData();
            warnTsaStatusNotEmbedded();
            ret = RET_OK;
        }
        DO(ret);
    }

cleanup:
    return ret;
}

int SigningDoc::importSignedAttributes (
        const ByteArray* baEncoded
)
{
    int ret = RET_OK;
    vector<UapkiNS::Attribute> signed_attrs;
    Attributes_t* attrs = (Attributes_t*)asn_decode_ba_with_alloc(get_Attributes_desc(), baEncoded);
    bool present_signingcertv2 = false;

    if ((!attrs) || (attrs->list.count < 2)) {
        SET_ERROR(RET_UAPKI_INVALID_ATTRIBUTE);
    }

    signed_attrs.resize(attrs->list.count);
    for (int i = 0; i < attrs->list.count; i++) {
        DO(Util::attributeFromAsn1(*attrs->list.array[i], signed_attrs[i]));
    }

    for (const auto& it : signed_attrs) {
        if (it.type == string(OID_PKCS9_CONTENT_TYPE)) {
            DO(AttributeHelper::decodeContentType(it.baValues, contentType));
        }
        else if (it.type == string(OID_PKCS9_MESSAGE_DIGEST)) {
            messageDigest.clear();
            DO(AttributeHelper::decodeMessageDigest(it.baValues, &messageDigest));
        }
        else if (it.type == string(OID_PKCS9_SIGNING_TIME)) {
            DO(AttributeHelper::decodeSigningTime(it.baValues, signingTime));
        }
        else if (it.type == string(OID_PKCS9_SIGNING_CERTIFICATE_V2)) {
            present_signingcertv2 = true;
        }
    }

    if (contentType.empty() || messageDigest.empty()) {
        SET_ERROR(RET_UAPKI_ATTRIBUTE_NOT_PRESENT);
    }
    if (hash_get_size(sharedData->hashDigest) != messageDigest.size()) {
        SET_ERROR(RET_UAPKI_INVALID_HASH_SIZE);
    }
    if ((sharedData->signatureFormat >= SignatureFormat::CADES_BES) && !present_signingcertv2) {
        SET_ERROR(RET_UAPKI_ATTRIBUTE_NOT_PRESENT);
    }

    //  B-LT, B-LTA: signing-time is mandatory (EN 319 122-1, table 1)
    if (
        ((sharedData->signatureFormat == SignatureFormat::CADES_B_LT) || (sharedData->signatureFormat == SignatureFormat::CADES_B_LTA)) &&
        (signingTime == 0)
    ) {
        SET_ERROR(RET_UAPKI_ATTRIBUTE_NOT_PRESENT);
    }

    DO(signerInfo->setSignedAttrs(signed_attrs));
    DO(signerInfo->encodeSignedAttrs());
    if (m_ArchiveTsHelper.isEnabled()) {
        DO(m_ArchiveTsHelper.setHashContent(contentType, messageDigest.get()));
    }

cleanup:
    asn_free(get_Attributes_desc(), attrs);
    return ret;
}

int SigningDoc::setSignature (
        const ByteArray* baSignValue
)
{
    int ret = RET_OK;

    DO(signerInfo->setSignature(sharedData->aidSignature, baSignValue));
    (void)signature.set((ByteArray*)baSignValue);

cleanup:
    return ret;
}

int SigningDoc::setupSignerIdentifier (void)
{
    int ret = RET_OK;
    SmartBA sba_sid;
    uint32_t version = 0;

    if (!sharedData->sidUseKeyId) {
        DO(sharedData->cerSigner->getIssuerAndSN(&sba_sid));
        DO(signerInfo->setSid(Pkcs7::SignerIdentifierType::ISSUER_AND_SN, sba_sid.get()));
        version = 1;
    }
    else {
        //  subjectKeyIdentifier of the signing certificate (RFC 5652, 5.3): for DSTU 4145 it may be the hash
        //  DSTU 7564 of the key while the key id of the storage is the hash GOST 34.311; the key id without
        //  a certificate
        const ByteArray* ba_keyid = (sharedData->cerSigner) ? sharedData->cerSigner->getKeyId() : sharedData->keyId.get();
        DEBUG_OUTCON(printf("sid keyId, hex:"); ba_print(stdout, ba_keyid));
        DO(signerInfo->setSid(Pkcs7::SignerIdentifierType::SUBJECT_KEYID, ba_keyid));
        version = 3;
    }
    DEBUG_OUTCON(printf("SigningDoc::setupSignerIdentifier(), sba_sid, hex:"); ba_print(stdout, sba_sid.get()));
    DO(signerInfo->setVersion(version));

cleanup:
    return ret;
}

ByteArray* SigningDoc::getEncoded (void)
{
    if (!augmented.empty()) return augmented.get();
    return (sharedData->signatureFormat != SignatureFormat::RAW)
        ? builder.getEncoded() : signature.get();
}

int SigningDoc::collectExpectedItems (
        CertValidator::CertValidator& certValidator
) const
{
    int ret = RET_OK;
    for (size_t i = 0; i < MAX_TIMESTAMPS; i++) {
        DO(certValidator.addExpectedCerts(certValidatorTs[i].getExpectedCerts()));
        DO(certValidator.addExpectedCrls(certValidatorTs[i].getExpectedCrls()));
    }

cleanup:
    return ret;
}

vector<CertValidator::CertChainItem*> SigningDoc::collectSignerCerts (
        CertValidator::CertChainItem** signerItem
) const
{
    vector<CertValidator::CertChainItem*> rv_certs;
    *signerItem = nullptr;
    for (const auto it : sharedData->certValidator.getCertChain()) {
        if (!*signerItem && (it->getSubject() == sharedData->cerSigner)) {
            *signerItem = it;
            continue;
        }
        add_unique_cert(rv_certs, it);
    }
    for (const auto it : sharedData->certValidator.getObtainedCerts()) {
        if (it->getSubject() != sharedData->cerSigner) {
            add_unique_cert(rv_certs, it);
        }
    }
    return rv_certs;
}

vector<CertValidator::CertChainItem*> SigningDoc::collectTspCerts (void) const
{
    vector<CertValidator::CertChainItem*> rv_certs;
    for (const auto ts_attr : { TsAttr::CONTENT_TIMESTAMP, TsAttr::TIMESTAMP_TOKEN }) {
        const CertValidator::CertValidator& cert_validator = certValidatorTs[(uint32_t)ts_attr];
        for (const auto it : cert_validator.getCertChain()) {
            add_unique_cert(rv_certs, it);
        }
        for (const auto it : cert_validator.getObtainedCerts()) {
            add_unique_cert(rv_certs, it);
        }
    }
    return rv_certs;
}

void tspUris (
        const LibraryConfig::TspParams& tspParams,
        const Cert::CerItem* cerSigner,
        vector<string>& certUris,
        vector<string>& configUris
)
{
    certUris.clear();
    configUris.clear();
    if (cerSigner && !(tspParams.forced && !tspParams.uris.empty())) {
        certUris = cerSigner->getUris().tsp;
    }
    for (const auto& it : tspParams.uris) {
        if (std::find(certUris.begin(), certUris.end(), it) == certUris.end()) {
            configUris.push_back(it);
        }
    }
}

int requestTimestamp (
        const HttpHelper::Params& httpParams,
        const vector<string>& certUris,
        const vector<string>& configUris,
        Tsp::TspHelper& tspHelper,
        string& tspUri
)
{
    vector<string> candidates;
    auto add = [&candidates](const string& uri) {
        if (std::find(candidates.begin(), candidates.end(), uri) == candidates.end()) {
            candidates.push_back(uri);
        }
    };
    if (!tspUri.empty()) {
        add(tspUri);
    }
    for (const auto& it : HttpHelper::randomURIs(certUris)) {
        add(it);
    }
    for (const auto& it : configUris) {
        add(it);
    }
    if (candidates.empty()) return RET_UAPKI_TSP_URL_NOT_PRESENT;

    int rv = RET_UAPKI_TSP_NOT_RESPONDING;
    for (const auto& it : candidates) {
        SmartBA sba_resp;
        DEBUG_OUTPUT_OUTSTREAM(string("TSP-request, url=") + it, tspHelper.getRequestEncoded());
        int ret = HttpHelper::post(
            httpParams,
            it,
            HttpHelper::CONTENT_TYPE_TSP_REQUEST,
            tspHelper.getRequestEncoded(),
            &sba_resp
        );
        DEBUG_OUTPUT_OUTSTREAM(string("TSP-response, url=") + it, sba_resp.get());
        if (ret != RET_OK) continue;

        //  A TSA that refuses (e.g. an unsupported hash algorithm) or answers wrongly: the next one
        ret = tspHelper.parseResponse(sba_resp.get());
        if (ret != RET_OK) {
            rv = ret;
            continue;
        }
        if (
            (tspHelper.getStatus() != Tsp::PkiStatus::GRANTED) &&
            (tspHelper.getStatus() != Tsp::PkiStatus::GRANTED_WITHMODS)
        ) {
            rv = RET_UAPKI_TSP_RESPONSE_NOT_GRANTED;
            continue;
        }
        tspUri = it;
        return RET_OK;
    }
    return rv;
}

//  Unsigned attributes added to the (first) SignerInfo of a CMS ContentInfo, the other bytes kept as they are
//  (the TSA signature covers TSTInfo and the signed attributes only). The elements around the attributes may have
//  the indefinite length (BER): they are written with the definite one
int addUnsignedAttrsToToken (
        const ByteArray* baToken,
        const vector<vector<uint8_t>>& encodedAttrs,
        ByteArray** baResult
)
{
    vector<vector<uint8_t>> ci, wrap, sdata, sinfos, sinfo, attrs;
    if (
        !Der::childrenBer(ba_get_buf_const(baToken), ba_get_len(baToken), ci) || (ci.size() != 2) ||
        !Der::childrenBer(ci[1].data(), ci[1].size(), wrap) || (wrap.size() != 1) ||
        !Der::childrenBer(wrap[0].data(), wrap[0].size(), sdata) || sdata.empty() || (sdata.back()[0] != 0x31) ||
        !Der::childrenBer(sdata.back().data(), sdata.back().size(), sinfos) || sinfos.empty() ||
        !Der::childrenBer(sinfos[0].data(), sinfos[0].size(), sinfo) || sinfo.empty()
    ) {
        return RET_UAPKI_INVALID_STRUCT;
    }

    vector<uint8_t> unsigned_attrs;
    if (sinfo.back()[0] == 0xA1) {
        if (!Der::childrenBer(sinfo.back().data(), sinfo.back().size(), attrs)) return RET_UAPKI_INVALID_STRUCT;
        for (const auto& it : attrs) {
            unsigned_attrs.insert(unsigned_attrs.end(), it.begin(), it.end());
        }
        sinfo.pop_back();
    }
    for (const auto& it : encodedAttrs) {
        unsigned_attrs.insert(unsigned_attrs.end(), it.begin(), it.end());
    }
    sinfo.push_back(Der::wrap(0xA1, unsigned_attrs));

    auto concat = [](const vector<vector<uint8_t>>& items) {
        vector<uint8_t> rv;
        for (const auto& it : items) rv.insert(rv.end(), it.begin(), it.end());
        return rv;
    };
    sinfos[0] = Der::wrap(0x30, concat(sinfo));
    sdata.back() = Der::wrap(0x31, concat(sinfos));
    wrap[0] = Der::wrap(0x30, concat(sdata));
    ci[1] = Der::wrap(ci[1][0], concat(wrap));
    const vector<uint8_t> rv = Der::wrap(0x30, concat(ci));

    *baResult = ba_alloc_from_uint8(rv.data(), rv.size());
    return (*baResult) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

int SigningDoc::addTspValidationData (void)
{
    int ret = RET_OK;
    Attribute* attr_ts = nullptr;
    for (auto& it : m_UnsignedAttrs) {
        if (it->type == string(OID_PKCS9_TIMESTAMP_TOKEN)) {
            attr_ts = it;
            break;
        }
    }
    if (!attr_ts) return RET_OK;

    const vector<CertValidator::CertChainItem*> tsp_certs = collectTspCerts();
    if (tsp_certs.empty()) return RET_OK;

    //  The certificates not already in the time-stamp token (TS 101 733, 6.3.3)
    Pkcs7::SignedDataParser token_parser;
    vector<CertValidator::CertChainItem*> cert_values;
    DO(token_parser.parse(attr_ts->baValues));
    for (const auto it : tsp_certs) {
        bool present = false;
        for (const auto& it_cert : token_parser.getCerts()) {
            if (ba_cmp(it_cert, it->getSubject()->getEncoded()) == 0) {
                present = true;
                break;
            }
        }
        if (!present) {
            cert_values.push_back(it);
        }
    }

    {
        vector<vector<uint8_t>> encoded_attrs;
        SmartBA sba_values, sba_revocvalues;
        if (!cert_values.empty()) {
            DO(encodeCertValues(cert_values, &sba_values));
            Attribute attr(OID_PKCS9_CERT_VALUES, sba_values.pop());
            SmartBA sba_attr;
            DO(AttributeHelper::encodeAttribute(attr, &sba_attr));
            encoded_attrs.push_back(vector<uint8_t>(sba_attr.buf(), sba_attr.buf() + sba_attr.size()));
        }
        bool has_ocspvalues = false;
        for (const auto it : tsp_certs) {
            has_ocspvalues = has_ocspvalues || !it->getResultValidationByOcsp().basicOcspResponse.empty();
            //  The status of the TSA certificate is told by a CRL only: the attribute holds OCSP responses, the CRL is not embedded
            if (
                (it->getCertEntity() == CertValidator::CertEntity::TSP) &&
                it->getResultValidationByCrl().crlItem && it->getResultValidationByOcsp().basicOcspResponse.empty()
            ) {
                warnTsaStatusNotEmbedded();
            }
        }
        if (has_ocspvalues) {
            DO(encodeRevocationValues(tsp_certs, &sba_revocvalues));
            Attribute attr(OID_PKCS9_REVOCATION_VALUES, sba_revocvalues.pop());
            SmartBA sba_attr;
            DO(AttributeHelper::encodeAttribute(attr, &sba_attr));
            encoded_attrs.push_back(vector<uint8_t>(sba_attr.buf(), sba_attr.buf() + sba_attr.size()));
        }

        if (encoded_attrs.empty()) return RET_OK;

        ByteArray* ba_token = nullptr;
        DO(addUnsignedAttrsToToken(attr_ts->baValues, encoded_attrs, &ba_token));
        ba_free(attr_ts->baValues);
        attr_ts->baValues = ba_token;
    }

cleanup:
    return ret;
}

vector<CertValidator::CertChainItem*> SigningDoc::collectCerts (void) const
{
    vector<CertValidator::CertChainItem*> rv_certs;
    if (sharedData->signatureFormat >= SignatureFormat::CADES_C) {
        size_t cnt = sharedData->certValidator.getCountAllCerts();
        for (size_t i = 0; i < MAX_TIMESTAMPS; i++) {
            cnt += certValidatorTs[i].getCountAllCerts();
        }
        rv_certs.reserve(cnt);

        for (const auto it : sharedData->certValidator.getCertChain()) {
            add_unique_cert(rv_certs, it);
        }
        for (const auto it : sharedData->certValidator.getObtainedCerts()) {
            add_unique_cert(rv_certs, it);
        }

        for (size_t i = 0; i < MAX_TIMESTAMPS; i++) {
            for (const auto it : certValidatorTs[i].getCertChain()) {
                add_unique_cert(rv_certs, it);
            }
            for (const auto it : certValidatorTs[i].getObtainedCerts()) {
                add_unique_cert(rv_certs, it);
            }
        }
    }

    return rv_certs;
}

int SigningDoc::encodeCertValues (
        const vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    vector<const ByteArray*> cert_values;

    if (certs.empty()) return RET_UAPKI_INVALID_PARAMETER;

    for (const auto it : certs) {
        cert_values.push_back(it->getSubject()->getEncoded());
    }

    DO(AttributeHelper::encodeCertValues(cert_values, baEncoded));
    DEBUG_OUTCON(puts("encodeCertValues:"); ba_print(stdout, *baEncoded));

cleanup:
    return ret;
}

int SigningDoc::encodeCertificateRefs (
        const vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    vector<OtherCertId> other_certids;
    size_t idx = 0;

    if (certs.empty()) return RET_UAPKI_INVALID_PARAMETER;

    other_certids.resize(certs.size());
    for (const auto it : certs) {
        const Cert::CerItem& cer_item = *it->getSubject();
        OtherCertId& dst_othercertid = other_certids[idx++];

        DO(::hash(sharedData->hashAux, cer_item.getEncoded(), &dst_othercertid.baHashValue));
        if (!dst_othercertid.hashAlgorithm.copy(sharedData->aidAux)) return RET_UAPKI_GENERAL_ERROR;

        DO(Cert::issuerToGeneralNames(cer_item.getIssuer(), &dst_othercertid.issuerSerial.baIssuer));
        CHECK_NOT_NULL(dst_othercertid.issuerSerial.baSerialNumber = ba_copy_with_alloc(cer_item.getSerialNumber(), 0, 0));
    }

    DO(AttributeHelper::encodeCertificateRefs(other_certids, baEncoded));
    DEBUG_OUTCON(puts("encodeCertificateRefs:"); ba_print(stdout, *baEncoded));

cleanup:
    return ret;
}

int SigningDoc::encodeRevocationRefs (
        const vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    AttributeHelper::RevocationRefsBuilder revocrefs_builder;
    AttributeHelper::RevocationRefsBuilder::CrlOcspRef* p_crlocspref = nullptr;
    Crl::CrlItem* pcrl_item = nullptr;
    const UapkiNS::OtherHash* pcrl_hash = nullptr;
    size_t idx = 0;

    DO(revocrefs_builder.init());

    for (const auto it : certs) {
        DO(revocrefs_builder.addCrlOcspRef());
        p_crlocspref = revocrefs_builder.getCrlOcspRef(idx++);
        switch (sharedData->signatureFormat) {
        case SignatureFormat::CADES_C:
            pcrl_item = it->getResultValidationByCrl().crlItem;
            if (pcrl_item) {
                DO(pcrl_item->generateHash(sharedData->aidAux, &pcrl_hash));
                DO(p_crlocspref->addCrlValidatedId(*pcrl_hash, pcrl_item->getCrlIdentifier()));
            }
            //  The status is told by a delta CRL: the full CRL it completes is referenced as well (EN 319 122-1, A.1.2.1)
            if (it->getResultValidationByCrl().crlFull && (it->getResultValidationByCrl().crlFull != pcrl_item)) {
                pcrl_item = it->getResultValidationByCrl().crlFull;
                DO(pcrl_item->generateHash(sharedData->aidAux, &pcrl_hash));
                DO(p_crlocspref->addCrlValidatedId(*pcrl_hash, pcrl_item->getCrlIdentifier()));
            }
            break;
        case SignatureFormat::CADES_XL:
        case SignatureFormat::CADES_A:
            if (!it->getResultValidationByOcsp().ocspIdentifier.empty()) {
                SmartBA sba_ocspresphash;
                if (!it->getResultValidationByOcsp().ocspResponse.empty()) {
                    DO(Ocsp::generateOtherHash(
                        it->getResultValidationByOcsp().ocspResponse.get(),
                        sharedData->aidAux,
                        &sba_ocspresphash
                    ));
                }
                DO(p_crlocspref->addOcspResponseId(
                    it->getResultValidationByOcsp().ocspIdentifier.get(),
                    sba_ocspresphash.get()
                ));
            }
            break;
        default:
            break;
        }
    }

    DO(revocrefs_builder.encode());

    *baEncoded = revocrefs_builder.getEncoded(true);
    DEBUG_OUTCON(puts("encodeRevocationRefs:"); ba_print(stdout, *baEncoded));

cleanup:
    return ret;
}

int SigningDoc::encodeRevocationValues (
        const vector<CertValidator::CertChainItem*>& certs,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    AttributeHelper::RevocationValuesBuilder revocvalues_builder;

    DO(revocvalues_builder.init());

    switch (sharedData->signatureFormat) {
    case SignatureFormat::CADES_XL:
    case SignatureFormat::CADES_A:
        for (const auto it : certs) {
            //  The attributes of these formats hold OCSP responses only
            if (it->getResultValidationByCrl().crlItem) {
                SET_ERROR(RET_UAPKI_OCSP_URL_NOT_PRESENT);
            }
            if (!it->getResultValidationByOcsp().basicOcspResponse.empty()) {
                DO(revocvalues_builder.addOcspValue(it->getResultValidationByOcsp().basicOcspResponse.get()));
            }
        }
        break;
    default:
        break;
    }

    DO(revocvalues_builder.encode());

    *baEncoded = revocvalues_builder.getEncoded(true);
    DEBUG_OUTCON(puts("encodeRevocationValues:"); ba_print(stdout, *baEncoded));

cleanup:
    return ret;
}

int verifySignedData (
        CertValidator::CertValidator& certValidator,
        const ByteArray* baEncoded,
        Cert::CerItem** cerSigner
)
{
    int ret = RET_OK;
    Cert::CerStore& cer_store = *certValidator.getCerStore();
    Pkcs7::SignedDataParser sdata_parser;
    Pkcs7::SignedDataParser::SignerInfo signer_info;
    vector<Cert::CerStore::AddedCerItem> added_ceritems;
    SmartBA sba_hashtstinfo;
    HashAlg hash_alg = HASH_ALG_UNDEFINED;

    DO(sdata_parser.parse(baEncoded));
    if (
        (!sdata_parser.getEncapContentInfo().baEncapContent) ||
        (sdata_parser.getCountSignerInfos() != 1)       //  only the signature of the TSA (RFC 3161, 2.4.2)
        ) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }

    DO(cer_store.addCerts(
        Cert::NOT_TRUSTED,
        Cert::NOT_PERMANENT,
        sdata_parser.getCerts(),
        added_ceritems
    ));

    DO(sdata_parser.parseSignerInfo(0, signer_info));
    if (!sdata_parser.isContainDigestAlgorithm(signer_info.getDigestAlgorithm())) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    //  As VERIFY: id-shake256-len of a TSA with an Ed448 key (RFC 8419, 3.1) as well
    hash_alg = UapkiNS::Verify::digestHashAlgo(signer_info.getDigestAlgorithm().algorithm.c_str(), signer_info.getDigestAlgorithm().baParameters);
    if (hash_alg == HASH_ALG_UNDEFINED) {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }
    DO(::hash(hash_alg, sdata_parser.getEncapContentInfo().baEncapContent, &sba_hashtstinfo));
    if (ba_cmp(signer_info.getMessageDigest(), sba_hashtstinfo.get()) != 0) {
        SET_ERROR(RET_UAPKI_TSP_RESPONSE_INVALID);
    }

    DO(certValidator.verifySignatureSignerInfo(CertValidator::CertEntity::TSP, signer_info, cerSigner));
    //  "The requester SHALL verify that the TimeStampToken contains the correct certificate identifier of the TSA"
    //  (RFC 3161, 2.2)
    if (!Verify::tokenNamesCert(signer_info, *cerSigner)) {
        SET_ERROR(RET_UAPKI_TSP_RESPONSE_INVALID);
    }

cleanup:
    return ret;
}


}   //  end namespace Sign

}   //  end namespace Doc

}   //  end namespace UapkiNS
