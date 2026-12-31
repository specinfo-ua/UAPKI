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

#define FILE_MARKER "uapki/api/build-cms-2pass.cpp"

#include "api-json-internal.h"
#include "cms-augment.h"
#include "cert-validator.h"
#include "doc-json.h"
#include "doc-sign.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "uapki-ns.h"
#include "uapki-ns-verify.h"
#include "uapki-debug.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;
using namespace UapkiNS;


static int parse_docattrs_from_json (
        Doc::Sign::SigningDoc& sdoc,
        JSON_Object* joDoc,
        const string& keyAttributes
)
{
    const JSON_Array* ja_attrs = json_object_get_array(joDoc, keyAttributes.c_str());
    const size_t cnt_attrs = json_array_get_count(ja_attrs);
    if (cnt_attrs == 0) return RET_OK;

    int ret = RET_OK;
    const bool is_signedattrs = (keyAttributes == string("signedAttributes"));
    for (size_t i = 0; i < cnt_attrs; i++) {
        SmartBA sba_values;
        JSON_Object* jo_attr = json_array_get_object(ja_attrs, i);
        const string s_type = ParsonHelper::jsonObjectGetString(jo_attr, "type");
        sba_values.set(json_object_get_base64(jo_attr, "bytes"));
        if (s_type.empty() || !oid_is_valid(s_type.c_str()) || sba_values.empty()) {
            return RET_UAPKI_INVALID_PARAMETER;
        }
        if (is_signedattrs) {
            DO(sdoc.addSignedAttribute(s_type, sba_values.get()));
        }
        else {
            DO(sdoc.addUnsignedAttribute(s_type, sba_values.get()));
        }
        sba_values.set(nullptr);
    }

cleanup:
    return ret;
}   //  parse_docattrs_from_json

static int step1_encodesa (
        Context& context,
        JSON_Object* joStep1Params,
        JSON_Object* joResult
)
{
    Doc::Sign::SharedData shared_data;
    CertValidator::CertValidator& cert_validator = shared_data.certValidator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;
    if (!cert_validator.getLibConfig()->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    int ret = RET_OK;
    LibraryConfig& config = *cert_validator.getLibConfig();
    Doc::Sign::SigningDoc sdoc;
    SmartBA sba_messagedigest;
    uint64_t signing_time = 0;

    shared_data.aidDigest.algorithm = ParsonHelper::jsonObjectGetString(joStep1Params, "digestAlgo");
    shared_data.aidDigest.baParameters = json_object_get_base64(joStep1Params, "digestAlgoParams");
    shared_data.includeContentTS = ParsonHelper::jsonObjectGetBoolean(joStep1Params, "includeContentTS", false);
    const string s_contenttype = ParsonHelper::jsonObjectGetString(joStep1Params, "contentType", string(OID_PKCS7_DATA));
    sba_messagedigest.set(json_object_get_base64(joStep1Params, "messageDigest"));
    if (!shared_data.aidDigest.isPresent() || s_contenttype.empty() || sba_messagedigest.empty()) return RET_UAPKI_INVALID_PARAMETER;

    shared_data.hashDigest = UapkiNS::Verify::digestAlgoOfRequest(shared_data.aidDigest);
    shared_data.hashSignature = shared_data.hashDigest;
    if (shared_data.hashDigest == HashAlg::HASH_ALG_UNDEFINED) {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }
    if (hash_get_size(shared_data.hashDigest) != sba_messagedigest.size()) {
        SET_ERROR(RET_UAPKI_INVALID_HASH_SIZE);
    }
    DO(shared_data.setupAuxDigest());
    if (!oid_is_valid(s_contenttype.c_str())) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    if (ParsonHelper::jsonObjectHasValue(joStep1Params, "signingTime", JSONString)) {
        const string s_signingtime = ParsonHelper::jsonObjectGetString(joStep1Params, "signingTime");
        DO(TimeUtil::ftimeToMtime(s_signingtime, signing_time));
        shared_data.includeTime = true;
    }
    else if (ParsonHelper::jsonObjectGetBoolean(joStep1Params, "includeTime", false)) {
        shared_data.includeTime = true;
    }

    if (ParsonHelper::jsonObjectHasValue(joStep1Params, "certId", JSONString)) {
        SmartBA sba_certid;
        if (!sba_certid.set(json_object_get_base64(joStep1Params, "certId"))) return RET_UAPKI_INVALID_PARAMETER;
        DO(cert_validator.getCerStore()->getCertByCertId(sba_certid.get(), &shared_data.cerSigner));
        //  An ML-DSA or SLH-DSA key: its identifier is the one of the signature algorithm (RFC 9882, 2; RFC 9909, 3) -
        //  it is known here for the attribute CMSAlgorithmProtection
        const SignAlg key_alg = signature_from_oid(shared_data.cerSigner->getKeyAlgo().c_str());
        if ((key_alg == SIGN_ML_DSA) || (key_alg == SIGN_SLH_DSA)) {
            shared_data.aidSignature.algorithm = shared_data.cerSigner->getKeyAlgo();
        }
        //  The identifier of an EdDSA or SLH-DSA key is the one of its signature algorithm too (RFC 8410, 3; RFC 9909, 3)
        DO(Doc::Sign::SharedData::checkDigestOfSignature(shared_data.cerSigner->getKeyAlgo(), shared_data.hashDigest));
    }
    if (ParsonHelper::jsonObjectGetBoolean(joStep1Params, "includeSigningCert", false)) {
        //  is CAdES-signature
        if (
            !CertValidator::checkCertUsage(CertValidator::CertEntity::SIGNER, shared_data.cerSigner) ||
            !CertValidator::checkSignerKeyPurpose(shared_data.cerSigner, s_contenttype)
        ) {
            SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
        }
        DO(shared_data.encodeSigningCertificate());
    }
    else {
        //  is CMS-signature
        shared_data.sidUseKeyId = true;
    }

    shared_data.ocsp = config.getOcsp();
    if (shared_data.includeContentTS && config.getOffline()) {
        SET_ERROR(RET_UAPKI_OFFLINE_MODE);
    }

    if (shared_data.includeContentTS) {
        DO(shared_data.setupTsp(config.getTsp()));
    }

    DO(sdoc.init(&shared_data));
    sdoc.contentType = s_contenttype;
    (void)sdoc.messageDigest.set(sba_messagedigest.pop());
    DO(parse_docattrs_from_json(sdoc, joStep1Params, string("signedAttributes")));
    if (shared_data.includeContentTS) {
        //  After digestMessage and before buildSignedAttributes
        DO(sdoc.addTimestamp(Doc::Sign::TsAttr::CONTENT_TIMESTAMP));
    }
    sdoc.signingTime = signing_time;
    DO(sdoc.buildSignedAttributes());
    DO(sdoc.digestSignedAttributes());

    DO(json_object_set_base64(joResult, "bytes", sdoc.signerInfo->getSignedAttrsEncoded()));
    DO(json_object_set_base64(joResult, "digestBytes", sdoc.hashSignedAttrs.get()));
    DO(json_object_set_string(joResult, "contentType", s_contenttype.c_str()));
    if (signing_time > 0) {
        DO(json_object_set_string(joResult, "signingTime", TimeUtil::mtimeToFtime(signing_time).c_str()));
    }

cleanup:
    return ret;
}   //  step1_encodesa

static int step2_encodesd (
        Context& context,
        JSON_Object* joStep2Params,
        JSON_Object* joResult
)
{
    Doc::Sign::SharedData shared_data;
    CertValidator::CertValidator& cert_validator = shared_data.certValidator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;
    if (!cert_validator.getLibConfig()->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    int ret = RET_OK;
    LibraryConfig& config = *cert_validator.getLibConfig();
    Doc::Sign::SigningDoc sdoc;
    SmartBA sba_content, sba_encodedsa, sba_signvalue;
    Cert::CerItem* cer_purpose = nullptr;

    shared_data.signatureFormat = signatureFormatFromString(
        ParsonHelper::jsonObjectGetString(joStep2Params, "signatureFormat")
    );
    switch (shared_data.signatureFormat) {
    case SignatureFormat::CADES_BES:
    case SignatureFormat::CADES_T:
    case SignatureFormat::CADES_XL:
    case SignatureFormat::CADES_A:
    case SignatureFormat::CADES_B_LT:
    case SignatureFormat::CADES_B_LTA:
        // without CADES_C
        break;
    case SignatureFormat::CMS_SID_KEYID:
        break;
    default:
        return RET_UAPKI_INVALID_PARAMETER;
    }
    DO(shared_data.paramsBySignatureFormat());

    sba_encodedsa.set(json_object_get_base64(joStep2Params, "bytes"));
    shared_data.aidSignature.algorithm = ParsonHelper::jsonObjectGetString(joStep2Params, "signAlgo");
    shared_data.aidSignature.baParameters = json_object_get_base64(joStep2Params, "signAlgoParams");
    sba_signvalue.set(json_object_get_base64(joStep2Params, "signBytes"));
    shared_data.aidDigest.algorithm = ParsonHelper::jsonObjectGetString(joStep2Params, "digestAlgo");
    shared_data.aidDigest.baParameters = json_object_get_base64(joStep2Params, "digestAlgoParams");
    shared_data.includeCert = ParsonHelper::jsonObjectGetBoolean(joStep2Params, "includeCert", false);
    //  As SIGN: of the CAdES formats only CAdES-BES and CAdES-T may be built without the status of the signer
    //  certificate, and CMS
    if (
        (shared_data.signatureFormat == SignatureFormat::CADES_BES) ||
        (shared_data.signatureFormat == SignatureFormat::CADES_T) ||
        (shared_data.signatureFormat == SignatureFormat::CMS_SID_KEYID)
    ) {
        shared_data.options.ignoreCertStatus = ParsonHelper::jsonObjectGetBoolean(json_object_get_object(joStep2Params, "options"), "ignoreCertStatus", false);
    }
    shared_data.options.checkTrustedRoot = ParsonHelper::jsonObjectGetBoolean(json_object_get_object(joStep2Params, "options"), "checkTrustedRoot", false);
    DO(revocationFreshnessFromJson(json_object_get_object(joStep2Params, "options"), shared_data.options.hasRevocationFreshness, shared_data.options.revocationFreshness));
    if (sba_encodedsa.empty() || !shared_data.aidSignature.isPresent() || sba_signvalue.empty() || !shared_data.aidDigest.isPresent()) return RET_UAPKI_INVALID_PARAMETER;

    //  The identifier of the signature algorithm names its hash; RSASSA-PSS and the algorithms that sign the message
    //  itself (EdDSA, ML-DSA, SLH-DSA, DSTU 9212) do not
    if (
        (hash_from_oid(shared_data.aidSignature.algorithm.c_str()) == HashAlg::HASH_ALG_UNDEFINED) &&
        !oid_is_equal(OID_RSA_PSS, shared_data.aidSignature.algorithm.c_str()) &&
        !signature_signs_message(shared_data.aidSignature.algorithm.c_str())
    ) {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }
    //  RSASSA-PSS: the parameters are present with a signature value (RFC 4055, 3.1)
    if (oid_is_equal(OID_RSA_PSS, shared_data.aidSignature.algorithm.c_str()) && (ba_get_len(shared_data.aidSignature.baParameters) == 0)) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }
    shared_data.hashDigest = UapkiNS::Verify::digestAlgoOfRequest(shared_data.aidDigest);
    if (shared_data.hashDigest == HashAlg::HASH_ALG_UNDEFINED) {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }
    //  As SIGN
    DO(Doc::Sign::SharedData::checkDigestOfSignature(shared_data.aidSignature.algorithm, shared_data.hashDigest));
    DO(shared_data.setupAuxDigest());

    if (ParsonHelper::jsonObjectHasValue(joStep2Params, "contentBytes", JSONString)) {
        if (!sba_content.set(json_object_get_base64(joStep2Params, "contentBytes"))) return RET_UAPKI_INVALID_PARAMETER;
    }
    if (ParsonHelper::jsonObjectHasValue(joStep2Params, "certId", JSONString)) {
        SmartBA sba_certid;
        if (!sba_certid.set(json_object_get_base64(joStep2Params, "certId"))) return RET_UAPKI_INVALID_PARAMETER;
        DO(cert_validator.getCerStore()->getCertByCertId(sba_certid.get(), &shared_data.cerSigner));
    }
    if (ParsonHelper::jsonObjectHasValue(joStep2Params, "keyId", JSONString)) {
        //  A key identifier is in hex in every method (KEYS, SELECT_KEY, LIST_CERTS...)
        if (!shared_data.keyId.set(json_object_get_hex(joStep2Params, "keyId"))) return RET_UAPKI_INVALID_PARAMETER;
    }

    //  CMS: the certificate to include is the one of the key, when it is not given by certId
    if (
        (shared_data.signatureFormat == SignatureFormat::CMS_SID_KEYID) && shared_data.includeCert &&
        !shared_data.cerSigner && !shared_data.keyId.empty()
    ) {
        DO(cert_validator.getCerStore()->getCertByKeyId(shared_data.keyId.get(), &shared_data.cerSigner));
    }
    if ((shared_data.signatureFormat != SignatureFormat::CMS_SID_KEYID) || shared_data.includeCert) {
        if (!shared_data.cerSigner) return RET_UAPKI_CERT_NOT_FOUND;
    }

    shared_data.ocsp = config.getOcsp();
    if (shared_data.includeSignatureTS && config.getOffline()) {
        SET_ERROR(RET_UAPKI_OFFLINE_MODE);
    }

    if (shared_data.includeSignatureTS) {
        DO(shared_data.setupTsp(config.getTsp()));
    }

    //  As SIGN: the freshness is of the status of the signer certificate
    if (shared_data.options.hasRevocationFreshness && (shared_data.options.ignoreCertStatus || !shared_data.cerSigner)) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }
    if (shared_data.cerSigner) {
        if (!shared_data.options.ignoreCertStatus) {
            const Cert::ValidationType validation_type = (
                ((shared_data.signatureFormat == SignatureFormat::CMS_SID_KEYID) || (shared_data.signatureFormat == SignatureFormat::CADES_BES)) && config.getOffline()
                ) ? Cert::ValidationType::CRL : Cert::ValidationType::OCSP;
            cert_validator.setValidationType(validation_type);
            cert_validator.setCheckTrustedRoot(shared_data.options.checkTrustedRoot);
        }
        DO(cert_validator.getStatus(
            shared_data.cerSigner,
            CertValidator::CertEntity::SIGNER,
            TimeUtil::mtimeNow()
        ));
    }

    DO(sdoc.init(&shared_data));
    if (!sba_content.empty()) {
        shared_data.detachedData = false;
        DO(sdoc.contentHasher.setContent(sba_content.pop(), true));
    }
    DO(sdoc.setupSignerIdentifier());
    DO(sdoc.importSignedAttributes(sba_encodedsa.get()));
    //  As SIGN: the key of a TSA signs only TSTInfo, the key of an OCSP responder signs no documents. CMS without the
    //  certificate: the purpose of the key is known when the library knows the certificate of the key
    cer_purpose = shared_data.cerSigner;
    if (!cer_purpose && !shared_data.keyId.empty()) {
        (void)cert_validator.getCerStore()->getCertByKeyId(shared_data.keyId.get(), &cer_purpose);
    }
    if (cer_purpose && !CertValidator::checkSignerKeyPurpose(cer_purpose, sdoc.contentType)) {
        SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
    }
    DO(sdoc.setSignature(sba_signvalue.pop()));

    //  Add unsigned attrs before call buildSignedData
    if (shared_data.includeSignatureTS) {
        DO(sdoc.addTimestamp(Doc::Sign::TsAttr::TIMESTAMP_TOKEN));
    }
    if (shared_data.options.hasRevocationFreshness) {
        DO(sdoc.obtainFreshStatus());
    }

    DO(parse_docattrs_from_json(sdoc, joStep2Params, string("unsignedAttributes")));
    DO(sdoc.buildUnsignedAttributes());
    DO(sdoc.buildSignedData());

    if (shared_data.signatureFormat == SignatureFormat::CADES_A) {
        //  archive-time-stamp-v3 with ats-hash-index-v3 in its token (EN 319 122-1, 5.5.2, 5.5.3)
        ByteArray* ba_archived = nullptr;
        ret = Doc::Augment::addArchiveTimeStamp(&config, cert_validator.getCerStore(), cert_validator.getCrlStore(),
            sdoc.getEncoded(), sdoc.contentHasher, false, 0, Pkcs7::AtsV3::IndexType::EN_319_122, &ba_archived);
        (void)sdoc.augmented.set(ba_archived);
        DO(ret);
    }
    else if (
        (shared_data.signatureFormat == SignatureFormat::CADES_B_LT) ||
        (shared_data.signatureFormat == SignatureFormat::CADES_B_LTA)
    ) {
        //  As SIGN: the B-T signature validated and augmented by the code of AUGMENT_CMS. The content: the
        //  encapsulated one, or the hash of the message-digest attribute
        ContentHasher content_digest;
        Doc::Augment::Params augment_params;
        ByteArray* ba_augmented = nullptr;
        if (shared_data.detachedData) {
            DO(content_digest.setContent(sdoc.messageDigest.get(), false));
        }
        augment_params.signatureFormat = shared_data.signatureFormat;
        augment_params.signerInfoIndex = 0;
        augment_params.verifyOptions.onlyCrl = config.getValidationByCrl();
        augment_params.revocationFreshness = shared_data.options.revocationFreshness;
        augment_params.msFreshnessTime = sdoc.freshnessTime;
        ret = Doc::Augment::augmentCms(
            &config,
            cert_validator.getCerStore(),
            cert_validator.getCrlStore(),
            sdoc.getEncoded(),
            content_digest,
            shared_data.detachedData,
            augment_params,
            &ba_augmented,
            nullptr,
            &sdoc.warnings
        );
        (void)sdoc.augmented.set(ba_augmented);
        DO(ret);
    }

    DO(json_object_set_base64(joResult, "bytes", sdoc.getEncoded()));
    //  As SIGN
    if (!sdoc.warnings.empty()) {
        DO_JSON(json_object_set_value(joResult, "warnings", json_value_init_array()));
        for (const auto& it : sdoc.warnings) {
            DO_JSON(json_array_append_string(json_object_get_array(joResult, "warnings"), it.c_str()));
        }
    }

cleanup:

    return ret;
}   //  step2_encodesd

int uapki_build_cms_2pass (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    int cnt_steps = 0;

    if (ParsonHelper::jsonObjectHasValue(joParams, "step1", JSONObject)) {
        DO_JSON(json_object_set_value(joResult, "step1", json_value_init_object()));
        DO(step1_encodesa(
            context,
            json_object_get_object(joParams, "step1"),
            json_object_get_object(joResult, "step1")
        ));
        cnt_steps++;
    }
    if (ParsonHelper::jsonObjectHasValue(joParams, "step2", JSONObject)) {
        DO_JSON(json_object_set_value(joResult, "step2", json_value_init_object()));
        DO(step2_encodesd(
            context,
            json_object_get_object(joParams, "step2"),
            json_object_get_object(joResult, "step2"))
        );
        cnt_steps++;
    }

    if (cnt_steps == 0) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

cleanup:
    return ret;
}
