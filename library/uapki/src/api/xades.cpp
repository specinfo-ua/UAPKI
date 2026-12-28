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

#define FILE_MARKER "uapki/api/xades.cpp"

#include "api-json-internal.h"
#include "doc-json.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "time-util.h"


using namespace std;
using namespace UapkiNS;


//  A document with a new signature
struct XadesDoc {
    string      id;                 //  of the document in the request
    Xades::ExternalContents
                contents;
    string      signatureId;
    string      document;
    SmartBA     signedInfo;         //  canonical ds:SignedInfo: what the key signs
    Doc::XadesTimes
                times;
    vector<string>
                warnings;
};


bool UapkiNS::xadesFormatFromString (
        const string& str,
        SignatureFormat& signatureFormat
)
{
    if (str == "XAdES-B-B") {
        signatureFormat = SignatureFormat::CADES_BES;
    }
    else if (str == "XAdES-B-T") {
        signatureFormat = SignatureFormat::CADES_T;
    }
    else if (str == "XAdES-B-LT") {
        signatureFormat = SignatureFormat::CADES_B_LT;
    }
    else if (str == "XAdES-B-LTA") {
        signatureFormat = SignatureFormat::CADES_B_LTA;
    }
    else {
        return false;
    }
    return true;
}   //  xadesFormatFromString

static int parse_signature_params (
        JSON_Object* joSignParams,
        const Doc::Sign::SharedData& sharedData,
        Xades::SignatureParams& params
)
{
    params.packaging = Xades::packagingFromString(ParsonHelper::jsonObjectGetString(joSignParams, "packaging"));
    if (params.packaging == Xades::Packaging::UNDEFINED) return RET_UAPKI_INVALID_PARAMETER;
    params.isEnvelopedSignatureTransform = ParsonHelper::jsonObjectGetBoolean(joSignParams, "envelopedSignatureTransform", false);
    params.signAlgo = sharedData.aidSignature.algorithm;
    params.hashSignature = sharedData.hashSignature;
    params.hashDigest = sharedData.hashDigest;
    params.baSignerCert = sharedData.cerSigner->getEncoded();
    params.signingTime = TimeUtil::mtimeNow();

    if (ParsonHelper::jsonObjectHasValue(joSignParams, "signaturePolicy", JSONObject)) {
        JSON_Object* jo_sigpolicy = json_object_get_object(joSignParams, "signaturePolicy");
        params.signaturePolicyId = ParsonHelper::jsonObjectGetString(jo_sigpolicy, "sigPolicyId");
        params.hashSignaturePolicy = hash_from_oid(ParsonHelper::jsonObjectGetString(jo_sigpolicy, "digestAlgo").c_str());
        (void)params.signaturePolicyDigest.set(json_object_get_base64(jo_sigpolicy, "digestValue"));
        if (!oid_is_valid(params.signaturePolicyId.c_str())) return RET_UAPKI_INVALID_PARAMETER;
    }
    return RET_OK;
}   //  parse_signature_params

//  The document with a signature without its value
static int create_signature (
        Doc::Sign::SharedData& sharedData,
        JSON_Object* joDoc,
        const Xades::SignatureParams& params,
        XadesDoc& doc
)
{
    int ret = RET_OK;
    CertValidator::CertValidator& cert_validator = sharedData.certValidator;
    ByteArray* ba_signedinfo = nullptr;

    doc.id = ParsonHelper::jsonObjectGetString(joDoc, "id");
    DO(xadesContentsFromJson(joDoc, "bytes", doc.contents));
    ret = Doc::createXades(cert_validator.getLibConfig(), cert_validator.getCerStore(), cert_validator.getCrlStore(), params,
        doc.contents, sharedData.cerSigner, sharedData.includeContentTS, doc.signatureId, doc.document, &ba_signedinfo, doc.times);
    (void)doc.signedInfo.set(ba_signedinfo);

cleanup:
    return ret;
}   //  create_signature

//  The value of the signature, then the time-stamps and the validation data of the format
static int complete_signature (
        Doc::Sign::SharedData& sharedData,
        const ByteArray* baSignature,
        XadesDoc& doc
)
{
    int ret = RET_OK;
    CertValidator::CertValidator& cert_validator = sharedData.certValidator;
    const Doc::Sign::Options& options = sharedData.options;
    const bool is_without_values = (sharedData.signatureFormat == SignatureFormat::CADES_BES) || (sharedData.signatureFormat == SignatureFormat::CADES_T);
    Doc::Augment::Params augment_params;

    DO(Xades::setSignatureValue(doc.document, doc.signatureId, baSignature));
    if (sharedData.signatureFormat != SignatureFormat::CADES_BES) {
        Xades::SignedDocument signed_doc;
        size_t index = 0;
        DO(signed_doc.parse((const uint8_t*)doc.document.data(), doc.document.size()));
        DO(Xades::findSignature(signed_doc, doc.signatureId, index));
        //  With options.revocationFreshness the signature time-stamp alone is added first: the freshness is counted for
        //  its time
        augment_params.signatureFormat = options.hasRevocationFreshness ? SignatureFormat::CADES_T : sharedData.signatureFormat;
        augment_params.signerInfoIndex = (int)index;
        augment_params.verifyOptions.onlyCrl = cert_validator.getLibConfig()->getValidationByCrl();
        DO(Doc::augmentXades(cert_validator.getLibConfig(), cert_validator.getCerStore(), cert_validator.getCrlStore(), doc.document,
            doc.contents, augment_params, doc.times, doc.warnings, nullptr));
    }
    if (options.hasRevocationFreshness && (doc.times.signatureTimeStamp > 0)) {
        //  The status of the signing certificate by data that meets the freshness for the time of the signature time-stamp
        //  (XAdES-B-B has none: the option does nothing)
        augment_params.revocationFreshness = options.revocationFreshness;
        augment_params.msFreshnessTime = CertValidator::freshnessTime(doc.times.signatureTimeStamp, options.revocationFreshness);
        DO(cert_validator.obtainFreshStatus(augment_params.msFreshnessTime, options.revocationFreshness));
    }
    if (options.hasRevocationFreshness && !is_without_values) {
        //  XAdES-B-LT, XAdES-B-LTA: the data that goes to the signature meets the freshness as well
        augment_params.signatureFormat = sharedData.signatureFormat;
        ret = Doc::augmentXades(cert_validator.getLibConfig(), cert_validator.getCerStore(), cert_validator.getCrlStore(), doc.document,
            doc.contents, augment_params, doc.times, doc.warnings, nullptr);
        if ((ret == RET_UAPKI_CERT_STATUS_UNKNOWN) && (options.revocationFreshness > 0)) {
            //  The OCSP responses that do not meet the freshness are out of the cache: they are asked again, once
            ret = Doc::augmentXades(cert_validator.getLibConfig(), cert_validator.getCerStore(), cert_validator.getCrlStore(), doc.document,
                doc.contents, augment_params, doc.times, doc.warnings, nullptr);
        }
        DO(ret);
    }

cleanup:
    return ret;
}   //  complete_signature

static int document_to_json (
        JSON_Object* joResult,
        const string& document
)
{
    SmartBA sba_document;
    if (!sba_document.set(ba_alloc_from_uint8((const uint8_t*)document.data(), document.size()))) return RET_UAPKI_GENERAL_ERROR;
    return json_object_set_base64(joResult, "bytes", sba_document.get());
}   //  document_to_json

static int times_to_json (
        JSON_Object* joResult,
        const Doc::XadesTimes& times
)
{
    int ret = RET_OK;
    if (times.contentTimeStamp > 0) {
        DO_JSON(json_object_set_string(joResult, "contentTimeStamp", TimeUtil::mtimeToFtime(times.contentTimeStamp).c_str()));
    }
    if (times.signatureTimeStamp > 0) {
        DO_JSON(json_object_set_string(joResult, "signatureTimeStamp", TimeUtil::mtimeToFtime(times.signatureTimeStamp).c_str()));
    }
    if (times.archiveTimeStamp > 0) {
        DO_JSON(json_object_set_string(joResult, "archiveTimeStamp", TimeUtil::mtimeToFtime(times.archiveTimeStamp).c_str()));
    }

cleanup:
    return ret;
}   //  times_to_json

static int warnings_to_json (
        JSON_Object* joResult,
        const vector<string>& warnings
)
{
    if (warnings.empty()) return RET_OK;

    int ret = RET_OK;
    DO_JSON(json_object_set_value(joResult, "warnings", json_value_init_array()));
    for (const auto& it : warnings) {
        DO_JSON(json_array_append_string(json_object_get_array(joResult, "warnings"), it.c_str()));
    }

cleanup:
    return ret;
}   //  warnings_to_json

int UapkiNS::signXades (
        CmStorageProxy& storage,
        Doc::Sign::SharedData& sharedData,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    const JSON_Array* ja_sources = json_object_get_array(joParams, "dataTbs");
    JSON_Array* ja_results = nullptr;
    Xades::SignatureParams params;
    vector<unique_ptr<XadesDoc>> docs;
    vector<const ByteArray*> rba_signedinfos;
    VectorBA vba_signatures;

    DO(parse_signature_params(json_object_get_object(joParams, "signParams"), sharedData, params));
    for (size_t i = 0; i < json_array_get_count(ja_sources); i++) {
        docs.push_back(unique_ptr<XadesDoc>(new XadesDoc()));
        DO(create_signature(sharedData, json_array_get_object(ja_sources, i), params, *docs.back()));
        rba_signedinfos.push_back(docs.back()->signedInfo.get());
    }

    DO(storage.keySign(
        sharedData.aidSignature.algorithm,
        sharedData.aidSignature.baParameters,
        SIGN_TYPE_DATA,
        rba_signedinfos,
        vba_signatures
    ));

    DO_JSON(json_object_set_value(joResult, "signatures", json_value_init_array()));
    ja_results = json_object_get_array(joResult, "signatures");
    for (size_t i = 0; i < docs.size(); i++) {
        XadesDoc& doc = *docs[i];
        DO(complete_signature(sharedData, vba_signatures[i], doc));

        DO_JSON(json_array_append_value(ja_results, json_value_init_object()));
        JSON_Object* jo_doc = json_array_get_object(ja_results, i);
        DO_JSON(json_object_set_string(jo_doc, "id", doc.id.c_str()));
        DO(document_to_json(jo_doc, doc.document));
        DO_JSON(json_object_set_string(jo_doc, "signatureId", doc.signatureId.c_str()));
        DO_JSON(json_object_set_string(jo_doc, "signingTime", TimeUtil::mtimeToFtime(params.signingTime).c_str()));
        DO(times_to_json(jo_doc, doc.times));
        DO(warnings_to_json(jo_doc, doc.warnings));
    }

cleanup:
    return ret;
}   //  signXades

//  The document to be signed: the key that signs may be out of the library
static int step1_create (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    Doc::Sign::SharedData shared_data;
    CertValidator::CertValidator& cert_validator = shared_data.certValidator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;
    if (!cert_validator.getLibConfig()->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    int ret = RET_OK;
    Xades::SignatureParams params;
    XadesDoc doc;
    SmartBA sba_certid, sba_digest;

    shared_data.isXades = true;
    shared_data.signatureFormat = SignatureFormat::CADES_BES;
    shared_data.aidSignature.algorithm = ParsonHelper::jsonObjectGetString(joParams, "signAlgo");
    shared_data.aidDigest.algorithm = ParsonHelper::jsonObjectGetString(joParams, "digestAlgo");
    shared_data.includeContentTS = ParsonHelper::jsonObjectGetBoolean(joParams, "includeContentTS", false);
    if (shared_data.aidSignature.algorithm.empty() || !sba_certid.set(json_object_get_base64(joParams, "certId"))) return RET_UAPKI_INVALID_PARAMETER;
    DO(shared_data.setupAlgorithms());

    DO(cert_validator.getCerStore()->getCertByCertId(sba_certid.get(), &shared_data.cerSigner));
    if (!CertValidator::checkCertUsage(CertValidator::CertEntity::SIGNER, shared_data.cerSigner)) {
        SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
    }

    DO(parse_signature_params(joParams, shared_data, params));
    if (ParsonHelper::jsonObjectHasValue(joParams, "signingTime", JSONString)) {
        DO(TimeUtil::ftimeToMtime(ParsonHelper::jsonObjectGetString(joParams, "signingTime"), params.signingTime));
    }
    DO(create_signature(shared_data, joParams, params, doc));

    DO(document_to_json(joResult, doc.document));
    DO_JSON(json_object_set_string(joResult, "signatureId", doc.signatureId.c_str()));
    DO(json_object_set_base64(joResult, "signedInfo", doc.signedInfo.get()));
    DO(::hash(shared_data.hashSignature, doc.signedInfo.get(), &sba_digest));
    DO(json_object_set_base64(joResult, "digestBytes", sba_digest.get()));
    DO_JSON(json_object_set_string(joResult, "digestAlgo", hash_to_oid(shared_data.hashSignature)));
    DO_JSON(json_object_set_string(joResult, "signingTime", TimeUtil::mtimeToFtime(params.signingTime).c_str()));
    DO(times_to_json(joResult, doc.times));

cleanup:
    return ret;
}   //  step1_create

static int step2_complete (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    Doc::Sign::SharedData shared_data;
    CertValidator::CertValidator& cert_validator = shared_data.certValidator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;
    if (!cert_validator.getLibConfig()->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    int ret = RET_OK;
    JSON_Object* jo_options = json_object_get_object(joParams, "options");
    XadesDoc doc;
    SmartBA sba_document, sba_signature;

    if (!xadesFormatFromString(ParsonHelper::jsonObjectGetString(joParams, "signatureFormat", string("XAdES-B-B")), shared_data.signatureFormat)) return RET_UAPKI_INVALID_PARAMETER;
    doc.signatureId = ParsonHelper::jsonObjectGetString(joParams, "signatureId");
    if (
        !sba_document.set(json_object_get_base64(joParams, "bytes")) ||
        !sba_signature.set(json_object_get_base64(joParams, "signBytes")) ||
        doc.signatureId.empty()
    ) return RET_UAPKI_INVALID_PARAMETER;
    doc.document.assign((const char*)sba_document.buf(), sba_document.size());
    DO(xadesContentsFromJson(joParams, "content", doc.contents));

    {   //  The status of the signing certificate, as SIGN
        Xades::SignedDocument signed_doc;
        size_t index = 0;
        DO(signed_doc.parse(sba_document.buf(), sba_document.size()));
        DO(Xades::findSignature(signed_doc, doc.signatureId, index));
        DO(signed_doc.signatures[index]->parse());
        if (signed_doc.signatures[index]->certValues.empty()) {
            SET_ERROR(RET_UAPKI_CERT_NOT_FOUND);
        }
        DO(cert_validator.getCerStore()->getCertByEncoded(signed_doc.signatures[index]->certValues[0]->encoded.get(), &shared_data.cerSigner));
        const bool is_without_values = (shared_data.signatureFormat == SignatureFormat::CADES_BES) || (shared_data.signatureFormat == SignatureFormat::CADES_T);
        const bool ignore_status = is_without_values && ParsonHelper::jsonObjectGetBoolean(jo_options, "ignoreCertStatus", false);
        //  As SIGN: the freshness is of the status of the signer certificate
        DO(revocationFreshnessFromJson(jo_options, shared_data.options.hasRevocationFreshness, shared_data.options.revocationFreshness));
        if (shared_data.options.hasRevocationFreshness && ignore_status) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        if (!ignore_status) {
            const bool is_by_crl = (shared_data.signatureFormat == SignatureFormat::CADES_BES) && cert_validator.getLibConfig()->getOffline();
            cert_validator.setValidationType(is_by_crl ? Cert::ValidationType::CRL : Cert::ValidationType::OCSP);
            cert_validator.setCheckTrustedRoot(ParsonHelper::jsonObjectGetBoolean(jo_options, "checkTrustedRoot", false));
        }
        DO(cert_validator.getStatus(shared_data.cerSigner, CertValidator::CertEntity::SIGNER, TimeUtil::mtimeNow()));
    }

    DO(complete_signature(shared_data, sba_signature.get(), doc));
    DO(document_to_json(joResult, doc.document));
    DO(times_to_json(joResult, doc.times));
    DO(warnings_to_json(joResult, doc.warnings));

cleanup:
    return ret;
}   //  step2_complete

int uapki_build_xades_2pass (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    const bool has_step1 = ParsonHelper::jsonObjectHasValue(joParams, "step1", JSONObject);
    const bool has_step2 = ParsonHelper::jsonObjectHasValue(joParams, "step2", JSONObject);
    if (!has_step1 && !has_step2) return RET_UAPKI_INVALID_PARAMETER;

    if (has_step1) {
        DO_JSON(json_object_set_value(joResult, "step1", json_value_init_object()));
        DO(step1_create(context, json_object_get_object(joParams, "step1"), json_object_get_object(joResult, "step1")));
    }
    if (has_step2) {
        DO_JSON(json_object_set_value(joResult, "step2", json_value_init_object()));
        DO(step2_complete(context, json_object_get_object(joParams, "step2"), json_object_get_object(joResult, "step2")));
    }

cleanup:
    return ret;
}   //  uapki_build_xades_2pass

int uapki_augment_xades (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    LibraryConfig* config = context.config();
    if (!config || !config->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    int ret = RET_OK;
    JSON_Object* jo_signature = json_object_get_object(joParams, "signature");
    SmartBA sba_document;
    Xades::ExternalContents contents;
    Doc::Augment::Params params;
    Doc::XadesTimes times;
    vector<string> warnings;
    string document;

    if (
        !sba_document.set(json_object_get_base64(jo_signature, "bytes")) ||
        !xadesFormatFromString(ParsonHelper::jsonObjectGetString(joParams, "signatureFormat"), params.signatureFormat)
    ) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }
    document.assign((const char*)sba_document.buf(), sba_document.size());
    DO(xadesContentsFromJson(jo_signature, "content", contents));
    DO(augmentParamsFromJson(*config, joParams, params));

    DO(Doc::augmentXades(config, context.cerStore(), context.crlStore(), document, contents, params, times, warnings, joResult));
    DO(document_to_json(joResult, document));
    DO(times_to_json(joResult, times));
    DO(warnings_to_json(joResult, warnings));

cleanup:
    return ret;
}   //  uapki_augment_xades
