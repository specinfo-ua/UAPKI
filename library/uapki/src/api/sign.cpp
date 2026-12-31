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

#define FILE_MARKER "uapki/api/sign.cpp"

#include "api-json-internal.h"
#include "cert-validator.h"
#include "cms-augment.h"
#include "doc-json.h"
#include "doc-sign.h"
#include "file-mapping.h"
#include "oid-utils.h"
#include "uapki-ns-verify.h"
#include "parson-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "uapki-ns.h"
#include "uapki-debug.h"
#include <list>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;
using namespace UapkiNS;


static int get_info_signalgo_and_keyid (
        CmStorageProxy& storage,
        Doc::Sign::SharedData& sharedData
)
{
    vector<string> sign_algos;

    int ret = storage.keyGetSignAlgos(sign_algos);
    if (ret != RET_OK) return ret;

    bool is_found = false;
    if (sign_algos.empty()) return RET_UAPKI_UNSUPPORTED_ALG;

    if (sharedData.aidSignature.algorithm.empty()) {
        //  Set first signAlgo from list
        sharedData.aidSignature.algorithm = sign_algos[0];
        is_found = (!sharedData.aidSignature.algorithm.empty());
    }
    else {
        //  Check signAlgo in list
        for (size_t i = 0; i < sign_algos.size(); i++) {
            is_found = (sign_algos[i] == sharedData.aidSignature.algorithm);
            if (is_found) break;
        }
    }
    if (!is_found) return RET_UAPKI_UNSUPPORTED_ALG;

    if (!sharedData.keyId.set(ba_copy_with_alloc(storage.getSelectedKeyId(), 0, 0))) return RET_UAPKI_GENERAL_ERROR;

    return RET_OK;
}   //  get_info_signalgo_and_keyid

int UapkiNS::revocationFreshnessFromJson (
        JSON_Object* joOptions,
        bool& isGiven,
        uint32_t& freshness
)
{
    if (!ParsonHelper::jsonObjectHasValue(joOptions, "revocationFreshness")) return RET_OK;

    const double value = ParsonHelper::jsonObjectHasValue(joOptions, "revocationFreshness", JSONNumber)
        ? json_object_get_number(joOptions, "revocationFreshness") : -1;
    if ((value < 0) || (value > Doc::Verify::ValidationPolicy::REVOCATION_FRESHNESS_MAX) || (value != (double)(uint32_t)value)) return RET_UAPKI_INVALID_PARAMETER;

    isGiven = true;
    freshness = (uint32_t)value;
    return RET_OK;
}   //  revocationFreshnessFromJson

static int parse_sign_params (
        JSON_Object* joSignParams,
        JSON_Object* joSignOptions,
        Doc::Sign::SharedData& sharedData
)
{
    int ret = RET_OK;

    const string s_format = ParsonHelper::jsonObjectGetString(joSignParams, "signatureFormat");
    sharedData.isXades = xadesFormatFromString(s_format, sharedData.signatureFormat);
    if (!sharedData.isXades) {
        sharedData.signatureFormat = signatureFormatFromString(s_format);
    }
    sharedData.aidSignature.algorithm = ParsonHelper::jsonObjectGetString(joSignParams, "signAlgo");
    sharedData.aidDigest.algorithm = ParsonHelper::jsonObjectGetString(joSignParams, "digestAlgo");
    sharedData.detachedData = ParsonHelper::jsonObjectGetBoolean(joSignParams, "detachedData", true);
    sharedData.includeCert = ParsonHelper::jsonObjectGetBoolean(joSignParams, "includeCert", false);
    sharedData.includeTime = ParsonHelper::jsonObjectGetBoolean(joSignParams, "includeTime", false);
    sharedData.includeContentTS = ParsonHelper::jsonObjectGetBoolean(joSignParams, "includeContentTS", false);

    //  Of the CAdES formats only CAdES-BES and CAdES-T may be signed without the status of the signer certificate:
    //  the other ones hold the data about it
    if (
        (sharedData.signatureFormat == SignatureFormat::CMS_SID_KEYID) ||
        (sharedData.signatureFormat == SignatureFormat::CADES_BES) ||
        (sharedData.signatureFormat == SignatureFormat::CADES_T)
    ) {
        sharedData.options.ignoreCertStatus = ParsonHelper::jsonObjectGetBoolean(joSignOptions, "ignoreCertStatus", false);
    }
    sharedData.options.checkTrustedRoot = ParsonHelper::jsonObjectGetBoolean(joSignOptions, "checkTrustedRoot", false);

    DO(sharedData.paramsBySignatureFormat());

    //  The freshness is of the status of the signer certificate: not for a signature made without the certificate or
    //  without its status
    DO(revocationFreshnessFromJson(joSignOptions, sharedData.options.hasRevocationFreshness, sharedData.options.revocationFreshness));
    if (sharedData.options.hasRevocationFreshness && (sharedData.options.ignoreCertStatus || !sharedData.isCertUsed())) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

cleanup:
    return ret;
}   //  parse_sign_params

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

static int parse_doc_from_json (
        Doc::Sign::SigningDoc& sdoc,
        JSON_Object* joDoc
)
{
    if (!joDoc) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    ContentHasher& content_hasher = sdoc.contentHasher;

    sdoc.id = ParsonHelper::jsonObjectGetString(joDoc, "id");
    sdoc.isDigest = ParsonHelper::jsonObjectGetBoolean(joDoc, "isDigest", false);

    DO(contentFromJson(joDoc, "bytes", content_hasher));
    if (!content_hasher.isPresent()) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    if (sdoc.sharedData->signatureFormat != SignatureFormat::RAW) {
        sdoc.contentType = ParsonHelper::jsonObjectGetString(joDoc, "type", string(OID_PKCS7_DATA));
        if (!oid_is_valid(sdoc.contentType.c_str())) return RET_UAPKI_INVALID_PARAMETER;
        DO(parse_docattrs_from_json(sdoc, joDoc, string("signedAttributes")));
        DO(parse_docattrs_from_json(sdoc, joDoc, string("unsignedAttributes")));
    }

cleanup:
    return ret;
}   //  parse_doc_from_json

static int resultdoc_to_json (
        JSON_Object* joResultDoc,
        Doc::Sign::SigningDoc& sDoc
)
{
    int ret = RET_OK;

    if (!joResultDoc) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    DO_JSON(json_object_set_string(joResultDoc, "id", sDoc.id.c_str()));
    DO(json_object_set_base64(joResultDoc, "bytes", sDoc.getEncoded()));
    if (!sDoc.contentType.empty()) {
        DO_JSON(json_object_set_string(joResultDoc, "contentType", sDoc.contentType.c_str()));
    }
    DO(json_object_set_base64(joResultDoc, "messageDigest", sDoc.messageDigest.get()));

    if (sDoc.signingTime > 0) {
        DO_JSON(json_object_set_string(joResultDoc, "signingTime", TimeUtil::mtimeToFtime(sDoc.signingTime).c_str()));
    }
    if (sDoc.contentTimeStamp > 0) {
        DO_JSON(json_object_set_string(joResultDoc, "contentTimeStamp", TimeUtil::mtimeToFtime(sDoc.contentTimeStamp).c_str()));
    }
    if (sDoc.signatureTimeStamp > 0) {
        DO_JSON(json_object_set_string(joResultDoc, "signatureTimeStamp", TimeUtil::mtimeToFtime(sDoc.signatureTimeStamp).c_str()));
    }
    if (!sDoc.warnings.empty()) {
        DO_JSON(json_object_set_value(joResultDoc, "warnings", json_value_init_array()));
        JSON_Array* ja_warns = json_object_get_array(joResultDoc, "warnings");
        for (const auto& it : sDoc.warnings) {
            DO_JSON(json_array_append_string(ja_warns, it.c_str()));
        }
    }
    if (sDoc.archiveTimeStamp > 0) {
        DO_JSON(json_object_set_string(joResultDoc, "archiveTimeStamp", TimeUtil::mtimeToFtime(sDoc.archiveTimeStamp).c_str()));
    }

cleanup:
    return ret;
}   //  resultdoc_to_json

//  The content as an address and a length: of "bytes", of the memory by "ptr", or of the file mapped into memory
static int get_content (
        const ContentHasher& contentHasher,
        list<FileMapping>& fileMappings,
        CM_BYTEARRAY& content
)
{
    int ret = RET_OK;
    switch (contentHasher.getSourceType()) {
    case ContentHasher::SourceType::FILE:
        fileMappings.emplace_back();
        ret = fileMappings.back().open(contentHasher.getFilename().c_str());
        content = { (uint8_t*)fileMappings.back().getData(), fileMappings.back().getSize() };
        break;
    case ContentHasher::SourceType::MEMORY:
        content = { (uint8_t*)contentHasher.getMemoryPtr(), contentHasher.getMemorySize() };
        break;
    default:
        content = *(const CM_BYTEARRAY*)contentHasher.getContentBytes();
        break;
    }
    return ret;
}   //  get_content

//  CMS, CAdES: the key signs the signed attributes of every document
static int sign_attributes (
        CmStorageProxy& storage,
        const Doc::Sign::SharedData& sharedData,
        vector<Doc::Sign::SigningDoc>& signingDocs
)
{
    int ret = RET_OK;
    vector<const ByteArray*> rba_attrs;
    VectorBA vba_signatures;

    for (const auto& it : signingDocs) {
        rba_attrs.push_back(it.signerInfo->getSignedAttrsEncoded());
    }

    DO(storage.keySign(
        sharedData.aidSignature.algorithm,
        sharedData.aidSignature.baParameters,
        SIGN_TYPE_DATA,
        rba_attrs,
        vba_signatures
    ));

    for (size_t i = 0; i < signingDocs.size(); i++) {
        DO(signingDocs[i].setSignature(vba_signatures[i]));
        vba_signatures[i] = nullptr;
    }

cleanup:
    return ret;
}   //  sign_attributes

//  RAW: the key signs the content of the documents of the type, SIGN_TYPE_HASH - of those with "isDigest"
static int sign_contents (
        CmStorageProxy& storage,
        const Doc::Sign::SharedData& sharedData,
        const CM_SIGN_TYPE type,
        vector<Doc::Sign::SigningDoc>& signingDocs
)
{
    int ret = RET_OK;
    list<FileMapping> file_mappings;
    list<CM_BYTEARRAY> contents;
    vector<const ByteArray*> rba_contents;
    vector<Doc::Sign::SigningDoc*> docs;
    VectorBA vba_signatures;

    for (auto& it : signingDocs) {
        if (it.isDigest == (type == SIGN_TYPE_HASH)) {
            contents.push_back({ nullptr, 0 });
            DO(get_content(it.contentHasher, file_mappings, contents.back()));
            rba_contents.push_back((const ByteArray*)&contents.back());
            docs.push_back(&it);
        }
    }
    if (docs.empty()) return RET_OK;

    DO(storage.keySign(
        sharedData.aidSignature.algorithm,
        sharedData.aidSignature.baParameters,
        type,
        rba_contents,
        vba_signatures
    ));

    for (size_t i = 0; i < docs.size(); i++) {
        (void)docs[i]->signature.set(vba_signatures[i]);
        vba_signatures[i] = nullptr;
    }

cleanup:
    return ret;
}   //  sign_contents

//  The certificate of the selected key that the library knows
static int cert_of_selected_key (
        Cert::CerStore& cerStore,
        CmStorageProxy& storage,
        Cert::CerItem** cerItem
)
{
    if (storage.getPairedCertId()) return cerStore.getCertByCertId(storage.getPairedCertId(), cerItem);

    //  DSTU 4145: the certificate by keyId (GOST 34.311) or keyId2 (DSTU 7564-256), see SELECT_KEY
    int ret = cerStore.getCertByKeyId(storage.getSelectedKeyId(), cerItem);
    if ((ret == RET_UAPKI_CERT_NOT_FOUND) && storage.getSelectedKeyId2()) {
        ret = cerStore.getCertByKeyId(storage.getSelectedKeyId2(), cerItem);
    }
    return ret;
}   //  cert_of_selected_key

int uapki_sign (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    Doc::Sign::SharedData shared_data;
    CertValidator::CertValidator& cert_validator = shared_data.certValidator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;
    if (!cert_validator.getLibConfig()->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    CmStorageProxy* storage = context.openedStorage();
    if (!storage) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!storage->keyIsSelected()) return RET_UAPKI_KEY_NOT_SELECTED;

    int ret = RET_OK;
    Cert::CerStore& cer_store = *cert_validator.getCerStore();
    LibraryConfig& config = *cert_validator.getLibConfig();
    size_t cnt_docs = 0;
    JSON_Array* ja_results = nullptr;
    JSON_Array* ja_sources = nullptr;
    Cert::CerItem* cer_purpose = nullptr;
    vector<Doc::Sign::SigningDoc> signing_docs;

    DO(parse_sign_params(
        json_object_get_object(joParams, "signParams"),
        json_object_get_object(joParams, "options"),
        shared_data
    ));

    shared_data.ocsp = config.getOcsp();
    if (shared_data.includeContentTS || shared_data.includeSignatureTS) {
        if (config.getOffline()) {
            SET_ERROR(RET_UAPKI_OFFLINE_MODE);
        }
    }

    ja_sources = json_object_get_array(joParams, "dataTbs");
    cnt_docs = json_array_get_count(ja_sources);
    if ((cnt_docs == 0) || (cnt_docs > Doc::Sign::MAX_COUNT_DOCS)) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    DO(get_info_signalgo_and_keyid(*storage, shared_data));

    DO(shared_data.setupAlgorithms());
    DO_JSON(json_object_set_string(joResult, "digestAlgo", hash_to_oid(shared_data.hashDigest)));
    if (!shared_data.isXades) {
        //  After setupAlgorithms: the attribute names the hash algorithm of the signature
        JSON_Object* jo_sigpolicy = json_object_get_object(json_object_get_object(joParams, "signParams"), "signaturePolicy");
        if (jo_sigpolicy) {
            DO(shared_data.encodeSignaturePolicy(ParsonHelper::jsonObjectGetString(jo_sigpolicy, "sigPolicyId")));
        }
    }

    if (shared_data.isCertUsed()) {
        DO(cert_of_selected_key(cer_store, *storage, &shared_data.cerSigner));
        DO(json_object_set_base64(joResult, "signerCertId", shared_data.cerSigner->getCertId()));
        if (!CertValidator::checkCertUsage(CertValidator::CertEntity::SIGNER, shared_data.cerSigner)) {
            SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
        }

        //  CMS: the status of the certificate that is included, as BUILD_CMS_2PASS
        if (!shared_data.options.ignoreCertStatus) {
            const Cert::ValidationType validation_type = (
                    (shared_data.signatureFormat == SignatureFormat::CADES_C) ||
                    (((shared_data.signatureFormat == SignatureFormat::CMS_SID_KEYID) || (shared_data.signatureFormat == SignatureFormat::CADES_BES)) && config.getOffline())
                ) ? Cert::ValidationType::CRL : Cert::ValidationType::OCSP;
            cert_validator.setValidationType(validation_type);
            cert_validator.setCheckTrustedRoot(shared_data.options.checkTrustedRoot);
        }
        DO(cert_validator.getStatus(
            shared_data.cerSigner,
            CertValidator::CertEntity::SIGNER,
            TimeUtil::mtimeNow()
        ));

        if (shared_data.isCadesFormat) {
            DO(shared_data.encodeSigningCertificate());
        }
    }

    if (shared_data.includeContentTS || shared_data.includeSignatureTS) {
        DO(shared_data.setupTsp(config.getTsp()));
    }

    //  CMS without the certificate: the purpose of the key is known when the library knows the certificate of the key
    cer_purpose = shared_data.cerSigner;
    if (!cer_purpose && (shared_data.signatureFormat == SignatureFormat::CMS_SID_KEYID)) {
        (void)cert_of_selected_key(cer_store, *storage, &cer_purpose);
    }

    if (shared_data.isXades) {
        if (!CertValidator::checkSignerKeyPurpose(shared_data.cerSigner, string())) {
            SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
        }
        DO(signXades(*storage, shared_data, joParams, joResult));
        return RET_OK;
    }

    signing_docs.resize(cnt_docs);
    //  Parse and load all TBS-data
    for (size_t i = 0; i < signing_docs.size(); i++) {
        Doc::Sign::SigningDoc& sdoc = signing_docs[i];
        DO(sdoc.init(&shared_data));
        DO(parse_doc_from_json(sdoc, json_array_get_object(ja_sources, i)));
        //  The key of a TSA signs only TSTInfo, the key of an OCSP responder signs no documents
        if (cer_purpose && !CertValidator::checkSignerKeyPurpose(cer_purpose, sdoc.contentType)) {
            SET_ERROR(RET_UAPKI_INVALID_KEY_USAGE);
        }
        if (
            (sdoc.contentHasher.getSourceType() != ContentHasher::SourceType::BYTEARRAY) &&
            (shared_data.detachedData == false) &&
            (shared_data.signatureFormat != SignatureFormat::RAW)
        ) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
    }

    if (shared_data.signatureFormat != SignatureFormat::RAW) {
        for (size_t i = 0; i < signing_docs.size(); i++) {
            Doc::Sign::SigningDoc& sdoc = signing_docs[i];

            DO(sdoc.setupSignerIdentifier());

            DO(sdoc.digestMessage());
            if (shared_data.includeContentTS) {
                //  After digestMessage and before buildSignedAttributes
                DO(sdoc.addTimestamp(Doc::Sign::TsAttr::CONTENT_TIMESTAMP));
            }

            DO(sdoc.buildSignedAttributes());
        }

        DO(sign_attributes(*storage, shared_data, signing_docs));

        for (size_t i = 0; i < signing_docs.size(); i++) {
            Doc::Sign::SigningDoc& sdoc = signing_docs[i];
            //  Add unsigned attrs before call buildSignedData
            if (shared_data.includeSignatureTS) {
                DO(sdoc.addTimestamp(Doc::Sign::TsAttr::TIMESTAMP_TOKEN));
            }
            if (shared_data.options.hasRevocationFreshness) {
                DO(sdoc.obtainFreshStatus());
            }

            DO(sdoc.buildUnsignedAttributes());
            DO(sdoc.buildSignedData());
            if (shared_data.signatureFormat == SignatureFormat::CADES_A) {
                //  archive-time-stamp-v3 with ats-hash-index-v3 in its token (EN 319 122-1, 5.5.2, 5.5.3)
                ByteArray* ba_archived = nullptr;
                ret = Doc::Augment::addArchiveTimeStamp(&config, &cer_store, cert_validator.getCrlStore(),
                    sdoc.getEncoded(), sdoc.contentHasher, sdoc.isDigest, 0, Pkcs7::AtsV3::IndexType::EN_319_122, &ba_archived);
                (void)sdoc.augmented.set(ba_archived);
                DO(ret);
            }
            if (
                (shared_data.signatureFormat == SignatureFormat::CADES_B_LT) ||
                (shared_data.signatureFormat == SignatureFormat::CADES_B_LTA)
            ) {
                //  The B-T signature validated and augmented by the code of AUGMENT_CMS; the revocation data
                //  obtained when signing is used (cache). The content: the encapsulated one, or the hash of the
                //  detached one. The detached content itself is given (and hashed again) only when the hashes beside
                //  the signature are not the hash of the signature (SHAKE: Verify::auxDigestAlgo)
                const bool is_aux_other = (shared_data.hashAux != shared_data.hashDigest);
                ContentHasher content_digest;
                Doc::Augment::Params augment_params;
                ByteArray* ba_augmented = nullptr;
                if (shared_data.detachedData && !is_aux_other) {
                    DO(content_digest.setContent(sdoc.messageDigest.get(), false));
                }
                augment_params.signatureFormat = shared_data.signatureFormat;
                augment_params.signerInfoIndex = 0;
                augment_params.verifyOptions.onlyCrl = config.getValidationByCrl();
                augment_params.verifyOptions.checkCriticalExtensions = false;
                augment_params.revocationFreshness = shared_data.options.revocationFreshness;
                augment_params.msFreshnessTime = sdoc.freshnessTime;
                ret = Doc::Augment::augmentCms(
                    &config,
                    &cer_store,
                    cert_validator.getCrlStore(),
                    sdoc.getEncoded(),
                    (shared_data.detachedData && is_aux_other) ? sdoc.contentHasher : content_digest,
                    shared_data.detachedData && (!is_aux_other || sdoc.isDigest),
                    augment_params,
                    &ba_augmented,
                    nullptr,
                    &sdoc.warnings
                );
                (void)sdoc.augmented.set(ba_augmented);
                DO(ret);
            }
        }
    }
    else {
        for (size_t i = 0; i < signing_docs.size(); i++) {
            Doc::Sign::SigningDoc& sdoc = signing_docs[i];
            DO(sdoc.digestMessage());
        }

        DO(sign_contents(*storage, shared_data, SIGN_TYPE_DATA, signing_docs));
        DO(sign_contents(*storage, shared_data, SIGN_TYPE_HASH, signing_docs));
    }

    DO_JSON(json_object_set_value(joResult, "signatures", json_value_init_array()));
    ja_results = json_object_get_array(joResult, "signatures");
    for (size_t i = 0; i < signing_docs.size(); i++) {
        DO_JSON(json_array_append_value(ja_results, json_value_init_object()));
        DO(resultdoc_to_json(json_array_get_object(ja_results, i), signing_docs[i]));
    }

cleanup:
    if (ret != RET_OK) {
        for (const auto& it : signing_docs) {
            (void)it.collectExpectedItems(cert_validator);
        }
        (void)cert_validator.expectedCertsToJson(joResult, "expectedCerts");
        (void)cert_validator.expectedCrlsToJson(joResult, "expectedCrls");
    }
    return ret;
}
