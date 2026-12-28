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

#define FILE_MARKER "uapki/api/library-init.cpp"

#include "api-json-internal.h"
#include <ctype.h>
#include "doc-json.h"
#include "http-helper.h"
#include "ocsp-helper.h"
#include "parson-helper.h"
#include "time-util.h"
#include "trust-list-update.h"
#include "tsp-helper.h"
#include "uapki-ns-util.h"


using namespace std;
using namespace UapkiNS;


extern "C" const char* error_code_to_str (int errorCode);


//  Outcome of loading cm-providers: loading is tolerant (allowedProviders may list a provider
//  that is absent on this machine), but the result is reported in INIT response
struct CmProvidersReport {
    size_t  requested = 0;
    size_t  loaded = 0;
    vector<pair<string, int>>
            failed;     //  lib, errorCode
};  //  CmProvidersReport


static int load_config (ParsonHelper& json, const string& configFile)
{
    int ret = RET_OK;
    SmartBA sba_json;
    size_t len = 0;

    DO(ba_alloc_from_file(configFile.c_str(), &sba_json));

    len = sba_json.size();
    DO(ba_change_len(sba_json.get(), len + 1));
    DO(ba_set_byte(sba_json.get(), len, 0));

    if (!json.parse((const char*)sba_json.buf(), true)) {
        SET_ERROR(RET_UAPKI_INVALID_JSON_FORMAT);
    }

cleanup:
    return ret;
}   //  load_config

static int setup_cm_providers (Session& session, JSON_Object* joParams, CmProvidersReport& report)
{
    const string s_dir = ParsonHelper::jsonObjectGetString(joParams, "dir");
    JSON_Array* ja_providers = json_object_get_array(joParams, "allowedProviders");
    const size_t cnt_providers = json_array_get_count(ja_providers);

    report.requested = cnt_providers;
    for (size_t i = 0; i < cnt_providers; i++) {
        JSON_Object* jo_provider = json_array_get_object(ja_providers, i);
        if (!jo_provider) return RET_UAPKI_INVALID_JSON_FORMAT;

        string s_config;
        const string s_lib = ParsonHelper::jsonObjectGetString(jo_provider, "lib");
        JSON_Object* jo_config = json_object_get_object(jo_provider, "config");
        if (jo_config) {
            ParsonHelper json;
            json_object_copy_all_items(json.create(), jo_config);
            json.serialize(s_config);
        }

        const int ret_load = session.loadProvider(s_dir, s_lib, s_config);
        if (ret_load == RET_OK) {
            report.loaded++;
        }
        else {
            report.failed.push_back(make_pair(s_lib, ret_load));
        }
    }

    return RET_OK;
}   //  setup_cm_providers

static int setup_cert_cache (Session& session, JSON_Object* joParams)
{
    int ret = RET_OK;
    Cert::CerStore& cer_store = *session.cerStore();

    cer_store.setParams(ParsonHelper::jsonObjectGetString(joParams, "path"));

    JSON_Array* ja_trustedcerts = json_object_get_array(joParams, "trustedCerts");
    const size_t cnt_certs = json_array_get_count(ja_trustedcerts);
    if (cnt_certs > 0) {
        VectorBA vba_encodedcerts;
        vector<Cert::CerStore::AddedCerItem> added_ceritems;

        vba_encodedcerts.resize(cnt_certs);
        for (size_t i = 0; i < cnt_certs; i++) {
            const char* s_b64 = json_array_get_string(ja_trustedcerts, i);
            if (s_b64) {
                vba_encodedcerts[i] = ba_alloc_from_base64(s_b64);
            }
            if (!vba_encodedcerts[i]) {
                SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
            }
        }

        DO(cer_store.addCerts(
            Cert::TRUSTED,
            Cert::NOT_PERMANENT,
            vba_encodedcerts,
            added_ceritems
        ));

        for (const auto& it : added_ceritems) {
            if (it.errorCode != RET_OK) {
                SET_ERROR(it.errorCode);
            }
        }
    }

    DO(cer_store.load());

cleanup:
    return ret;
}   //  setup_cert_cache

static int setup_crl_cache (Session& session, JSON_Object* joParams)
{
    int ret = RET_OK;
    Crl::CrlStore& crl_store = *session.crlStore();

    crl_store.setParams(
        ParsonHelper::jsonObjectGetString(joParams, "path"),
        ParsonHelper::jsonObjectGetBoolean(joParams, "useDeltaCrl", true)
    );
    DO(crl_store.load());

cleanup:
    return ret;
}   //  setup_crl_cache

//  An address of a trusted list: of http or https, the scheme and "://" (RFC 9110, 4.2.1, 4.2.2; RFC 3986, 3.1: the scheme
//  is in letters of any case), without spaces and control characters
static bool is_http_url (const string& url)
{
    const size_t scheme_end = url.find("://");
    if (scheme_end == string::npos) return false;

    string scheme = url.substr(0, scheme_end);
    for (auto& it : scheme) {
        it = (char)tolower((unsigned char)it);
    }
    if ((scheme != "http") && (scheme != "https")) return false;

    for (const char it : url) {
        if (((unsigned char)it <= 0x20) || (it == 0x7F)) return false;
    }
    return true;
}   //  is_http_url

static int setup_ocsp (LibraryConfig& libConfig, JSON_Object* joParams)
{
    LibraryConfig::OcspParams ocsp_params;

    //  =nonceLen=
    ocsp_params.nonceLen = ParsonHelper::jsonObjectGetUint32(joParams, "nonceLen", LibraryConfig::OcspParams::NONCE_LEN_DEFAULT);
    if ((ocsp_params.nonceLen < UapkiNS::Ocsp::NONCE_MINLEN) || (ocsp_params.nonceLen > UapkiNS::Ocsp::NONCE_MAXLEN)) {
        ocsp_params.nonceLen = 0;
    }
    //  =cacheTime=, =maxFreshness= (seconds)
    ocsp_params.cacheTime = ParsonHelper::jsonObjectGetUint32(joParams, "cacheTime", LibraryConfig::OcspParams::CACHE_TIME_DEFAULT);
    ocsp_params.maxFreshness = ParsonHelper::jsonObjectGetUint32(joParams, "maxFreshness", LibraryConfig::OcspParams::MAX_FRESHNESS_DEFAULT);
    //  =responderCrlEmbedMaxSize= (bytes)
    ocsp_params.responderCrlEmbedMaxSize = ParsonHelper::jsonObjectGetUint32(
        joParams, "responderCrlEmbedMaxSize", LibraryConfig::OcspParams::RESPONDER_CRL_EMBED_MAX_SIZE_DEFAULT
    );

    libConfig.setOcsp(ocsp_params);
    return RET_OK;
}   //  setup_ocsp

static int setup_tsp (LibraryConfig& libConfig, JSON_Object* joParams)
{
    LibraryConfig::TspParams tsp_params;

    //  =certReq=
    tsp_params.certReq = ParsonHelper::jsonObjectGetBoolean(joParams, "certReq", false);

    //  =forced=
    tsp_params.forced = ParsonHelper::jsonObjectGetBoolean(joParams, "forced", false);

    //  =nonceLen=
    tsp_params.nonceLen = ParsonHelper::jsonObjectGetUint32(joParams, "nonceLen", LibraryConfig::TspParams::NONCE_LEN_DEFAULT);
    if ((tsp_params.nonceLen < UapkiNS::Tsp::NONCE_MINLEN) || (tsp_params.nonceLen > UapkiNS::Tsp::NONCE_MAXLEN)) {
        tsp_params.nonceLen = 0;
    }

    //  =policyId=
    tsp_params.policyId = ParsonHelper::jsonObjectGetString(joParams, "policyId");
    if (!tsp_params.policyId.empty()) {
        SmartBA sba_encoded;
        if (Util::encodeOid(tsp_params.policyId.c_str(), &sba_encoded) != RET_OK) {
            tsp_params.policyId.clear();
        }
    }

    //  =url=
    if (ParsonHelper::jsonObjectHasValue(joParams, "url", JSONString)) {
        const string s_uri = ParsonHelper::jsonObjectGetString(joParams, "url");
        tsp_params.uris.push_back(s_uri);
    }
    else if (ParsonHelper::jsonObjectHasValue(joParams, "url", JSONArray)) {
        JSON_Array* ja_uris = json_object_get_array(joParams, "url");
        const size_t cnt = json_array_get_count(ja_uris);
        for (size_t i = 0; i < cnt; i++) {
            const string s_uri = ParsonHelper::jsonArrayGetString(ja_uris, i);
            tsp_params.uris.push_back(s_uri);
        }
    }

    libConfig.setTsp(tsp_params);
    return RET_OK;
}   //  setup_tsp


int uapki_init (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    int ret = RET_OK;
    ParsonHelper json;
    Session& session = context.session();
    LibraryConfig* lib_config = session.config();
    Cert::CerStore* lib_cerstore = session.cerStore();
    Crl::CrlStore* lib_crlstore = session.crlStore();
    const string fn_config = ParsonHelper::jsonObjectGetString(joParams, "configFile");
    JSON_Object* jo_refparams = joParams;
    JSON_Object* jo_category = nullptr;
    size_t cnt_trustlists = 0, cnt_refusedlists = 0;
    JSON_Array* ja_failed = nullptr;
    CmProvidersReport cm_report;
    size_t cnt_certs, cnt_crls, cnt_trustedcerts;
    bool offline;
    uint32_t selftest_status = 0;
    uint32_t* p_selftest_status = ParsonHelper::jsonObjectGetBoolean(joParams, "skipSelfTest", false) ? nullptr : &selftest_status;

    if (!lib_config || !lib_cerstore || !lib_crlstore) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    //  A repeated INIT changes nothing: the error comes with the parameters of the INIT that was done
    if (lib_config->isInitialized()) {
        JSON_Value* jv_params = json_parse_string(lib_config->getInitParams().c_str());
        if (jv_params && (json_object_set_value(joResult, "parameters", jv_params) != JSONSuccess)) {
            json_value_free(jv_params);
        }
        return RET_UAPKI_ALREADY_INITIALIZED;
    }

    DO(session.initCryptoLibrary(p_selftest_status));

    if (!fn_config.empty()) {
        DO(load_config(json, fn_config));
        jo_refparams = json.rootObject();
    }

    //  Setup subsystems
    if (!context.isSharedMemory()) {
        DO(setup_cm_providers(session, json_object_get_object(jo_refparams, "cmProviders"), cm_report));
    }

    DO(setup_cert_cache(session, json_object_get_object(jo_refparams, "certCache")));

    //  The directory of the trusted lists: the last accepted version of every list (ADD_TRUST_LIST)
    session.cerStore()->setTrustListPath(
        ParsonHelper::jsonObjectGetString(json_object_get_object(jo_refparams, "trustListCache"), "path")
    );
    {   //  The certificates that sign trusted lists: only a list signed by one of them is accepted
        vector<vector<uint8_t>> signer_certs;
        JSON_Array* ja_signercerts = json_object_dotget_array(jo_refparams, "trustListCache.trustListSignerCerts");
        for (size_t i = 0; i < json_array_get_count(ja_signercerts); i++) {
            SmartBA sba_cert;
            Cert::CerItem* cer_parsed = nullptr;
            const char* s_b64 = json_array_get_string(ja_signercerts, i);
            if (!s_b64 || !sba_cert.set(ba_alloc_from_base64(s_b64)) || (Cert::parseCert(sba_cert.get(), &cer_parsed) != RET_OK)) {
                SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
            }
            delete cer_parsed;
            signer_certs.push_back(vector<uint8_t>(sba_cert.buf(), sba_cert.buf() + sba_cert.size()));
        }
        session.cerStore()->setTrustListSigners(signer_certs);
        //  They are seen in the cache with their status, not trusted
        if (!signer_certs.empty()) {
            VectorBA vba_certs;
            vector<Cert::CerStore::AddedCerItem> added;
            for (const auto& it : signer_certs) {
                vba_certs.push_back(ba_alloc_from_uint8(it.data(), it.size()));
            }
            DO(session.cerStore()->addCerts(Cert::NOT_TRUSTED, Cert::NOT_PERMANENT, vba_certs, added));
            for (const auto& it : added) {
                if (it.cerItem) it.cerItem->setTrustListSigner();
            }
        }

        //  =trustListUrls=: the addresses the trusted lists are downloaded from; a list is accepted by its signer only
        vector<string> urls;
        const JSON_Value* jv_urls = json_object_dotget_value(jo_refparams, "trustListCache.trustListUrls");
        JSON_Array* ja_urls = json_value_get_array(jv_urls);
        if (jv_urls && !ja_urls && (json_value_get_type(jv_urls) != JSONNull)) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        for (size_t i = 0; i < json_array_get_count(ja_urls); i++) {
            const char* s_url = json_array_get_string(ja_urls, i);
            if (!s_url || !is_http_url(s_url)) {
                SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
            }
            urls.push_back(s_url);
        }
        if (!urls.empty() && signer_certs.empty()) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        DO(uapki_load_trust_lists(session.cerStore(), cnt_trustlists, cnt_refusedlists));
        //  After the lists of the directory: when an address was asked last counts while its list is accepted
        session.cerStore()->setTrustListUrls(urls);
    }

    DO(setup_crl_cache(session, json_object_get_object(jo_refparams, "crlCache")));

    DO(setup_ocsp(*lib_config, json_object_get_object(jo_refparams, "ocsp")));

    offline = ParsonHelper::jsonObjectGetBoolean(jo_refparams, "offline", false);
    lib_config->setOffline(offline);

    DO(setup_tsp(*lib_config, json_object_get_object(jo_refparams, "tsp")));

    {   //  Setup HTTP
#ifndef __EMSCRIPTEN__
        JSON_Object* jo_proxy = json_object_get_object(jo_refparams, "proxy");
        lib_config->setProxy(
            json_object_get_string(jo_proxy, "url"),
            json_object_get_string(jo_proxy, "credentials")
        );
#endif
        (void)session.initHttp();
    }

    lib_config->setValidationByCrl(ParsonHelper::jsonObjectGetBoolean(jo_refparams, "validationByCrl", false));
    //  =timeStampOrderTolerance= (seconds): the accuracy of a time-stamp token without the accuracy field
    lib_config->setTimeStampOrderTolerance(ParsonHelper::jsonObjectGetUint32(jo_refparams, "timeStampOrderTolerance", 0));
    //  =trustListOcspResponders=: an OCSP responder not certified by the key of the CA is recognized by a trusted list
    lib_config->setTrustListOcspResponders(ParsonHelper::jsonObjectGetBoolean(jo_refparams, "trustListOcspResponders", true));

    {   //  =validationPolicy=: FULL-ETSI, for the requests that do not name a policy
        const shared_ptr<Doc::Verify::ValidationPolicy> policy = make_shared<Doc::Verify::ValidationPolicy>();
        DO(validationPolicyFromJson(jo_refparams, *policy));
        lib_config->setValidationPolicy(policy);
    }

    {   //  The parameters are remembered for a repeated INIT: the ones in effect (of the configuration file when
        //  it is given, with its name), without the proxy credentials
        //  (a request without the field "parameters" has no object to copy)
        JSON_Value* jv_params = jo_refparams ? json_value_deep_copy(json_object_get_wrapping_value(jo_refparams)) : nullptr;
        JSON_Object* jo_copy = json_value_get_object(jv_params);
        //  an INIT without parameters
        lib_config->setInitParams("{}");
        if (jo_copy) {
            (void)json_object_dotremove(jo_copy, "proxy.credentials");
            if (!fn_config.empty()) {
                (void)json_object_set_string(jo_copy, "configFile", fn_config.c_str());
            }
            char* s_params = json_serialize_to_string(jv_params);
            if (s_params) {
                lib_config->setInitParams(s_params);
                json_free_serialized_string(s_params);
            }
        }
        json_value_free(jv_params);
    }

    //  The trusted lists whose time has come are asked for; a server that fails does not fail INIT
    updateTrustLists(*session.cerStore(), lib_config->getHttp());

    lib_config->setInitialized(true);

    //  Out info subsystems
    DO_JSON(json_object_set_value(joResult, "certCache", json_value_init_object()));
    jo_category = json_object_get_object(joResult, "certCache");
    (void)lib_cerstore->getCount(cnt_certs, cnt_trustedcerts);
    DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "countCerts", (uint32_t)cnt_certs));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "countTrustedCerts", (uint32_t)cnt_trustedcerts));

    if (!lib_cerstore->getTrustListPath().empty()) {
        DO_JSON(json_object_dotset_number(joResult, "trustListCache.countLists", (double)cnt_trustlists));
        DO_JSON(json_object_dotset_number(joResult, "trustListCache.countRefusedLists", (double)cnt_refusedlists));
        //  The lists whose next update is passed (ETSI TS 119 612, 5.3.15): accepted, to be obtained again
        size_t cnt_passed = 0;
        const uint64_t ms_now = TimeUtil::mtimeNow();
        for (const auto& it : lib_cerstore->getAcceptedTrustLists()) {
            cnt_passed += ((it.msNextUpdate > 0) && (it.msNextUpdate < ms_now)) ? 1 : 0;
        }
        DO_JSON(json_object_dotset_number(joResult, "trustListCache.countListsNextUpdatePassed", (double)cnt_passed));
    }
    DO(uapki_trust_list_updates_to_json(lib_cerstore, joResult, "trustListCache.updates"));

    DO_JSON(json_object_set_value(joResult, "crlCache", json_value_init_object()));
    jo_category = json_object_get_object(joResult, "crlCache");
    (void)lib_crlstore->getCount(cnt_crls);
    DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "countCrls", (uint32_t)cnt_crls));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_category, "useDeltaCrl", lib_crlstore->useDeltaCrl()));

    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "countCmProviders", (uint32_t)session.countProviders()));
    if (!context.isSharedMemory()) {
        DO_JSON(json_object_set_value(joResult, "cmProviders", json_value_init_object()));
        jo_category = json_object_get_object(joResult, "cmProviders");
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "requested", (uint32_t)cm_report.requested));
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "loaded", (uint32_t)cm_report.loaded));
        DO_JSON(json_object_set_value(jo_category, "failed", json_value_init_array()));
        ja_failed = json_object_get_array(jo_category, "failed");
        for (const auto& it : cm_report.failed) {
            DO_JSON(json_array_append_value(ja_failed, json_value_init_object()));
            JSON_Object* jo_failed = json_array_get_object(ja_failed, json_array_get_count(ja_failed) - 1);
            DO_JSON(json_object_set_string(jo_failed, "lib", it.first.c_str()));
            DO_JSON(ParsonHelper::jsonObjectSetInt32(jo_failed, "errorCode", it.second));
            DO_JSON(json_object_set_string(jo_failed, "error", error_code_to_str(it.second)));
        }
    }

    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "offline", offline));

    DO_JSON(json_object_set_value(joResult, "ocsp", json_value_init_object()));
    jo_category = json_object_get_object(joResult, "ocsp");
    if (jo_category) {
        const LibraryConfig::OcspParams& ocsp_params = lib_config->getOcsp();
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "nonceLen", (uint32_t)ocsp_params.nonceLen));
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "cacheTime", ocsp_params.cacheTime));
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "maxFreshness", ocsp_params.maxFreshness));
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "responderCrlEmbedMaxSize", ocsp_params.responderCrlEmbedMaxSize));
    }

    DO_JSON(json_object_set_value(joResult, "proxy", json_value_init_object()));
    jo_category = json_object_get_object(joResult, "proxy");
    if (jo_category) {
        DO_JSON(json_object_set_string(jo_category, "url", lib_config->getHttp().proxyUrl.c_str()));
    }

    DO_JSON(json_object_set_value(joResult, "tsp", json_value_init_object()));
    jo_category = json_object_get_object(joResult, "tsp");
    if (jo_category) {
        const LibraryConfig::TspParams& tsp_params = lib_config->getTsp();
        const string s_url = Util::joinStrings(tsp_params.uris);

        DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_category, "certReq", tsp_params.certReq));
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_category, "forced", tsp_params.forced));
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_category, "nonceLen", (uint32_t)tsp_params.nonceLen));
        DO_JSON(json_object_set_string(jo_category, "policyId", tsp_params.policyId.c_str()));
        DO_JSON(json_object_set_string(jo_category, "url", s_url.c_str()));
    }

    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "validationByCrl", lib_config->getValidationByCrl()));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "timeStampOrderTolerance", lib_config->getTimeStampOrderTolerance()));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "trustListOcspResponders", lib_config->getTrustListOcspResponders()));
    DO_JSON(json_object_set_string(joResult, "validationPolicy", lib_config->getValidationPolicy()->name.c_str()));

cleanup:
    if (ret != RET_OK) {
        session.deinit();
    }

    return ret;
}
