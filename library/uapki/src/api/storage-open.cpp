/*
 * Copyright (c) 2021, The UAPKI Project Authors.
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

#define FILE_MARKER "uapki/api/storage-open.cpp"

#include "api-json-internal.h"
#include "parson-helper.h"
#include "uapki-ns.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif

using namespace std;
using namespace UapkiNS;


static int session_info (
        CmStorageProxy& storage,
        JSON_Object* joResult
)
{
    string s_sesinfo;
    int ret = storage.sessionInfo(s_sesinfo);
    if (ret != RET_OK) return ret;

    ParsonHelper json;
    JSON_Object* jo_resp = json.parse(s_sesinfo.c_str());
    if (!jo_resp) return RET_UAPKI_INVALID_JSON_FORMAT;

    size_t idx_mechanism = 0;
    vector<string> mechanisms;
    JSON_Array* ja_mechanisms = json.getArray("mechanisms");
    for (size_t i = 0; i < json_array_get_count(ja_mechanisms); i++) {
        const string s_mechid = ParsonHelper::jsonArrayGetString(ja_mechanisms, i);
        mechanisms.push_back(s_mechid);
    }

    DO_JSON(json_object_remove(jo_resp, "mechanisms"));
    DO_JSON(json_object_copy_all_items(joResult, jo_resp));
    json.cleanup();

    DO_JSON(json_object_set_value(joResult, "mechanisms", json_value_init_array()));
    ja_mechanisms = json_object_get_array(joResult, "mechanisms");

    for (auto& it : mechanisms) {
        string s_paramids;
        //  A mechanism with no parameters given by the provider is not in the answer
        if (storage.sessionMechanismParameters(it, s_paramids) != RET_OK) continue;

        jo_resp = json.parse(s_paramids.c_str());
        if (jo_resp) {
            DO_JSON(json_array_append_value(ja_mechanisms, json_value_init_object()));
            JSON_Object* jo_mech = json_array_get_object(ja_mechanisms, idx_mechanism);
            DO_JSON(json_object_set_string(jo_mech, "id", it.c_str()));
            DO_JSON(json_object_copy_all_items(jo_mech, jo_resp));
            idx_mechanism++;
        }
        json.cleanup();
    }

cleanup:
    return ret;
}   //  session_info

//  Certificates of the storage that are not read or not added to the cache do not prevent
//  the storage from being opened: its keys are used without them
static void add_certs_from_storage_to_cache (
        CmStorageProxy& storage,
        Cert::CerStore& cerStore,
        size_t& cntNotRead
)
{
    VectorBA vba_encodedcerts;
    vector<Cert::CerStore::AddedCerItem> added_ceritems;
    cntNotRead = 0;
    if (storage.sessionGetCertificates(vba_encodedcerts, &cntNotRead) != RET_OK) return;

    DEBUG_OUTCON(printf("Get certs from session: %zu\n", vba_encodedcerts.size()));
    DEBUG_OUTCON(for (size_t i = 0; i < vba_encodedcerts.size(); i++) {
        printf("  cert[%zu] = ", i);
        ba_print(stdout, vba_encodedcerts[i]);
    })
    if (!vba_encodedcerts.empty()) {
        (void)cerStore.addCerts(
            Cert::NOT_TRUSTED,
            Cert::NOT_PERMANENT,
            vba_encodedcerts,
            added_ceritems
        );
    }
}   //  add_certs_from_storage_to_cache


int uapki_storage_open (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    const string s_providerid = ParsonHelper::jsonObjectGetString(joParams, "provider");
    const string s_storageid = ParsonHelper::jsonObjectGetString(joParams, "storage");
    if (s_providerid.empty() || s_storageid.empty()) return RET_UAPKI_INVALID_PARAMETER;

    int ret = context.storageOpen(s_providerid, s_storageid, joParams);
    if (ret != RET_OK) return ret;

    CmStorageProxy* storage = context.openedStorage();
    Cert::CerStore* cer_store = context.sessionCerStore();
    if (!storage || !cer_store) return RET_UAPKI_GENERAL_ERROR;

    ret = session_info(*storage, joResult);
    if (ret != RET_OK) {
        context.storageClose();
        return ret;
    }

    size_t cnt_notread = 0;
    add_certs_from_storage_to_cache(*storage, *cer_store, cnt_notread);
    if (json_object_set_number(joResult, "certsNotRead", (double)cnt_notread) != JSONSuccess) {
        ret = RET_UAPKI_JSON_FAILURE;
        context.storageClose();
    }

    return ret;
}
