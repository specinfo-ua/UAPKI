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

#include "cm-api.h"
#include "cm-errors.h"
#include "cm-pkcs12.h"
#include "cm-pkcs12-ctx.h"
#include "entropy.h"
#include "macros-internal.h"
#include "oids.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "private-key.h"
#include "uapkif.h"
#include "uapki-ns.h"
#include "uapki-ns-util.h"
#include "uapki-ns-verify.h"
#include "cm-pkcs12-debug.h"


#define DEBUG_OUTPUT(msg)
#ifndef DEBUG_OUTPUT
DEBUG_OUTPUT_FUNC
#define DEBUG_OUTPUT(msg) debug_output(DEBUG_OUTSTREAM_DEFAULT, msg);
#endif


using namespace std;
using namespace UapkiNS;


static CM_ERROR cm_session_info (
        CM_SESSION_API* session,
        CM_JSON_PCHAR* sessionInfo
)
{
    DEBUG_OUTPUT("cm_session_info()");
    if (!session) return RET_CM_NO_SESSION;
    if (!sessionInfo) return RET_CM_INVALID_PARAMETER;

    *sessionInfo = nullptr;
    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    return CmPkcs12::sessionInfoToJson(ss_ctx->fileStorage.filename(), (CM_JSON_PCHAR*)sessionInfo);
}   //  cm_session_info

static CM_ERROR cm_session_mechanism_parameters (
        CM_SESSION_API* session,
        const CM_UTF8_CHAR* mechanismId,
        CM_JSON_PCHAR* parameterIds
)
{
    DEBUG_OUTPUT("cm_session_mechanism_parameters()");
    if (!session) return RET_CM_NO_SESSION;
    if (!mechanismId || !parameterIds || (strlen((char*)mechanismId) == 0)) return RET_CM_INVALID_PARAMETER;

    return CmPkcs12::mechanismParamsToJson((const char*)mechanismId, parameterIds);
}   //  cm_session_mechanism_parameters

static CM_ERROR cm_session_login (
        CM_SESSION_API* session,
        const CM_UTF8_CHAR* password,
        const void* reserved
)
{
    DEBUG_OUTPUT("cm_session_login()");
    (void)reserved;
    if (!session) return RET_CM_NO_SESSION;
    if (!password || (strlen((const char*)password) == 0)) return RET_CM_INVALID_PARAMETER;

    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    session->logout(session);

    int ret = RET_OK;
    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isCreate()) {
        ret = ss_ctx->fileStorage.decode((char*)password);
    }
    else {
        storage.setOpen((char*)password);
    }
    return ret;
}   //  cm_session_login

static CM_ERROR cm_session_logout (
        CM_SESSION_API* session
)
{
    DEBUG_OUTPUT("cm_session_logout()");
    if (!session) return RET_CM_NO_SESSION;

    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    ss_ctx->fileStorage.selectKey(nullptr);
    //TODO: fileStorage.reset()
    return RET_OK;
}   //  cm_session_logout

static CM_ERROR cm_session_list_keys (
        CM_SESSION_API* session,
        uint32_t* count,
        CM_BYTEARRAY*** abaKeyIds,
        CM_JSON_PCHAR* keysInfo
)
{
    DEBUG_OUTPUT("cm_session_list_keys()");
    if (!session) return RET_CM_NO_SESSION;
    if (!count || !abaKeyIds) return RET_CM_INVALID_PARAMETER;

    *count = 0;
    *abaKeyIds = nullptr;

    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;

    vector<StoreBag*> list_keys = storage.listBags(StoreBag::BAG_TYPE::KEY);
    DEBUG_OUTPUT(std::string("cm_session_list_keys(), count keys: ") + std::to_string(list_keys.size()));

    if (list_keys.empty()) return RET_OK;

    //  Set returned keysInfo(JSON), optional
    if (keysInfo) {
        ParsonHelper json;
        if (!json.create()) return RET_CM_GENERAL_ERROR;

        JSON_Array* ja_keys = json.setArray("keys");
        for (size_t i = 0; i < list_keys.size(); i++) {
            StoreKeyInfo info_key;
            if (!list_keys[i]->getKeyInfo(info_key)) return RET_CM_GENERAL_ERROR;

            json_array_append_value(ja_keys, json_value_init_object());
            CM_ERROR cm_err = CmPkcs12::keyInfoToJson(info_key, json_array_get_object(ja_keys, i));
            if (cm_err != RET_OK) return cm_err;
        }

        if (!json.serialize((char**)keysInfo)) return RET_CM_GENERAL_ERROR;
    }

    //  Set returned abaKeyIds(array)
    ByteArray** aba_keyids = (ByteArray**)calloc(list_keys.size(), sizeof(ByteArray*));
    if (!aba_keyids) return RET_CM_GENERAL_ERROR;

    for (size_t i = 0; i < list_keys.size(); i++) {
        aba_keyids[i] = ba_copy_with_alloc(list_keys[i]->keyId(), 0, 0);
        if (!aba_keyids[i]) {
            for (size_t j = 0; j < i; j++) {
                ba_free(aba_keyids[j]);
                aba_keyids[j] = nullptr;
            }
            free(aba_keyids);
            return RET_CM_GENERAL_ERROR;
        }
    }

    *abaKeyIds = (CM_BYTEARRAY**)aba_keyids;
    *count = (uint32_t)list_keys.size();
    return RET_OK;
}   //  cm_session_list_keys

static CM_ERROR cm_session_select_key (
        CM_SESSION_API* session,
        const CM_BYTEARRAY* baKeyId,
        const CM_KEY_API** key
)
{
    DEBUG_OUTPUT("cm_session_select_key()");
    if (!session) return RET_CM_NO_SESSION;
    if (!baKeyId || !key) return RET_CM_INVALID_PARAMETER;

    *key = nullptr;
    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;

    storage.selectKey(nullptr);
    vector<StoreBag*> list_keys = storage.listBags(StoreBag::BAG_TYPE::KEY);
    DEBUG_OUTPUT(std::string("cm_session_select_key(), count keys: ") + std::to_string(list_keys.size()));

    for (size_t i = 0; i < list_keys.size(); i++) {
        if (list_keys[i]->equalKeyId((ByteArray*)baKeyId)) {
            storage.selectKey(list_keys[i]);
            break;
        }
    }

    if (!storage.selectedKey()) return RET_CM_KEY_NOT_FOUND;

    *key = (const CM_KEY_API*)&ss_ctx->keyApi;
    return RET_OK;
}   //  cm_session_select_key

//  Puts a private key (PKCS #8 PrivateKeyInfo) into the storage as a new bag with its label, selects it and saves
//  the storage; algo - the identifier of the algorithm of the key
static CM_ERROR store_private_key (
        SessionPkcs12Context* ss_ctx,
        const char* algo,
        SmartBA& sba_privkey,
        SmartBA& sba_encodedfriendlyname,
        const CM_KEY_API** key
)
{
    FileStorage& storage = ss_ctx->fileStorage;

    SmartBA sba_encodedlocalkeyid;
    {
        HashAlg hash_alg = HASH_ALG_SHA1;
        if (oid_is_parent(OID_DSTU4145_WITH_DSTU7564, algo)) {
            hash_alg = HASH_ALG_DSTU7564_256;
        }
        else if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, algo)) {
            hash_alg = HASH_ALG_GOST34311;
        }
        SmartBA sba_keyid;
        if (!StoreBag::keyIdFromPrivKeyInfo(hash_alg, sba_privkey.get(), &sba_keyid)) {
            return RET_CM_GENERAL_ERROR;
        }
        if (Util::encodeOctetString(sba_keyid.get(), &sba_encodedlocalkeyid) != RET_OK) return RET_CM_GENERAL_ERROR;
    }

    StoreBag* store_bag = new StoreBag();
    if (!store_bag) return RET_CM_GENERAL_ERROR;

    store_bag->setBagId(OID_PKCS12_P8_SHROUDED_KEY_BAG);
    store_bag->setData(StoreBag::BAG_TYPE::KEY, sba_privkey.pop());

    if (!sba_encodedfriendlyname.empty()) {
        StoreAttr* store_attr = store_bag->setBagAttr(OID_PKCS9_FRIENDLY_NAME);
        if (!store_attr) {
            delete store_bag;
            return RET_CM_GENERAL_ERROR;
        }
        store_attr->data = sba_encodedfriendlyname.pop();
    }
    // attribute localKeyID set always
    StoreAttr* store_attr = store_bag->setBagAttr(OID_PKCS9_LOCAL_KEYID);
    if (!store_attr) {
        delete store_bag;
        return RET_CM_GENERAL_ERROR;
    }
    store_attr->data = sba_encodedlocalkeyid.pop();
    store_bag->scanStdAttrs();
    if (store_bag->bagType() == StoreBag::BAG_TYPE::KEY) {
        SmartBA sba_bagattrvalue;
        if ((Util::decodeOctetString(store_bag->localKeyId(), &sba_bagattrvalue) != RET_OK) ||
            !store_bag->setKeyId(sba_bagattrvalue.get())
        ) {
            delete store_bag;
            return RET_CM_GENERAL_ERROR;
        }
    }

    const FileStorageParam& storage_param = storage.storageParam();
    store_bag->setPbes2Param(storage_param.bagKdf, storage_param.bagCipher);
    int ret = store_bag->encodeBag(storage.password(), storage_param.iterations);
    if (ret != RET_OK) {
        delete store_bag;
        return ret;
    }

    storage.addBag(store_bag);
    storage.selectKey(store_bag);
    *key = (const CM_KEY_API*)&ss_ctx->keyApi;

    ret = storage.store();
    return ret;
}   //  store_private_key

//  The pairwise consistency test of a generated key pair, before it is stored (FIPS 140-3 IG 10.3.A, Additional
//  Comment 1; ISO/IEC 19790:2012, 7.10.3.3). A signature key signs and its public key verifies the signature; a key
//  of X25519 or X448 and another key pair come to one shared secret from both sides; a key of a KEM decapsulates
//  the secret that its public key encapsulated; for SLH-DSA the private and the public keys have the same PK.seed
static int pairwise_consistency_test (
        const ByteArray* baPrivkey
)
{
    static const uint8_t MESSAGE[] = "UAPKI: the pairwise consistency test";
    int ret = RET_OK;
    char* s_algo = nullptr;
    char* s_param = nullptr;
    const char* s_signalgo = nullptr;
    JSON_Value* jv_signalgos = json_value_init_array();
    SmartBA sba_algoid, sba_message, sba_pubkey, sba_spki, sba_first, sba_second;

    DO(private_key_get_info(baPrivkey, &s_algo, &s_param));
    DO(private_key_get_spki(baPrivkey, &sba_spki));
    if (!jv_signalgos || !sba_message.set(ba_alloc_from_uint8(MESSAGE, sizeof(MESSAGE)))) {
        SET_ERROR(RET_CM_GENERAL_ERROR);
    }
    DO(CmPkcs12::signAlgoByMechanismId(s_algo, json_value_get_array(jv_signalgos), s_param));
    s_signalgo = json_array_get_string(json_value_get_array(jv_signalgos), 0);

    if (slhdsa_params_from_oid(s_algo) != 0) {
        //  FIPS 205, algorithm 18: the private key is (SK.seed, SK.prf, PK.seed, PK.root), the public key is (PK.seed, PK.root)
        DO(spki_get_pubkey(sba_spki.get(), &sba_pubkey));
        const size_t n = sba_pubkey.size() / 2;
        PrivateKeyInfo_t* privkey = (PrivateKeyInfo_t*)asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), baPrivkey);
        const bool is_same = privkey && (n > 0) && ((size_t)privkey->privateKey.size == 4 * n)
            && (memcmp(privkey->privateKey.buf + 2 * n, sba_pubkey.buf(), n) == 0);
        //  The decoded copy holds the private key: it is wiped before it is freed
        if (privkey && privkey->privateKey.buf) {
            volatile uint8_t* wipe = privkey->privateKey.buf;
            for (int i = 0; i < privkey->privateKey.size; i++) wipe[i] = 0;
        }
        asn_free(get_PrivateKeyInfo_desc(), privkey);
        if (!is_same) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
    }
    else if (s_signalgo && signature_signs_message(s_signalgo)) {
        DO(private_key_sign_data(baPrivkey, s_signalgo, sba_message.get(), &sba_first));
        DO(Verify::verifySignature(s_signalgo, sba_message.get(), false, sba_spki.get(), sba_first.get()));
    }
    else if (s_signalgo) {
        DO(::hash(hash_from_oid(s_signalgo), sba_message.get(), &sba_second));
        DO(private_key_sign_single(baPrivkey, s_signalgo, nullptr, sba_second.get(), &sba_first));
        DO(Verify::verifySignature(s_signalgo, sba_second.get(), true, sba_spki.get(), sba_first.get()));
    }
    else {
        if (oid_is_equal(OID_X25519, s_algo) || oid_is_equal(OID_X448, s_algo)) {
            SmartBA sba_otherkey, sba_otherspki;
            ret = private_key_generate(s_algo, nullptr, &sba_otherkey);
            if (ret == RET_OK) ret = private_key_get_spki(sba_otherkey.get(), &sba_otherspki);
            if (ret == RET_OK) ret = private_key_ecdh(false, baPrivkey, sba_otherspki.get(), &sba_first);
            if (ret == RET_OK) ret = private_key_ecdh(false, sba_otherkey.get(), sba_spki.get(), &sba_second);
            ba_free_private(sba_otherkey.pop());
        }
        else {
            SmartBA sba_kemct;
            SubjectPublicKeyInfo_t* spki = (SubjectPublicKeyInfo_t*)asn_decode_ba_with_alloc(get_SubjectPublicKeyInfo_desc(), sba_spki.get());
            ret = (spki) ? asn_encode_ba(get_AlgorithmIdentifier_desc(), &spki->algorithm, &sba_algoid) : RET_CM_GENERAL_ERROR;
            asn_free(get_SubjectPublicKeyInfo_desc(), spki);
            if (ret == RET_OK) ret = spki_encapsulate(sba_spki.get(), &sba_kemct, &sba_first);
            if (ret == RET_OK) ret = private_key_decapsulate(baPrivkey, sba_algoid.get(), sba_kemct.get(), &sba_second);
        }
        const bool is_same = (ret == RET_OK) && !sba_first.empty() && (ba_cmp(sba_first.get(), sba_second.get()) == 0);
        ba_free_private(sba_first.pop());
        ba_free_private(sba_second.pop());
        if (ret != RET_OK) {
            SET_ERROR(ret);
        }
        if (!is_same) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
    }

cleanup:
    ::free(s_algo);
    ::free(s_param);
    json_value_free(jv_signalgos);
    return (ret == RET_VERIFY_FAILED) ? RET_CM_INVALID_KEY : ret;
}   //  pairwise_consistency_test

static CM_ERROR cm_session_create_key (
        CM_SESSION_API* session,
        const CM_JSON_PCHAR keyParam,
        const CM_KEY_API** key
)
{
    DEBUG_OUTPUT("cm_session_create_key()");
    if (!session) return RET_CM_NO_SESSION;
    if (!keyParam || !key) return RET_CM_INVALID_PARAMETER;

    *key = nullptr;
    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;
    if (storage.isReadOnly()) return RET_CM_READONLY_SESSION;

    ParsonHelper json;
    if (!json.parse((const char*)keyParam)) return RET_CM_INVALID_JSON;

    const char* algo = json.getString("mechanismId");
    if (!algo || (strlen(algo) == 0)) return RET_CM_INVALID_PARAMETER;

    SmartBA sba_encodedfriendlyname;
    const char* param = json.getString("label");
    if (param && (strlen(param) > 0)) {
        if (Util::encodeBmpString(param, &sba_encodedfriendlyname) != RET_OK) return RET_CM_INVALID_PARAMETER;
    }

    SmartBA sba_privkey;
    param = json.getString("parameterId");
    const char* gen_keyalgo = (!oid_is_parent(OID_DSTU4145_WITH_DSTU7564, algo)) ? algo : OID_DSTU4145_PARAM_PB_LE;
    int ret = private_key_generate(gen_keyalgo, param, &sba_privkey);
    if (ret != RET_OK) return ret;

    ret = pairwise_consistency_test(sba_privkey.get());
    if (ret != RET_OK) return ret;

    return store_private_key(ss_ctx, algo, sba_privkey, sba_encodedfriendlyname, key);
}   //  cm_session_create_key

//  Imports a key that the method EXPORT_KEY gave out: PKCS #8 PrivateKeyInfo, not encrypted (the password is not
//  used). The key becomes a bag of the storage like a generated one and is selected
static CM_ERROR cm_session_import_key (
        CM_SESSION_API* session,
        const CM_BYTEARRAY* baP8container,
        const CM_UTF8_CHAR* password,
        const CM_JSON_PCHAR keyParam,
        const CM_KEY_API** key
)
{
    DEBUG_OUTPUT("cm_session_import_key()");
    (void)password;
    if (!session) return RET_CM_NO_SESSION;
    if (!baP8container || !key) return RET_CM_INVALID_PARAMETER;

    *key = nullptr;
    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;
    if (storage.isReadOnly()) return RET_CM_READONLY_SESSION;

    SmartBA sba_encodedfriendlyname;
    if (keyParam) {
        ParsonHelper json;
        if (!json.parse((const char*)keyParam)) return RET_CM_INVALID_JSON;
        const char* label = json.getString("label");
        if (label && (strlen(label) > 0)) {
            if (Util::encodeBmpString(label, &sba_encodedfriendlyname) != RET_OK) return RET_CM_INVALID_PARAMETER;
        }
    }

    //  The key has to be one the storage works with: its algorithm and parameters are read, its public key is made
    char* s_algo = nullptr;
    char* s_param = nullptr;
    SmartBA sba_spki;
    int ret = private_key_get_info((const ByteArray*)baP8container, &s_algo, &s_param);
    if (ret == RET_OK) {
        ret = private_key_get_spki((const ByteArray*)baP8container, &sba_spki);
    }
    const string s_keyalgo = s_algo ? string(s_algo) : string();
    ::free(s_algo);
    ::free(s_param);
    if (ret != RET_OK) return ret;

    SmartBA sba_privkey;
    if (!sba_privkey.set(ba_copy_with_alloc((const ByteArray*)baP8container, 0, 0))) return RET_CM_GENERAL_ERROR;

    return store_private_key(ss_ctx, s_keyalgo.c_str(), sba_privkey, sba_encodedfriendlyname, key);
}   //  cm_session_import_key

static CM_ERROR cm_session_delete_key (
        CM_SESSION_API* session,
        const CM_BYTEARRAY* baKeyId,
        const bool deleteRelatedObjects
)
{
    DEBUG_OUTPUT("cm_session_delete_key()");
    if (!session) return RET_CM_NO_SESSION;
    if (!baKeyId) return RET_CM_INVALID_PARAMETER;

    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;
    if (storage.isReadOnly()) return RET_CM_READONLY_SESSION;

    StoreBag* bag_to_del = nullptr;
    vector<StoreBag*> list_keys = storage.listBags(StoreBag::BAG_TYPE::KEY);
    DEBUG_OUTPUT(std::string("cm_session_delete_key(), count keys: ") + std::to_string(list_keys.size()));

    for (size_t i = 0; i < list_keys.size(); i++) {
        if (list_keys[i]->equalKeyId((ByteArray*)baKeyId)) {
            bag_to_del = list_keys[i];
            break;
        }
    }

    if (!bag_to_del) return RET_CM_KEY_NOT_FOUND;

    if (storage.selectedKey() == bag_to_del) {
        storage.selectKey(nullptr);
    }
    storage.deleteBag(bag_to_del);

    if (deleteRelatedObjects) {
        vector<StoreBag*> list_certs = storage.listBags(StoreBag::BAG_TYPE::CERT);
        DEBUG_OUTPUT(std::string("cm_session_delete_key(), count certs: ") + std::to_string(list_certs.size()));

        for (size_t i = 0; i < list_certs.size(); i++) {
            if (StoreBag::certContainKeyId(list_certs[i]->bagValue(), (ByteArray*)baKeyId)) {
                storage.deleteBag(list_certs[i]);
            }
        }
    }

    const int ret = storage.store();
    return ret;
}   //  cm_session_delete_key

static CM_ERROR cm_session_get_selected_key (
        CM_SESSION_API* session,
        const CM_KEY_API** key
)
{
    DEBUG_OUTPUT("cm_session_get_selected_key()");
    if (!session) return RET_CM_NO_SESSION;
    if (!key) return RET_CM_INVALID_PARAMETER;

    *key = nullptr;
    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;
    if (!storage.selectedKey()) return RET_CM_KEY_NOT_SELECTED;

    *key = (const CM_KEY_API*)&ss_ctx->keyApi;
    return RET_OK;
}   //  cm_session_get_selected_key

static CM_ERROR cm_session_get_certificates (
        CM_SESSION_API* session,
        uint32_t* count,
        CM_BYTEARRAY*** abaCertificates
)
{
    DEBUG_OUTPUT("cm_session_get_certificates()");
    if (!session) return RET_CM_NO_SESSION;
    if (!count || !abaCertificates) return RET_CM_INVALID_PARAMETER;

    *count = 0;
    *abaCertificates = nullptr;
    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;

    vector<StoreBag*> list_certs = storage.listBags(StoreBag::BAG_TYPE::CERT);
    DEBUG_OUTPUT(std::string("cm_session_get_certificates(), count certs: ") + std::to_string(list_certs.size()));

    ByteArray** aba_certs = (ByteArray**)calloc(list_certs.size(), sizeof(ByteArray*));
    if (!aba_certs) return RET_CM_GENERAL_ERROR;

    for (size_t i = 0; i < list_certs.size(); i++) {
        aba_certs[i] = ba_copy_with_alloc(list_certs[i]->bagValue(), 0, 0);
        if (!aba_certs[i]) {
            for (size_t j = 0; j < i; j++) {
                ba_free(aba_certs[j]);
                aba_certs[j] = nullptr;
            }
            free(aba_certs);
            return RET_CM_GENERAL_ERROR;
        }
    }
    *abaCertificates = (CM_BYTEARRAY**)aba_certs;
    *count = (uint32_t)list_certs.size();
    return RET_OK;
}   //  cm_session_get_certificates

static CM_ERROR cm_session_add_certificate (
        CM_SESSION_API* session,
        const CM_BYTEARRAY* baCertEncoded
)
{
    DEBUG_OUTPUT("cm_session_add_certificate()");
    if (!session) return RET_CM_NO_SESSION;
    if (!baCertEncoded) return RET_CM_INVALID_PARAMETER;

    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;
    if (storage.isReadOnly()) return RET_CM_READONLY_SESSION;

    //  Check struct cert - calculate keyId
    SmartBA sba_keyid;
    int ret = keyid_by_cert((ByteArray*)baCertEncoded, &sba_keyid);
    if (ret != RET_OK) return RET_CM_INVALID_CERTIFICATE;

    vector<StoreBag*> list_certs = storage.listBags(StoreBag::BAG_TYPE::CERT);
    DEBUG_OUTPUT(std::string("cm_session_add_certificate(), count certs: ") + std::to_string(list_certs.size()));

    //  The certificate itself is already in the storage: nothing to write. Another certificate of the same key
    //  (a renewed one, of another CA) is written next to the one that is there
    for (size_t i = 0; i < list_certs.size(); i++) {
        if (ba_cmp(list_certs[i]->bagValue(), (const ByteArray*)baCertEncoded) == 0) {
            return RET_OK;
        }
    }

    //  Make copy for store
    SmartBA sba_cert;
    if (!sba_cert.set(ba_copy_with_alloc((const ByteArray*)baCertEncoded, 0, 0))) {
        return RET_CM_GENERAL_ERROR;
    }

    StoreBag* store_bag = new StoreBag();
    if (!store_bag) return RET_CM_GENERAL_ERROR;

    store_bag->setBagId(OID_PKCS12_CERT_BAG);
    store_bag->setData(StoreBag::BAG_TYPE::CERT, sba_cert.pop());

    ret = store_bag->encodeBag();
    if (ret != RET_OK) {
        delete store_bag;
        return ret;
    }

    storage.addBag(store_bag);

    ret = storage.store();
    return ret;
}   //  cm_session_add_certificate

//  The certificate is found by its identifier - SHA-256 of the DER encoding: one certificate, not every
//  certificate of the key
static CM_ERROR cm_session_delete_certificate (
        CM_SESSION_API* session,
        const CM_BYTEARRAY* baCertId
)
{
    DEBUG_OUTPUT("cm_session_delete_certificate()");
    if (!session) return RET_CM_NO_SESSION;
    if (!baCertId) return RET_CM_INVALID_PARAMETER;

    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;
    if (storage.isReadOnly()) return RET_CM_READONLY_SESSION;

    bool flag_found = false;
    vector<StoreBag*> list_certs = storage.listBags(StoreBag::BAG_TYPE::CERT);
    DEBUG_OUTPUT(std::string("cm_session_delete_certificate(), count certs: ") + std::to_string(list_certs.size()));

    for (size_t i = 0; i < list_certs.size(); i++) {
        SmartBA sba_certid;
        const int ret_hash = ::hash(HASH_ALG_SHA256, list_certs[i]->bagValue(), &sba_certid);
        if (ret_hash != RET_OK) return ret_hash;
        if (ba_cmp(sba_certid.get(), (const ByteArray*)baCertId) == 0) {
            storage.deleteBag(list_certs[i]);
            flag_found = true;
        }
    }
    if (!flag_found) return RET_CM_CERTIFICATE_NOT_FOUND;

    const int ret = storage.store();
    return ret;
}   //  cm_session_delete_certificate

static CM_ERROR cm_session_change_password (
        CM_SESSION_API* session,
        const CM_UTF8_CHAR* newPassword
)
{
    DEBUG_OUTPUT("cm_session_change_password()");
    if (!session) return RET_CM_NO_SESSION;
    if (!newPassword || (strlen((const char*) newPassword) == 0)) return RET_CM_INVALID_PARAMETER;

    SessionPkcs12Context* ss_ctx = (SessionPkcs12Context*)session->ctx;
    if (!ss_ctx) return RET_CM_NO_SESSION;

    FileStorage& storage = ss_ctx->fileStorage;
    if (!storage.isOpen()) return RET_CM_NOT_AUTHORIZED;
    if (storage.isReadOnly()) return RET_CM_READONLY_SESSION;

    const int ret = storage.changePassword((const char*) newPassword);
    return ret;
}   //  cm_session_change_password

//  The random number generator of the processor. Not every processor has one
static CM_ERROR cm_session_random_bytes (
        CM_SESSION_API* session,
        CM_BYTEARRAY* baBuffer
)
{
    DEBUG_OUTPUT("cm_session_random_bytes()");
    if (!session) return RET_CM_NO_SESSION;
    if (!baBuffer) return RET_CM_INVALID_PARAMETER;

    return (entropy_cpu((ByteArray*)baBuffer) == RET_OK) ? RET_OK : RET_CM_UNSUPPORTED_API;
}   //  cm_session_random_bytes


void CmPkcs12::assignSessionFunc (
        CM_SESSION_API& session
)
{
    session.version             = CmPkcs12::CM_SESSION_API_V1;
    session.info                = cm_session_info;
    session.mechanismParameters = cm_session_mechanism_parameters;
    session.login               = cm_session_login;
    session.logout              = cm_session_logout;
    session.listKeys            = cm_session_list_keys;
    session.selectKey           = cm_session_select_key;
    session.createKey           = cm_session_create_key;
    session.importKey           = cm_session_import_key;
    session.deleteKey           = cm_session_delete_key;
    session.getSelectedKey      = cm_session_get_selected_key;
    session.getCertificates     = cm_session_get_certificates;
    session.addCertificate      = cm_session_add_certificate;
    session.deleteCertificate   = cm_session_delete_certificate;
    session.changePassword      = cm_session_change_password;
    session.randomBytes         = cm_session_random_bytes;
}   //  CmPkcs12::assignSessionFunc
