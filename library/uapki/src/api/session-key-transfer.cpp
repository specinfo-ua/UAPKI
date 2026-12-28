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

#include "api-json-internal.h"
#include "parson-helper.h"
#include "oids.h"
#include "oid-utils.h"
#include "pkcs5.h"
#include "private-key.h"
#include "uapki-ns.h"


using namespace std;


//  The ciphers a key is exported with. The key wrap modes are the ones meant for a key: they check its integrity
//  and need no initialization vector; CBC is kept for other software that reads PKCS #8. GOST 28147 and 3DES
//  protect nothing new: a key under them is only read (IMPORT_KEY)
static const char* EXPORT_CIPHERS[] = {
    OID_DSTU7624_128_KW, OID_DSTU7624_256_KW, OID_DSTU7624_512_KW,
    OID_AES128_WRAP_PAD, OID_AES192_WRAP_PAD, OID_AES256_WRAP_PAD,
    OID_AES128_WRAP, OID_AES192_WRAP, OID_AES256_WRAP,
    OID_DSTU7624_256_CBC, OID_AES128_CBC_PAD, OID_AES192_CBC_PAD, OID_AES256_CBC_PAD,
    nullptr
};
static const char* EXPORT_KDFS[] = {
    OID_DSTU7564_256_MAC, OID_DSTU7564_384_MAC, OID_DSTU7564_512_MAC,
    OID_HMAC_SHA256, OID_HMAC_SHA384, OID_HMAC_SHA512,
    OID_HMAC_SHA3_256, OID_HMAC_SHA3_384, OID_HMAC_SHA3_512,
    nullptr
};
static const uint32_t EXPORT_ITERATIONS_DEFAULT = 10000;
static const uint32_t EXPORT_ITERATIONS_MIN = 1000;

static const char* find_oid (
        const char** list,
        const char* oid
)
{
    for (size_t i = 0; list[i]; i++) {
        if (oid_is_equal(list[i], oid)) return list[i];
    }
    return nullptr;
}

//  EXPORT_KEY: the selected key as PKCS #8. Without "password" - PrivateKeyInfo, not encrypted: for a transfer
//  inside one application. With "password" - EncryptedPrivateKeyInfo (PBES2): "cipher" is a key wrap mode by
//  default (DSTU 7624 KW for a key of a national algorithm, AES-256 KWP for another one), "kdf" - the function
//  of PBKDF2, "iterations". Only a storage that gives its keys out has it (a file storage); a token answers
//  NOT_SUPPORTED. One session has one opened storage: the application carries the key to the other one
int uapki_session_key_export (UapkiNS::Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    int ret = RET_OK;
    ByteArray* ba_key = nullptr;
    ByteArray* ba_encrypted = nullptr;
    char* s_keyalgo = nullptr;
    char* s_keyparam = nullptr;
    const char* s_password = joParams ? json_object_get_string(joParams, "password") : nullptr;

    CmStorageProxy* storage = context.openedStorage();
    if (!storage) return RET_UAPKI_STORAGE_NOT_OPEN;

    DO(storage->keyExport(&ba_key));

    if (s_password && (strlen(s_password) > 0)) {
        const char* s_cipher = json_object_get_string(joParams, "cipher");
        const char* s_kdf = json_object_get_string(joParams, "kdf");
        const uint32_t iterations = ParsonHelper::jsonObjectGetUint32(joParams, "iterations", EXPORT_ITERATIONS_DEFAULT);

        DO(private_key_get_info(ba_key, &s_keyalgo, &s_keyparam));
        const bool is_national = oid_is_parent("1.2.804.2.1.1.1.1", s_keyalgo);
        const char* cipher = s_cipher ? find_oid(EXPORT_CIPHERS, s_cipher) : (is_national ? OID_DSTU7624_256_KW : OID_AES256_WRAP_PAD);
        const char* kdf = s_kdf ? find_oid(EXPORT_KDFS, s_kdf) : (is_national ? OID_DSTU7564_256_MAC : OID_HMAC_SHA256);
        if (!cipher || !kdf) {
            SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
        }
        if (iterations < EXPORT_ITERATIONS_MIN) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }

        DO(pkcs8_pbes2_encrypt(ba_key, s_password, iterations, kdf, cipher, &ba_encrypted));
        DO_JSON(json_object_set_base64(joResult, "bytes", ba_encrypted));
        DO_JSON(json_object_set_string(joResult, "cipher", cipher));
        DO_JSON(json_object_set_string(joResult, "kdf", kdf));
        DO_JSON(json_object_set_number(joResult, "iterations", (double)iterations));
    }
    else {
        DO_JSON(json_object_set_base64(joResult, "bytes", ba_key));
    }

cleanup:
    ba_free_private(ba_key);
    ba_free(ba_encrypted);
    ::free(s_keyalgo);
    ::free(s_keyparam);
    return ret;
}

//  IMPORT_KEY: writes a key to the opened storage from PKCS #8 ("bytes" - what EXPORT_KEY gives): PrivateKeyInfo
//  or, with "password", EncryptedPrivateKeyInfo - of any cipher the library reads, the old ones too; "label" and
//  "flags" as in CREATE_KEY. The imported key becomes the selected one
int uapki_session_key_import (UapkiNS::Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    if (!joParams) return RET_UAPKI_INVALID_PARAMETER;

    CmStorageProxy* storage = context.openedStorage();
    if (!storage) return RET_UAPKI_STORAGE_NOT_OPEN;

    int ret = RET_OK;
    ByteArray* ba_key = nullptr;
    ByteArray* ba_decrypted = nullptr;
    const char* s_password = json_object_get_string(joParams, "password");
    UapkiNS::SmartBA sba_keyid;
    string s_keyparam;
    ParsonHelper json;
    JSON_Object* jo_keyparam = json.create();

    if (!jo_keyparam) return RET_UAPKI_GENERAL_ERROR;
    if (!(ba_key = json_object_get_base64(joParams, "bytes"))) return RET_UAPKI_INVALID_PARAMETER;

    //  The key itself does not go into the parameters of the provider
    if (json_object_has_value_of_type(joParams, "label", JSONString)) {
        DO_JSON(json_object_set_string(jo_keyparam, "label", json_object_get_string(joParams, "label")));
    }
    if (json_object_has_value_of_type(joParams, "flags", JSONObject)) {
        DO_JSON(json_object_set_value(jo_keyparam, "flags", json_value_deep_copy(json_object_get_value(joParams, "flags"))));
    }
    if (!json.serialize(s_keyparam)) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }

    if (s_password && (strlen(s_password) > 0)) {
        DO(pkcs8_decrypt(ba_key, s_password, &ba_decrypted, nullptr, nullptr));
    }

    DO(storage->sessionImportKey(ba_decrypted ? ba_decrypted : ba_key, nullptr, s_keyparam));
    DO(storage->keyGetInfo(&sba_keyid));
    DO(uapki_session_select_new_key(context, sba_keyid.get()));
    DO(json_object_set_hex(joResult, "id", sba_keyid.get()));

cleanup:
    ba_free_private(ba_key);
    ba_free_private(ba_decrypted);
    return ret;
}
