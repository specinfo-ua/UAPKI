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

#ifndef CM_API_H
#define CM_API_H


#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>


#ifdef __cplusplus
extern "C" {
#endif


struct CM_SESSION_API_ST;
struct CM_KEY_API_ST;

typedef uint32_t CM_ERROR;
typedef uint8_t CM_UTF8_CHAR;
typedef CM_UTF8_CHAR* CM_JSON_PCHAR;
typedef uint32_t CM_KEY_FLAGS;

typedef enum CM_OPEN_MODE_ST {
    OPEN_MODE_RW        = 0,
    OPEN_MODE_RO        = 1,
    OPEN_MODE_CREATE    = 2
} CM_OPEN_MODE;

typedef struct CM_BYTEARRAY {
    uint8_t*    buf;
    size_t      len;
} CM_BYTEARRAY;

/*
 * Provider lifecycle contract.
 *
 * A provider library is loaded once per process, but the number of INDEPENDENT
 * consumers that initialize it is not controlled by the provider: several modules
 * in one process may each link UAPKI statically and each call provider_init().
 *
 * Therefore an implementation of cm_provider_init_f MUST:
 *   1) be idempotent for the SAME configuration - when the provider is already
 *      initialized with an identical providerParams text (NULL and "" are equal)
 *      it returns RET_OK and increments the reference count;
 *   2) reject a DIFFERENT configuration with RET_CM_ALREADY_INITIALIZED, leaving
 *      the instance and the reference count untouched. A provider configuration
 *      may select what the provider loads (e.g. the list of PKCS#11 modules in
 *      cm-pkcs11), so silently keeping the first one would hand a consumer
 *      something it did not ask for;
 *   3) keep a reference count of init/deinit calls.
 *
 * An implementation of cm_provider_deinit_f MUST release the provider only when the
 * reference count reaches zero, and return RET_OK while it is still above zero.
 * It returns RET_CM_NOT_INITIALIZED when the provider was never initialized.
 *
 * RET_CM_ALREADY_INITIALIZED therefore keeps a precise meaning: "already
 * initialized with a different configuration".
 */
typedef CM_ERROR (*cm_provider_info_f) (CM_JSON_PCHAR* providerInfo);
typedef CM_ERROR (*cm_provider_init_f) (CM_JSON_PCHAR providerParams);
typedef CM_ERROR (*cm_provider_deinit_f) (void);
typedef CM_ERROR (*cm_provider_list_storages_f) (CM_JSON_PCHAR* listUris);
typedef CM_ERROR (*cm_provider_storage_info_f) (const char* uri, CM_JSON_PCHAR* storageInfo);
// uri(Uniform Resource Identificator): filename, token, url-path
typedef CM_ERROR (*cm_provider_open_f) (const char* uri, const uint32_t mode, const CM_JSON_PCHAR params, struct CM_SESSION_API_ST** session);
typedef CM_ERROR (*cm_provider_close_f) (struct CM_SESSION_API_ST* session);
typedef CM_ERROR (*cm_provider_format_f) (const char* uri, const char* soPassword, const char* newUserPassword);
typedef void (*cm_block_free_f) (void* ptr);
typedef void (*cm_bytearray_free_f) (CM_BYTEARRAY* ba);

typedef struct {
    uint32_t                    version;
    void*                       reserved;
    void*                       hlib;
    cm_provider_info_f          info;
    cm_provider_init_f          init;
    cm_provider_deinit_f        deinit;
    cm_provider_list_storages_f list_storages;
    cm_provider_storage_info_f  storage_info;
    cm_provider_open_f          open;
    cm_provider_close_f         close;
    cm_provider_format_f        format;
    cm_block_free_f             block_free;
    cm_bytearray_free_f         bytearray_free;
} CM_PROVIDER_API;

/*
 * The version of the interface, in the field "version" of CM_PROVIDER_API and CM_KEY_API:
 *   2 - the provider is given by one function, CM_KEY_API has getState;
 *   3 - CM_KEY_API has signBuffers and kemUnwrapKey.
 * A table with a lower version (0 - a provider built before the versions) ends before the fields added later:
 * they are not read.
 */
#define CM_API_VERSION 3

/*
 * The entry of a provider: the only function a provider library exports. It returns the table of the provider,
 * filled and constant (hlib is not used). A provider built into the library uapki has the same function under
 * its own name. A library without this function is read by the names of its functions (provider_info, ...).
 */
typedef const CM_PROVIDER_API* (*cm_provider_api_f) (void);
#define CM_PROVIDER_API_ENTRY "cm_provider_api"

typedef CM_ERROR (*cm_session_info_f) (struct CM_SESSION_API_ST* session,
        CM_JSON_PCHAR* sessionInfo);
typedef CM_ERROR (*cm_session_mechanism_parameters_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* mechanismId, CM_JSON_PCHAR* parameterIds);
typedef CM_ERROR (*cm_session_login_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* password, const void* reserved);
typedef CM_ERROR (*cm_session_logout_f) (struct CM_SESSION_API_ST* session);
typedef CM_ERROR (*cm_session_list_keys_f) (struct CM_SESSION_API_ST* session,
        uint32_t* count, CM_BYTEARRAY*** baKeyIds, CM_JSON_PCHAR* keysInfo);
typedef CM_ERROR (*cm_session_create_key_f) (struct CM_SESSION_API_ST* session,
        const CM_JSON_PCHAR keyParam, const struct CM_KEY_API_ST** key);
typedef CM_ERROR (*cm_session_import_key_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baP8container, const CM_UTF8_CHAR* password, const CM_JSON_PCHAR keyParam, const struct CM_KEY_API_ST** key);
typedef CM_ERROR (*cm_session_delete_key_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baKeyId, const bool deleteRelatedObjects);
typedef CM_ERROR (*cm_session_select_key_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baKeyId, const struct CM_KEY_API_ST** key);
typedef CM_ERROR (*cm_session_get_selected_key_f) (struct CM_SESSION_API_ST* session,
        const struct CM_KEY_API_ST** key);
typedef CM_ERROR (*cm_session_get_certificates_f) (struct CM_SESSION_API_ST* session,
        uint32_t* count, CM_BYTEARRAY*** abaCertificates);
typedef CM_ERROR (*cm_session_add_certificate_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baCertEncoded);
//  baCertId - the identifier of the certificate: SHA-256 of its DER encoding. Exactly that certificate is
//  deleted; other certificates of the same key stay
typedef CM_ERROR (*cm_session_delete_certificate_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baCertId);
typedef CM_ERROR (*cm_session_change_password_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* newPassword);
typedef CM_ERROR (*cm_session_random_bytes_f) (struct CM_SESSION_API_ST* session,
        struct CM_BYTEARRAY* baBuffer);

typedef struct CM_SESSION_API_ST {
    uint32_t                            version;
    void*                               reserved;
    const void* const                   ctx;
    cm_session_info_f                   info;
    cm_session_mechanism_parameters_f   mechanismParameters;
    cm_session_login_f                  login;
    cm_session_logout_f                 logout;
    cm_session_list_keys_f              listKeys;
    cm_session_select_key_f             selectKey;
    cm_session_create_key_f             createKey;
    cm_session_import_key_f             importKey;
    cm_session_delete_key_f             deleteKey;
    cm_session_get_selected_key_f       getSelectedKey;
    cm_session_get_certificates_f       getCertificates;
    cm_session_add_certificate_f        addCertificate;
    cm_session_delete_certificate_f     deleteCertificate;
    cm_session_change_password_f        changePassword;
    cm_session_random_bytes_f           randomBytes;
} CM_SESSION_API;

typedef CM_ERROR (*cm_key_get_info_f) (struct CM_SESSION_API_ST* session,
        CM_JSON_PCHAR* keyInfo, CM_BYTEARRAY** baKeyId);
typedef CM_ERROR (*cm_key_get_publickey_f) (struct CM_SESSION_API_ST* session,
        CM_BYTEARRAY** baAlgorithmIdentifier, CM_BYTEARRAY** baPublicKey);
typedef CM_ERROR (*cm_key_init_key_usage_f) (struct CM_SESSION_API_ST* session,
        void* reserved);
typedef CM_ERROR (*cm_key_set_otp_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* otp);
typedef CM_ERROR (*cm_key_sign_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* signAlgo, const CM_BYTEARRAY* baSignAlgoParams,
        const uint32_t count, const CM_BYTEARRAY** abaHashes, CM_BYTEARRAY*** abaSignatures);
typedef CM_ERROR (*cm_key_sign_init_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* signAlgo, const CM_BYTEARRAY* baSignAlgoParams);
typedef CM_ERROR (*cm_key_sign_update_f) (struct CM_SESSION_API_ST* session, const CM_BYTEARRAY* baData);
typedef CM_ERROR (*cm_key_sign_final_f) (struct CM_SESSION_API_ST* session, CM_BYTEARRAY** baSignature);
typedef CM_ERROR (*cm_key_get_certificates_f) (struct CM_SESSION_API_ST* session,
        uint32_t* count, CM_BYTEARRAY*** abaCertificates);
typedef CM_ERROR (*cm_key_add_certificate_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baCertEncoded);
typedef CM_ERROR (*cm_key_get_csr_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* signAlgo, const CM_BYTEARRAY* baSignAlgoParams,
        const CM_BYTEARRAY* baSubject, const CM_BYTEARRAY* baAttributes, CM_BYTEARRAY** baCsrEncoded);
typedef CM_ERROR (*cm_key_dh_f) (struct CM_SESSION_API_ST* session,
        const uint32_t count, const CM_BYTEARRAY** abaSPKIs, CM_BYTEARRAY*** abaSecrets);
typedef CM_ERROR (*cm_key_dh_wrap_key_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* kdfOid, const CM_UTF8_CHAR* wrapAlgOid,
        const uint32_t count, const CM_BYTEARRAY** abaSPKIs, const CM_BYTEARRAY** abaSessionKeys,
        CM_BYTEARRAY*** abaSalts, CM_BYTEARRAY*** abaWrappedKeys);
typedef CM_ERROR (*cm_key_dh_unwrap_key_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* kdfOid, const CM_UTF8_CHAR* wrapAlgOid,
        const uint32_t count, const CM_BYTEARRAY** abaPubkeys, const CM_BYTEARRAY** abaSalts, const CM_BYTEARRAY** abaWrappedKeys,
        CM_BYTEARRAY*** abaSessionKeys);
//  Decryption of a key by an RSA key: baAlgorithmIdentifier - rsaEncryption or id-RSAES-OAEP with its parameters
typedef CM_ERROR (*cm_key_decrypt_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baAlgorithmIdentifier, const CM_BYTEARRAY* baSource, CM_BYTEARRAY** baDest);
typedef CM_ERROR (*cm_key_encrypt_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baAlgorithmIdentifier, const CM_BYTEARRAY* baSource, CM_BYTEARRAY** baDest);
typedef CM_ERROR (*cm_key_set_info_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* label);
typedef CM_ERROR (*cm_key_export_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* password, CM_BYTEARRAY** baP8container);
//  What the selected key needs right now to do its operation - for a key that is confirmed by the button of
//  the token. keyState is JSON: "presence" ("BUTTON", "BUTTON_EACH", "CONFIRM"; absent - nothing is needed),
//  "buttonPressed" (the button is being pressed), "ready" (the key will sign now)
typedef CM_ERROR (*cm_key_get_state_f) (struct CM_SESSION_API_ST* session,
        CM_JSON_PCHAR* keyState);
//  Signatures of buffers in memory with the selected key, in the same order: all of them, or an error and none.
//  type is one for all the buffers: data of any length, or their ready hashes. The provider decides what is done
//  with the data: they are hashed, or signed as they are. The ready hash for a key that signs the message itself
//  (ML-DSA, DSTU 9212 "Vershyna") is the message representative mu, the same as in sign. abaData are read in
//  place: the memory may be a file mapped for reading, it is not changed, freed or kept after the call
typedef enum CM_SIGN_TYPE_ST {
    SIGN_TYPE_DATA      = 1,
    SIGN_TYPE_HASH      = 2
} CM_SIGN_TYPE;
typedef CM_ERROR (*cm_key_sign_buffers_f) (struct CM_SESSION_API_ST* session,
        const CM_UTF8_CHAR* signAlgo, const CM_BYTEARRAY* baSignAlgoParams, const CM_SIGN_TYPE type,
        const uint32_t count, const CM_BYTEARRAY** abaData, CM_BYTEARRAY*** abaSignatures);
//  The content-encryption key of an envelope for a recipient with a key of a KEM (ML-KEM, DSTU 8961), from the
//  fields of its KEMRecipientInfo (RFC 9629, 3): the ciphertext of the KEM gives the shared secret, the KDF makes
//  the key-encryption key of kekLength bytes from it, this key unwraps baWrappedKey. baKem, baKdf and baWrap are
//  encoded AlgorithmIdentifier, baUkm may be NULL. The shared secret does not leave the provider. Whatever is
//  wrong with the ciphertext or the wrapped key, the answer is the same: RET_CM_INVALID_WRAPPED_KEY
typedef CM_ERROR (*cm_key_kem_unwrap_key_f) (struct CM_SESSION_API_ST* session,
        const CM_BYTEARRAY* baKem, const CM_BYTEARRAY* baKemCt, const CM_BYTEARRAY* baKdf, const CM_BYTEARRAY* baWrap,
        const uint32_t kekLength, const CM_BYTEARRAY* baUkm, const CM_BYTEARRAY* baWrappedKey, CM_BYTEARRAY** baSessionKey);


typedef struct CM_KEY_API_ST {
    uint32_t                    version;
    void*                       reserved;
    cm_key_get_info_f           getInfo;
    cm_key_get_publickey_f      getPublicKey;
    cm_key_init_key_usage_f     initKeyUsage;
    cm_key_set_otp_f            setOtp;
    cm_key_sign_f               sign;
    cm_key_sign_init_f          signInit;
    cm_key_sign_update_f        signUpdate;
    cm_key_sign_final_f         signFinal;
    cm_key_get_certificates_f   getCertificates;
    cm_key_add_certificate_f    addCertificate;
    cm_key_get_csr_f            getCsr;
    cm_key_dh_f                 dh;
    cm_key_dh_wrap_key_f        dhWrapKey;
    cm_key_dh_unwrap_key_f      dhUnwrapKey;
    cm_key_decrypt_f            decrypt;
    cm_key_encrypt_f            encrypt;
    cm_key_set_info_f           setInfo;
    cm_key_export_f             exportKey;
    cm_key_get_state_f          getState;
    cm_key_sign_buffers_f       signBuffers;
    cm_key_kem_unwrap_key_f     kemUnwrapKey;
} CM_KEY_API;


#ifdef __cplusplus
}
#endif

#endif
