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

#define FILE_MARKER "common/pkix/iso15946.c"

#include "iso15946.h"
#include "aid.h"
#include "cm-errors.h"
#include "dstu4145-params.h"
#include "hkdf.h"
#include "macros-internal.h"
#include "oids.h"
#include "private-key.h"
#include "uapkif.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
    #define DEBUG_OUTCON(expression) expression
#endif


#define KEY_LENGTH 256


/**
* Перетворює 32-бітне ціле в масив байтів.
* Застосовується правило "молодший байт цілого розміщується за старшим індексом" (big-endian).
*
* @param src    ціле
* @param dst    масив байтів
*/
static void iso15946_int2be(int src, void *dst)
{
    int i;
    uint8_t *ptr = dst;
    for (i = 0; i < 4; i++) {
        ptr[i] = (src >> (24 - i * 8));
    }
}


int iso15946_encode_sharedinfo (
        const char* oid,
        const ByteArray* baEntityInfo,
        const int keySize,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    ByteArray* ba_suppPubInfo = NULL;
    SharedInfo_t* shared_info = NULL;
    NULL_t* null_params = NULL;

    CHECK_NOT_NULL(ba_suppPubInfo = ba_alloc_by_len(4));
    iso15946_int2be(keySize, (void*)ba_get_buf(ba_suppPubInfo));

    ASN_ALLOC(shared_info);

    DO(asn_set_oid_from_text(oid, &shared_info->keyInfo.algorithm));
    if (oid_is_equal(OID_GOST28147_WRAP, oid) || oid_is_equal(OID_DSTU7624_WRAP, oid)) {
        ASN_ALLOC(null_params);
        DO(asn_create_any(get_NULL_desc(), null_params, &shared_info->keyInfo.parameters));
    }

    if (baEntityInfo) {
        ASN_ALLOC(shared_info->entityUInfo);
        DO(asn_ba2OCTSTRING(baEntityInfo, shared_info->entityUInfo));
    }

    DO(asn_ba2OCTSTRING(ba_suppPubInfo, &shared_info->suppPubInfo));

    DO(asn_encode_ba(get_SharedInfo_desc(), shared_info, baEncoded));

cleanup:
    ba_free(ba_suppPubInfo);
    asn_free(get_SharedInfo_desc(), shared_info);
    asn_free(get_NULL_desc(), null_params);
    return ret;
}

static ByteArray *iso15946_get_not_zero(const ByteArray *zx)
{
    size_t len, i;
    const uint8_t *ptr = ba_get_buf_const(zx);

    if (ptr == NULL) {
        ERROR_ADD(RET_INVALID_PARAM);
        return NULL;
    }

    len = ba_get_len(zx);

    for (i = 0; i < len; i++) {
        if (ptr[i] != 0) {
            return ba_alloc_from_uint8(ptr + i, len - i);
        }
    }

    return NULL;
}

HashAlg iso15946_hash_from_oid_dhkdf (
        const char* oid,
        bool* withCofactor
)
{
    const struct { const char* oid; HashAlg hash; bool cofactor; } KDFS[] = {
        { OID_COFACTOR_DH_DSTU7564_KDF,             HASH_ALG_DSTU7564_256, true  },
        { OID_COFACTOR_DH_GOST34311_KDF,            HASH_ALG_GOST34311,    true  },
        { OID_STD_DH_DSTU7564_KDF,                  HASH_ALG_DSTU7564_256, false },
        { OID_STD_DH_GOST34311_KDF,                 HASH_ALG_GOST34311,    false },
        //  RFC 5753, 7.1.4
        { OID_DHSINGLEPASS_STD_DH_SHA1_KDF,         HASH_ALG_SHA1,         false },
        { OID_DHSINGLEPASS_STD_DH_SHA224_KDF,       HASH_ALG_SHA224,       false },
        { OID_DHSINGLEPASS_STD_DH_SHA256_KDF,       HASH_ALG_SHA256,       false },
        { OID_DHSINGLEPASS_STD_DH_SHA384_KDF,       HASH_ALG_SHA384,       false },
        { OID_DHSINGLEPASS_STD_DH_SHA512_KDF,       HASH_ALG_SHA512,       false },
        { OID_DHSINGLEPASS_COFACTOR_DH_SHA1_KDF,    HASH_ALG_SHA1,         true  },
        { OID_DHSINGLEPASS_COFACTOR_DH_SHA224_KDF,  HASH_ALG_SHA224,       true  },
        { OID_DHSINGLEPASS_COFACTOR_DH_SHA256_KDF,  HASH_ALG_SHA256,       true  },
        { OID_DHSINGLEPASS_COFACTOR_DH_SHA384_KDF,  HASH_ALG_SHA384,       true  },
        { OID_DHSINGLEPASS_COFACTOR_DH_SHA512_KDF,  HASH_ALG_SHA512,       true  },
        //  RFC 8418, 7
        { OID_DHSINGLEPASS_STD_DH_HKDF_SHA256,      HASH_ALG_SHA256,       false },
        { OID_DHSINGLEPASS_STD_DH_HKDF_SHA384,      HASH_ALG_SHA384,       false },
        { OID_DHSINGLEPASS_STD_DH_HKDF_SHA512,      HASH_ALG_SHA512,       false }
    };
    size_t i;

    if (oid) {
        for (i = 0; i < sizeof(KDFS) / sizeof(KDFS[0]); i++) {
            if (oid_is_equal(KDFS[i].oid, oid)) {
                if (withCofactor) {
                    *withCofactor = KDFS[i].cofactor;
                }
                return KDFS[i].hash;
            }
        }
    }
    return HASH_ALG_UNDEFINED;
}

bool iso15946_is_hkdf (
        const char* oidDhKdf
)
{
    return oid_is_equal(OID_DHSINGLEPASS_STD_DH_HKDF_SHA256, oidDhKdf)
        || oid_is_equal(OID_DHSINGLEPASS_STD_DH_HKDF_SHA384, oidDhKdf)
        || oid_is_equal(OID_DHSINGLEPASS_STD_DH_HKDF_SHA512, oidDhKdf);
}

size_t iso15946_kek_size (
        const char* oidWrapAlgo
)
{
    if (!oidWrapAlgo) return 0;
    if (oid_is_equal(OID_AES128_WRAP, oidWrapAlgo) || oid_is_equal(OID_AES128_WRAP_PAD, oidWrapAlgo)
        || oid_is_equal(OID_DSTU7624_128_KW, oidWrapAlgo)) return 16;
    if (oid_is_equal(OID_AES192_WRAP, oidWrapAlgo) || oid_is_equal(OID_AES192_WRAP_PAD, oidWrapAlgo)) return 24;
    if (oid_is_equal(OID_AES256_WRAP, oidWrapAlgo) || oid_is_equal(OID_AES256_WRAP_PAD, oidWrapAlgo)
        || oid_is_equal(OID_DSTU7624_256_KW, oidWrapAlgo)
        || oid_is_equal(OID_DSTU7624_WRAP, oidWrapAlgo) || oid_is_equal(OID_GOST28147_WRAP, oidWrapAlgo)) return 32;
    if (oid_is_equal(OID_DSTU7624_512_KW, oidWrapAlgo)) return 64;
    return 0;
}

//  ANSI X9.63 KDF (SEC 1, 3.6.1) over ECC-CMS-SharedInfo (RFC 5753, 7.2): K = Hash(Z || counter || SharedInfo) || ...
static int x963_kdf (
        const HashAlg hashAlgo,
        const char* oidWrapAlgo,
        const ByteArray* baEntityInfo,
        const ByteArray* baZx,
        ByteArray** baSecret
)
{
    int ret = RET_OK;
    HashCtx* ctx = NULL;
    ByteArray* ba_sharedinfo = NULL;
    ByteArray* ba_counter = NULL;
    ByteArray* ba_block = NULL;
    ByteArray* ba_secret = NULL;
    const size_t kek_size = iso15946_kek_size(oidWrapAlgo);
    const size_t hash_size = hash_get_size(hashAlgo);
    size_t offset = 0;
    uint8_t counter[4] = { 0, 0, 0, 0 };

    if ((kek_size == 0) || (hash_size == 0)) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    DO(iso15946_encode_sharedinfo(oidWrapAlgo, baEntityInfo, (int)(kek_size * 8), &ba_sharedinfo));
    CHECK_NOT_NULL(ba_secret = ba_alloc_by_len(kek_size));

    while (offset < kek_size) {
        const size_t len = (kek_size - offset < hash_size) ? (kek_size - offset) : hash_size;
        counter[3]++;
        CHECK_NOT_NULL(ba_counter = ba_alloc_from_uint8(counter, sizeof(counter)));
        CHECK_NOT_NULL(ctx = hash_alloc(hashAlgo));
        DO(hash_update(ctx, baZx));
        DO(hash_update(ctx, ba_counter));
        DO(hash_update(ctx, ba_sharedinfo));
        DO(hash_final(ctx, &ba_block));
        memcpy(ba_get_buf(ba_secret) + offset, ba_get_buf_const(ba_block), len);
        offset += len;
        ba_free(ba_counter);
        ba_counter = NULL;
        ba_free_private(ba_block);
        ba_block = NULL;
        hash_free(ctx);
        ctx = NULL;
    }

    *baSecret = ba_secret;
    ba_secret = NULL;

cleanup:
    hash_free(ctx);
    ba_free(ba_sharedinfo);
    ba_free(ba_counter);
    ba_free_private(ba_block);
    ba_free_private(ba_secret);
    return ret;
}

//  HKDF over ECC-CMS-SharedInfo (RFC 8418, 2.2): the ukm is the salt and entityUInfo
static int hkdf_kek (
        const HashAlg hashAlgo,
        const char* oidWrapAlgo,
        const ByteArray* baUkm,
        const ByteArray* baZx,
        ByteArray** baSecret
)
{
    int ret = RET_OK;
    ByteArray* ba_sharedinfo = NULL;
    const size_t kek_size = iso15946_kek_size(oidWrapAlgo);

    DO(iso15946_encode_sharedinfo(oidWrapAlgo, baUkm, (int)(kek_size * 8), &ba_sharedinfo));
    DO(hkdf_derive(hashAlgo, baUkm, baZx, ba_sharedinfo, kek_size, baSecret));

cleanup:
    ba_free(ba_sharedinfo);
    return ret;
}

int iso15946_generate_secretc (
        const char* oidDhKdf,
        const char* oidWrapAlgo,
        const ByteArray* baEntityInfo,
        const ByteArray* baZx,
        ByteArray** baSecret
)
{
    int ret = RET_OK;
    HashCtx* ctx = NULL;
    ByteArray* ba_sharedinfo = NULL;
    ByteArray* ba_hashdata = NULL;
    uint8_t COUNTER[4] = { 0, 0, 0, 1 };
    const HashAlg hashAlgo = iso15946_hash_from_oid_dhkdf(oidDhKdf, NULL);

    if (iso15946_is_hkdf(oidDhKdf)) {
        return hkdf_kek(hashAlgo, oidWrapAlgo, baEntityInfo, baZx, baSecret);
    }
    if ((hashAlgo != HASH_ALG_DSTU7564_256) && (hashAlgo != HASH_ALG_GOST34311)) {
        return x963_kdf(hashAlgo, oidWrapAlgo, baEntityInfo, baZx, baSecret);
    }

    //  The national KDF gives one hash value: a KEK of 256 bits
    if (iso15946_kek_size(oidWrapAlgo) * 8 != KEY_LENGTH) {
        SET_ERROR(RET_CM_UNSUPPORTED_CIPHER_ALG);
    }

    //DEBUG_OUTCON( printf("iso15946_generate_secretc(), baZx: ");ba_print(stdout, baZx); )
    //DEBUG_OUTCON( printf("iso15946_generate_secretc(), baEntityInfo: ");ba_print(stdout, baEntityInfo); )

    DO(iso15946_encode_sharedinfo(oidWrapAlgo, baEntityInfo, KEY_LENGTH, &ba_sharedinfo));
    DEBUG_OUTCON( printf("iso15946_generate_secretc(), ba_sharedinfo: ");ba_print(stdout, ba_sharedinfo); )

    CHECK_NOT_NULL(ctx = hash_alloc(hashAlgo));

    if (hashAlgo != HASH_ALG_GOST34311) {
        DO(hash_update(ctx, baZx));
    }
    else {
        CHECK_NOT_NULL(ba_hashdata = iso15946_get_not_zero(baZx));
        DO(hash_update(ctx, ba_hashdata));
        ba_free(ba_hashdata);
    }

    // Про затвердження Технічних специфікацій форматів криптографічних повідомлень. Захищені дані
    //
    // 5.6.3. KDF-функція у циклічній групі поля
    //   ...
    //   5) Алгоритм формування ключа КШК:
    //     ...
    //     б)  якщо довжина КМ дорівнює довжині КШК, то за КШК приймають КМ;
    //
    CHECK_NOT_NULL(ba_hashdata = ba_alloc_from_uint8(COUNTER, sizeof(COUNTER)));
    DEBUG_OUTCON( printf("iso15946_generate_secretc(), COUNTER: ");ba_print(stdout, ba_hashdata); )
    DO(hash_update(ctx, ba_hashdata));
    DO(hash_update(ctx, ba_sharedinfo));
    DO(hash_final(ctx, baSecret));
    DEBUG_OUTCON( printf("iso15946_generate_secretc(), ret baSecret: ");ba_print(stdout, *baSecret); )

cleanup:
    hash_free(ctx);
    ba_free(ba_hashdata);
    ba_free(ba_sharedinfo);
    return ret;
}
