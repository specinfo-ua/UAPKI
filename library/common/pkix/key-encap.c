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

#define FILE_MARKER "common/pkix/key-encap.c"

#include <stdlib.h>
#include <string.h>
#include "key-encap.h"
#include "cm-errors.h"
#include "hkdf.h"
#include "iso15946.h"
#include "key-trans.h"
#include "key-wrap.h"
#include "macros-internal.h"
#include "oids.h"
#include "oid-utils.h"


//  The header of a DER element with a length below 65536: the tag and the length; the size of the header
static size_t der_header (uint8_t* out, const uint8_t tag, const size_t len)
{
    size_t n = 0;

    out[n++] = tag;
    if (len >= 0x100) {
        out[n++] = 0x82;
        out[n++] = (uint8_t)(len >> 8);
    }
    else if (len >= 0x80) {
        out[n++] = 0x81;
    }
    out[n++] = (uint8_t)len;
    return n;
}

//  CMSORIforKEMOtherInfo ::= SEQUENCE { wrap KeyEncryptionAlgorithmIdentifier, kekLength INTEGER (1..65535),
//  ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL } (RFC 9629, 5)
static int encode_otherinfo (const ByteArray* baWrap, const size_t kekLength, const ByteArray* baUkm, ByteArray** baInfo)
{
    int ret = RET_OK;
    const size_t wrap_len = ba_get_len(baWrap);
    const size_t ukm_len = ba_get_len(baUkm);
    uint8_t kek_int[5], ukm_hdr[8], seq_hdr[4];
    size_t kek_n = 0, ukm_n = 0, seq_n, pos = 0;
    uint8_t* buf = NULL;

    if ((kekLength == 0) || (kekLength > 0xFFFF) || (wrap_len == 0) || (wrap_len > 0xFF) || (ukm_len > 0xFF00)) {
        SET_ERROR(RET_CM_INVALID_PARAMETER);
    }

    //  INTEGER: the leading zero keeps it positive
    kek_int[kek_n++] = 0x02;
    kek_int[kek_n++] = (kekLength >= 0x8000) ? 3 : (kekLength >= 0x80) ? 2 : 1;
    if (kekLength >= 0x8000) kek_int[kek_n++] = 0x00;
    if (kekLength >= 0x80) kek_int[kek_n++] = (uint8_t)(kekLength >> 8);
    kek_int[kek_n++] = (uint8_t)kekLength;

    if (baUkm) {
        uint8_t oct_hdr[4];
        const size_t oct_n = der_header(oct_hdr, 0x04, ukm_len);
        ukm_n = der_header(ukm_hdr, 0xA0, oct_n + ukm_len);
        memcpy(ukm_hdr + ukm_n, oct_hdr, oct_n);
        ukm_n += oct_n;
    }

    seq_n = der_header(seq_hdr, 0x30, wrap_len + kek_n + ukm_n + ukm_len);
    MALLOC_CHECKED(buf, seq_n + wrap_len + kek_n + ukm_n + ukm_len);
    memcpy(buf + pos, seq_hdr, seq_n);                      pos += seq_n;
    memcpy(buf + pos, ba_get_buf_const(baWrap), wrap_len);  pos += wrap_len;
    memcpy(buf + pos, kek_int, kek_n);                      pos += kek_n;
    if (baUkm) {
        memcpy(buf + pos, ukm_hdr, ukm_n);                  pos += ukm_n;
        memcpy(buf + pos, ba_get_buf_const(baUkm), ukm_len); pos += ukm_len;
    }
    CHECK_NOT_NULL(*baInfo = ba_alloc_from_uint8(buf, pos));

cleanup:
    free(buf);
    return ret;
}

//  KDF2 (ANSI X9.44; RFC 9690, B.1): T = T || Hash(Z || D || otherInfo), D is a 32-bit counter from 1
static int kdf2 (const HashAlg hashAlgo, const ByteArray* baZ, const ByteArray* baInfo, const size_t len, ByteArray** baKey)
{
    int ret = RET_OK;
    const size_t hash_size = hash_get_size(hashAlgo);
    HashCtx* ctx = NULL;
    ByteArray* ba_counter = NULL;
    ByteArray* ba_block = NULL;
    ByteArray* ba_key = NULL;
    size_t offset = 0;
    uint8_t counter[4] = { 0, 0, 0, 0 };

    if ((hash_size == 0) || (len > 255 * hash_size)) {
        SET_ERROR(RET_CM_UNSUPPORTED_KEY_DERIVATION_FUNC_ALG);
    }

    CHECK_NOT_NULL(ba_key = ba_alloc_by_len(len));
    while (offset < len) {
        const size_t n = (len - offset < hash_size) ? (len - offset) : hash_size;
        counter[3]++;
        CHECK_NOT_NULL(ba_counter = ba_alloc_from_uint8(counter, sizeof(counter)));
        CHECK_NOT_NULL(ctx = hash_alloc(hashAlgo));
        DO(hash_update(ctx, baZ));
        DO(hash_update(ctx, ba_counter));
        DO(hash_update(ctx, baInfo));
        DO(hash_final(ctx, &ba_block));
        memcpy(ba_get_buf(ba_key) + offset, ba_get_buf_const(ba_block), n);
        offset += n;
        ba_free(ba_counter);
        ba_counter = NULL;
        ba_free_private(ba_block);
        ba_block = NULL;
        hash_free(ctx);
        ctx = NULL;
    }

    *baKey = ba_key;
    ba_key = NULL;

cleanup:
    hash_free(ctx);
    ba_free(ba_counter);
    ba_free_private(ba_block);
    ba_free_private(ba_key);
    return ret;
}

int key_encap_kek (const char* oidKdf, const ByteArray* baKdfParams, const ByteArray* baWrap,
        const size_t kekLength, const ByteArray* baUkm, const ByteArray* baSecret, ByteArray** baKek)
{
    int ret = RET_OK;
    ByteArray* ba_info = NULL;
    ByteArray* ba_params = NULL;
    char* s_wrap = NULL;
    char* s_hash = NULL;

    CHECK_PARAM(oidKdf != NULL);
    CHECK_PARAM(baWrap != NULL);
    CHECK_PARAM(ba_get_len(baSecret) > 0);
    CHECK_PARAM(baKek != NULL);

    DO(key_trans_decode_algid(baWrap, &s_wrap, &ba_params));
    if (iso15946_kek_size(s_wrap) == 0) {
        SET_ERROR(RET_CM_UNSUPPORTED_CIPHER_ALG);
    }
    if (iso15946_kek_size(s_wrap) != kekLength) {
        SET_ERROR(RET_CM_INVALID_PARAMETER);
    }
    ba_free(ba_params);
    ba_params = NULL;

    DO(encode_otherinfo(baWrap, kekLength, baUkm, &ba_info));

    if (oid_is_equal(OID_HKDF_WITH_SHA256, oidKdf) && !baKdfParams) {
        DO(hkdf_derive(HASH_ALG_SHA256, NULL, baSecret, ba_info, kekLength, baKek));
    }
    else if (oid_is_equal(OID_HKDF_WITH_SHA384, oidKdf) && !baKdfParams) {
        DO(hkdf_derive(HASH_ALG_SHA384, NULL, baSecret, ba_info, kekLength, baKek));
    }
    else if (oid_is_equal(OID_HKDF_WITH_SHA512, oidKdf) && !baKdfParams) {
        DO(hkdf_derive(HASH_ALG_SHA512, NULL, baSecret, ba_info, kekLength, baKek));
    }
    else if (oid_is_equal(OID_KDF_KDF2, oidKdf) && baKdfParams) {
        DO(key_trans_decode_algid(baKdfParams, &s_hash, &ba_params));
        DO(kdf2(hash_from_oid(s_hash), baSecret, ba_info, kekLength, baKek));
    }
    else {
        SET_ERROR(RET_CM_UNSUPPORTED_KEY_DERIVATION_FUNC_ALG);
    }

cleanup:
    ba_free(ba_info);
    ba_free(ba_params);
    free(s_wrap);
    free(s_hash);
    return ret;
}

int key_encap_wrap (const char* oidWrap, const ByteArray* baKek, const ByteArray* baKey, ByteArray** baWrappedKey)
{
    if (!oidWrap || (ba_get_len(baKek) != iso15946_kek_size(oidWrap)) || !baKey || !baWrappedKey) return RET_CM_INVALID_PARAMETER;

    if (oid_is_equal(OID_DSTU7624_WRAP, oidWrap)) return key_wrap_dstu7624(baKek, baKey, baWrappedKey);
    return key_wrap_kw(oidWrap, true, baKek, baKey, baWrappedKey);
}

static int unwrap_by_kek (const char* oidWrap, const ByteArray* baKek, const ByteArray* baWrappedKey, ByteArray** baKey)
{
    if (!oidWrap || (ba_get_len(baKek) != iso15946_kek_size(oidWrap)) || !baWrappedKey || !baKey) return RET_CM_INVALID_PARAMETER;

    const int ret = oid_is_equal(OID_DSTU7624_WRAP, oidWrap) ? key_unwrap_dstu7624(baKek, baWrappedKey, baKey)
                                                             : key_wrap_kw(oidWrap, false, baKek, baWrappedKey, baKey);
    return (ret == RET_INVALID_MAC) ? RET_CM_INVALID_WRAPPED_KEY : ret;
}

int key_encap_unwrap (const ByteArray* baKdf, const ByteArray* baWrap, const size_t kekLength, const ByteArray* baUkm,
        const ByteArray* baSecret, const ByteArray* baWrappedKey, ByteArray** baKey)
{
    int ret = RET_OK;
    ByteArray* ba_kdfparams = NULL;
    ByteArray* ba_wrapparams = NULL;
    ByteArray* ba_kek = NULL;
    char* s_kdf = NULL;
    char* s_wrap = NULL;

    DO(key_trans_decode_algid(baKdf, &s_kdf, &ba_kdfparams));
    DO(key_trans_decode_algid(baWrap, &s_wrap, &ba_wrapparams));
    DO(key_encap_kek(s_kdf, ba_kdfparams, baWrap, kekLength, baUkm, baSecret, &ba_kek));
    DO(unwrap_by_kek(s_wrap, ba_kek, baWrappedKey, baKey));

cleanup:
    ba_free(ba_kdfparams);
    ba_free(ba_wrapparams);
    ba_free_private(ba_kek);
    free(s_kdf);
    free(s_wrap);
    return ret;
}
