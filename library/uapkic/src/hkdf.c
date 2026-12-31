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

#define FILE_MARKER "uapkic/hkdf.c"

#include <string.h>
#include "hkdf.h"
#include "hmac.h"
#include "self-test-internal.h"
#include "macros-internal.h"


static int hmac_once (const HashAlg hashAlgo, const ByteArray* key, const ByteArray* d1, const ByteArray* d2,
        const ByteArray* d3, ByteArray** mac)
{
    int ret = RET_OK;
    HmacCtx* ctx = NULL;

    CHECK_NOT_NULL(ctx = hmac_alloc(hashAlgo));
    DO(hmac_init(ctx, key));
    if (d1) DO(hmac_update(ctx, d1));
    if (d2) DO(hmac_update(ctx, d2));
    if (d3) DO(hmac_update(ctx, d3));
    DO(hmac_final(ctx, mac));

cleanup:
    hmac_free(ctx);
    return ret;
}

int hkdf_extract (const HashAlg hashAlgo, const ByteArray* baSalt, const ByteArray* baIkm, ByteArray** baPrk)
{
    int ret = RET_OK;
    const size_t hash_size = hash_get_size(hashAlgo);
    ByteArray* ba_zeros = NULL;

    if (self_test_require(SELF_TEST_ID_HKDF) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    if (hash_size == 0) {
        SET_ERROR(RET_UNSUPPORTED);
    }

    CHECK_NOT_NULL(ba_zeros = ba_alloc_by_len(hash_size));
    DO(ba_set(ba_zeros, 0x00));
    DO(hmac_once(hashAlgo, (ba_get_len(baSalt) > 0) ? baSalt : ba_zeros, baIkm, NULL, NULL, baPrk));

cleanup:
    ba_free(ba_zeros);
    return ret;
}

int hkdf_expand (const HashAlg hashAlgo, const ByteArray* baPrk, const ByteArray* baInfo, const size_t len, ByteArray** baOkm)
{
    int ret = RET_OK;
    const size_t hash_size = hash_get_size(hashAlgo);
    ByteArray* ba_t = NULL;
    ByteArray* ba_next = NULL;
    ByteArray* ba_counter = NULL;
    ByteArray* ba_okm = NULL;
    size_t offset = 0;
    uint8_t counter = 0;

    if (self_test_require(SELF_TEST_ID_HKDF) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    if ((hash_size == 0) || (len > 255 * hash_size)) {
        SET_ERROR(RET_UNSUPPORTED);
    }

    //  T(i) = HMAC(PRK, T(i-1) || info || i)
    CHECK_NOT_NULL(ba_okm = ba_alloc_by_len(len));
    while (offset < len) {
        const size_t n = (len - offset < hash_size) ? (len - offset) : hash_size;
        counter++;
        CHECK_NOT_NULL(ba_counter = ba_alloc_from_uint8(&counter, 1));
        DO(hmac_once(hashAlgo, baPrk, ba_t, baInfo, ba_counter, &ba_next));
        memcpy(ba_get_buf(ba_okm) + offset, ba_get_buf_const(ba_next), n);
        offset += n;
        ba_free_private(ba_t);
        ba_t = ba_next;
        ba_next = NULL;
        ba_free(ba_counter);
        ba_counter = NULL;
    }

    *baOkm = ba_okm;
    ba_okm = NULL;

cleanup:
    ba_free_private(ba_t);
    ba_free_private(ba_next);
    ba_free(ba_counter);
    ba_free_private(ba_okm);
    return ret;
}

int hkdf_derive (const HashAlg hashAlgo, const ByteArray* baSalt, const ByteArray* baIkm, const ByteArray* baInfo,
        const size_t len, ByteArray** baOkm)
{
    int ret = RET_OK;
    ByteArray* ba_prk = NULL;

    DO(hkdf_extract(hashAlgo, baSalt, baIkm, &ba_prk));
    DO(hkdf_expand(hashAlgo, ba_prk, baInfo, len, baOkm));

cleanup:
    ba_free_private(ba_prk);
    return ret;
}

#include "self-test/hkdf.inc"
