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

#define FILE_MARKER "uapkic/x963kdf.c"

#include <string.h>
#include "x963kdf.h"
#include "self-test-internal.h"
#include "macros-internal.h"


int x963_kdf(HashAlg hash_alg, const ByteArray *z, const ByteArray *info, size_t len, ByteArray **key)
{
    int ret = RET_OK;
    const size_t hash_size = hash_get_size(hash_alg);
    HashCtx *ctx = NULL;
    ByteArray *counter_ba = NULL;
    ByteArray *block = NULL;
    ByteArray *out = NULL;
    size_t offset = 0;
    uint8_t counter[4] = { 0, 0, 0, 0 };

    if (self_test_require(SELF_TEST_ID_X963_KDF) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    CHECK_PARAM(z != NULL);
    CHECK_PARAM(key != NULL);
    CHECK_PARAM(hash_size != 0);
    /* Лічильник тут - один октет: до 255 геш-значень */
    CHECK_PARAM(len <= 255 * hash_size);

    CHECK_NOT_NULL(out = ba_alloc_by_len(len));
    while (offset < len) {
        const size_t n = (len - offset < hash_size) ? (len - offset) : hash_size;
        counter[3]++;
        CHECK_NOT_NULL(counter_ba = ba_alloc_from_uint8(counter, sizeof(counter)));
        CHECK_NOT_NULL(ctx = hash_alloc(hash_alg));
        DO(hash_update(ctx, z));
        DO(hash_update(ctx, counter_ba));
        if (info != NULL) {
            DO(hash_update(ctx, info));
        }
        DO(hash_final(ctx, &block));
        memcpy(out->buf + offset, block->buf, n);
        offset += n;
        ba_free(counter_ba);
        counter_ba = NULL;
        ba_free_private(block);
        block = NULL;
        hash_free(ctx);
        ctx = NULL;
    }

    *key = out;
    out = NULL;

cleanup:

    hash_free(ctx);
    ba_free(counter_ba);
    ba_free_private(block);
    ba_free_private(out);

    return ret;
}

#include "self-test/x963kdf.inc"
