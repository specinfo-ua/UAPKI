/*
 * Copyright 2026 The UAPKI Project Authors.
 * Copyright 2016 PrivatBank IT <acsk@privatbank.ua>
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

#define FILE_MARKER "uapkic/hmac.c"

#include <string.h>

#include "hmac.h"
#include "self-test-internal.h"
#include "byte-array-internal.h"
#include "macros-internal.h"

#define HMAC_MAX_BLOCK_SIZE   144

/** Контекст вироблення геш-вектора. */

struct HmacCtx_st {
    ByteArray *k_ipad;
    ByteArray *k_opad;
    size_t block_len;
    HashCtx *hctx;
    bool has_key;
    bool started;           /* у hctx є дані, для яких hmac_final ще не викликано */
};

HmacCtx* hmac_alloc(HashAlg alg)
{
    if (self_test_require(SELF_TEST_ID_HMAC) != RET_OK) {
        return NULL;
    }

    int ret = RET_OK;
    HmacCtx *ctx = NULL;

    CALLOC_CHECKED(ctx, sizeof(HmacCtx));
    CHECK_NOT_NULL(ctx->hctx = hash_alloc(alg));
    ctx->block_len = hash_get_block_size(ctx->hctx);
    if (ctx->block_len == 0) {
        SET_ERROR(RET_UNSUPPORTED);     /* SHAKE: HMAC з ними не визначено */
    }
    CHECK_NOT_NULL(ctx->k_ipad = ba_alloc_by_len(ctx->block_len));
    CHECK_NOT_NULL(ctx->k_opad = ba_alloc_by_len(ctx->block_len));

cleanup:

    if (ret != RET_OK) {
        hmac_free(ctx);
        ctx = NULL;
    }
    return ctx;
}

/* Відкидає дані, для яких hmac_final не викликано. */
static int hmac_discard(HmacCtx *ctx)
{
    ByteArray *unused = NULL;
    int ret = RET_OK;

    if (ctx->started) {
        DO(hash_final(ctx->hctx, &unused));
        ctx->started = false;
    }

cleanup:

    ba_free_private(unused);

    return ret;
}

int hmac_init(HmacCtx *ctx, const ByteArray *key)
{
    ByteArray *key_tmp = NULL;
    size_t i;
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(key != NULL);

    DO(hmac_discard(ctx));

    if (key->len > ctx->block_len) {
        DO(hash_update(ctx->hctx, key));
        DO(hash_final(ctx->hctx, &key_tmp));
    } else {
        CHECK_NOT_NULL(key_tmp = ba_copy_with_alloc(key, 0, 0));
    }

    memset(ctx->k_ipad->buf, 0, ctx->block_len);
    memset(ctx->k_opad->buf, 0, ctx->block_len);

    DO(ba_to_uint8(key_tmp, ctx->k_ipad->buf, key_tmp->len));
    DO(ba_to_uint8(key_tmp, ctx->k_opad->buf, key_tmp->len));

    /*RFC const*/
    for (i = 0; i < ctx->block_len; i++) {
        ctx->k_ipad->buf[i] ^= 0x36;
        ctx->k_opad->buf[i] ^= 0x5c;
    }

    ctx->has_key = true;
    DO(hmac_reset(ctx));

cleanup:

    ba_free_private(key_tmp);

    return ret;
}

int hmac_update(HmacCtx *ctx, const ByteArray *data)
{
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(data != NULL);

    if (!ctx->started) {
        SET_ERROR(RET_CONTEXT_NOT_READY);
    }

    DO(hash_update(ctx->hctx, data));

cleanup:

    return ret;
}

int hmac_final(HmacCtx* ctx, ByteArray** hmac)
{
    ByteArray* upd_hmac = NULL;
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(hmac != NULL);

    if (!ctx->started) {
        SET_ERROR(RET_CONTEXT_NOT_READY);
    }

    DO(hash_final(ctx->hctx, &upd_hmac));
    DO(hash_update(ctx->hctx, ctx->k_opad));
    DO(hash_update(ctx->hctx, upd_hmac));
    DO(hash_final(ctx->hctx, hmac));
    ctx->started = false;

cleanup:

    ba_free_private(upd_hmac);

    return ret;
}

int hmac_reset(HmacCtx* ctx)
{
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);

    if (!ctx->has_key) {
        SET_ERROR(RET_CONTEXT_NOT_READY);
    }

    DO(hmac_discard(ctx));
    DO(hash_update(ctx->hctx, ctx->k_ipad));
    ctx->started = true;

cleanup:

    return ret;
}

void hmac_free(HmacCtx *ctx)
{
    if (ctx) {
        hash_free(ctx->hctx);
        ba_free_private(ctx->k_opad);
        ba_free_private(ctx->k_ipad);
        free(ctx);
    }
}

#include "self-test/hmac.inc"
