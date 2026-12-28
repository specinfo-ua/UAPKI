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

#define FILE_MARKER "uapkic/ecdsa.c"

#include <string.h>
#include "ecdsa.h"
#include "self-test-internal.h"
#include "ec-internal.h"
#include "ec-mul-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"
#include "hash.h"

int ecdsa_generate_privkey(const EcCtx *ctx, ByteArray **d)
{
    return ec_generate_privkey(ctx, d);
}

int ecdsa_get_pubkey(const EcCtx* ctx, const ByteArray* d, ByteArray** qx, ByteArray** qy)
{
    if (self_test_require(SELF_TEST_ID_ECDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    return ec_calc_pubkey(ctx, d, qx, qy);
}

/* e = H mod n, від довгого гешу беруться старші біти за довжиною n (FIPS 186-5, 6.4.1, кроки 1, 2) */
static int ecdsa_hash_to_wa(const EcParamsCtx* params, const ByteArray* H, WordArray** out)
{
    const WordArray* n = params->n;
    const size_t n_bits = int_bit_len(n);
    size_t len = (n_bits + 7) / 8;
    WordArray* e = NULL;
    int ret = RET_OK;

    if (len > H->len) {
        len = H->len;
    }
    CHECK_NOT_NULL(e = wa_alloc_from_be(H->buf, len));
    DO(wa_change_len(e, n->len));
    if (8 * len > n_bits) {
        int_rshift(0, e, 8 * len - n_bits, e);
    }
    gfp_mod(params->gfn, e, e);

    *out = e;

cleanup:

    return ret;
}

/* Підпис з одноразовим числом k (FIPS 186-5, 6.4.1); -1, якщо потрібне інше k */
static int ecdsa_sign_internal(const EcCtx* ctx, const ByteArray* H, const WordArray* k, ByteArray** r, ByteArray** s)
{
    const EcParamsCtx* params = ctx->params;
    const GfpCtx* gfn = params->gfn;
    const size_t n_bytes = (int_bit_len(params->n) + 7) / 8;
    WordArray* e = NULL;
    WordArray* k_inv = NULL;
    WordArray* wr = NULL;
    WordArray* ws = NULL;
    ECPoint* C = NULL;
    int ret = RET_OK;

    DO(ecdsa_hash_to_wa(params, H, &e));
    CHECK_NOT_NULL(C = ec_point_alloc(ec_field_len(params)));
    CHECK_NOT_NULL(k_inv = wa_alloc(params->n->len));
    CHECK_NOT_NULL(wr = wa_alloc(params->n->len));
    CHECK_NOT_NULL(ws = wa_alloc(params->n->len));

    /* r = x(k * P) mod n */
    DO(ec_mul_base(params, k, C));
    gfp_mod(gfn, C->x, wr);

    /* s = (e + r * d) / k mod n */
    gfp_mod_inv(gfn, k, k_inv);
    gfp_mod_mul(gfn, wr, ctx->priv_key, ws);
    gfp_mod_add(gfn, ws, e, ws);
    gfp_mod_mul(gfn, ws, k_inv, ws);

    if (int_is_zero(wr) || int_is_zero(ws)) {
        ret = -1;
        goto cleanup;
    }

    CHECK_NOT_NULL(*r = wa_to_be(wr, n_bytes));
    CHECK_NOT_NULL(*s = wa_to_be(ws, n_bytes));

cleanup:

    wa_free(e);
    wa_free_private(k_inv);
    wa_free(wr);
    wa_free_private(ws);
    ec_point_free(C);

    return ret;
}

int ecdsa_sign(const EcCtx* ctx, const ByteArray* H, ByteArray** r, ByteArray** s)
{
    if (self_test_require(SELF_TEST_ID_ECDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    WordArray* k = NULL;
    const WordArray* q;
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(H != NULL);
    CHECK_PARAM(r != NULL);
    CHECK_PARAM(s != NULL);

    if (ctx->priv_key == NULL) {
        SET_ERROR(RET_INVALID_CTX_MODE);
    }

    q = ctx->params->n;

    CHECK_NOT_NULL(k = wa_alloc(q->len));

    do {
        /* Крок 2. Згенерувати випадкове число k (0 < k < q). */
        DO(int_rand(q, k));
        ret = ecdsa_sign_internal(ctx, H, k, r, s);
    } while (ret == -1);

cleanup:

    wa_free_private(k);

    return ret;
}

int ecdsa_verify(const EcCtx *ctx, const ByteArray *H, const ByteArray *r, const ByteArray *s)
{
    const EcParamsCtx *params;
    WordArray *e = NULL;
    WordArray *u = NULL;
    WordArray *v = NULL;
    WordArray *wr = NULL;
    WordArray *ws = NULL;
    ECPoint *C = NULL;
    int ret = RET_OK;

    if (self_test_require(SELF_TEST_ID_ECDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(H != NULL);
    CHECK_PARAM(r != NULL);
    CHECK_PARAM(s != NULL);

    if (ctx->pub_key == NULL) {
        SET_ERROR(RET_INVALID_CTX_MODE);
    }
    params = ctx->params;

    /* 0 < r < n та 0 < s < n, інакше підпис неправильний. Перевіряється число повної довжини:
       r + 2^k зі старшими бітами за межами порядку - не r. */
    CHECK_NOT_NULL(wr = wa_alloc_from_be(r->buf, r->len));
    CHECK_NOT_NULL(ws = wa_alloc_from_be(s->buf, s->len));
    if ((int_cmp(wr, params->n) >= 0) || (int_cmp(ws, params->n) >= 0) || int_is_zero(wr) || int_is_zero(ws)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    DO(wa_change_len(wr, params->n->len));
    DO(wa_change_len(ws, params->n->len));

    DO(ecdsa_hash_to_wa(params, H, &e));

    /* u = e / s, v = r / s (mod n) */
    CHECK_NOT_NULL(u = wa_alloc(params->n->len));
    CHECK_NOT_NULL(v = wa_alloc(params->n->len));
    gfp_mod_inv(params->gfn, ws, ws);
    gfp_mod_mul(params->gfn, e, ws, u);
    gfp_mod_mul(params->gfn, wr, ws, v);

    /* Підпис правильний, якщо x(u * P + v * Q) mod n = r */
    CHECK_NOT_NULL(C = ec_point_alloc(ec_field_len(params)));
    DO(ec_mul_verify(params, u, ctx->pub_key, v, C));
    if (int_is_zero(C->x) && int_is_zero(C->y)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    gfp_mod(params->gfn, C->x, u);
    if (!int_equals(u, wr)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

cleanup:

    wa_free(e);
    wa_free(u);
    wa_free(v);
    wa_free(wr);
    wa_free(ws);
    ec_point_free(C);

    return ret;
}

#include "self-test/ecdsa.inc"
