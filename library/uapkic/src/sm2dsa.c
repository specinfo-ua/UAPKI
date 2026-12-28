/*
 * Copyright 2026 The UAPKI Project Authors.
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

#define FILE_MARKER "uapkic/sm2dsa.c"

#include <string.h>
#include "sm2dsa.h"
#include "self-test-internal.h"
#include "ec-internal.h"
#include "ec-mul-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"
#include "sm3.h"

int sm2dsa_get_pubkey(const EcCtx* ctx, const ByteArray* d, ByteArray** qx, ByteArray** qy)
{
    if (self_test_require(SELF_TEST_ID_SM2DSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    return ec_calc_pubkey(ctx, d, qx, qy);
}

/* e = H mod n */
static int sm2dsa_hash_to_wa(const EcParamsCtx* params, const ByteArray* H, WordArray** out)
{
    WordArray* h = NULL;
    WordArray* e = NULL;
    int ret = RET_OK;

    CHECK_NOT_NULL(h = wa_alloc_from_be(H->buf, H->len));
    CHECK_PARAM(h->len <= 2 * params->n->len);
    CHECK_NOT_NULL(e = wa_alloc(params->n->len));
    gfp_mod(params->gfn, h, e);

    *out = e;

cleanup:

    wa_free(h);

    return ret;
}

/* Підпис з одноразовим числом k; -1, якщо потрібне інше k */
static int sm2dsa_sign_internal(const EcCtx* ctx, const ByteArray* H, const WordArray* k, ByteArray** r, ByteArray** s)
{
    const EcParamsCtx* params = ctx->params;
    const GfpCtx* gfn = params->gfn;
    const size_t n_bytes = (int_bit_len(params->n) + 7) / 8;
    WordArray* e = NULL;
    WordArray* t = NULL;
    WordArray* wr = NULL;
    WordArray* ws = NULL;
    ECPoint* C = NULL;
    int ret = RET_OK;

    DO(sm2dsa_hash_to_wa(params, H, &e));
    CHECK_NOT_NULL(C = ec_point_alloc(ec_field_len(params)));
    CHECK_NOT_NULL(t = wa_alloc(params->n->len));
    CHECK_NOT_NULL(wr = wa_alloc(params->n->len));
    CHECK_NOT_NULL(ws = wa_alloc(params->n->len));

    /* A4, A5: r = (e + x(k * P)) mod n; r = 0 і r + k = n не підходять */
    DO(ec_mul_base(params, k, C));
    gfp_mod(gfn, C->x, wr);
    gfp_mod_add(gfn, wr, e, wr);
    gfp_mod_add(gfn, wr, k, t);
    if (int_is_zero(wr) || int_is_zero(t)) {
        ret = -1;
        goto cleanup;
    }

    /* A6: s = (k - r * d) / (1 + d) mod n; d = n - 1 не є ключем */
    gfp_mod_add(gfn, ctx->priv_key, gfn->one, t);
    if (int_is_zero(t)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    gfp_mod_inv(gfn, t, t);
    gfp_mod_mul(gfn, wr, ctx->priv_key, ws);
    gfp_mod_sub(gfn, k, ws, ws);
    gfp_mod_mul(gfn, ws, t, ws);
    if (int_is_zero(ws)) {
        ret = -1;
        goto cleanup;
    }

    CHECK_NOT_NULL(*r = wa_to_be(wr, n_bytes));
    CHECK_NOT_NULL(*s = wa_to_be(ws, n_bytes));

cleanup:

    wa_free(e);
    wa_free_private(t);
    wa_free(wr);
    wa_free_private(ws);
    ec_point_free(C);

    return ret;
}

int sm2dsa_sign(const EcCtx* ctx, const ByteArray* H, ByteArray** r, ByteArray** s)
{
    if (self_test_require(SELF_TEST_ID_SM2DSA) != RET_OK) {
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
        ret = sm2dsa_sign_internal(ctx, H, k, r, s);
    } while (ret == -1);

cleanup:

    wa_free_private(k);

    return ret;
}

int sm2dsa_verify(const EcCtx *ctx, const ByteArray *H, const ByteArray *R, const ByteArray *S)
{
    const EcParamsCtx *params;
    WordArray *e = NULL;
    WordArray *t = NULL;
    WordArray *wr = NULL;
    WordArray *ws = NULL;
    ECPoint *C = NULL;
    int ret = RET_OK;

    if (self_test_require(SELF_TEST_ID_SM2DSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(H != NULL);
    CHECK_PARAM(R != NULL);
    CHECK_PARAM(S != NULL);

    if (ctx->pub_key == NULL) {
        SET_ERROR(RET_INVALID_CTX_MODE);
    }
    params = ctx->params;

    /* 0 < r < n та 0 < s < n, інакше підпис неправильний. Перевіряється число повної довжини:
       r + 2^k зі старшими бітами за межами порядку - не r. */
    CHECK_NOT_NULL(wr = wa_alloc_from_be(R->buf, R->len));
    CHECK_NOT_NULL(ws = wa_alloc_from_be(S->buf, S->len));
    if ((int_cmp(wr, params->n) >= 0) || (int_cmp(ws, params->n) >= 0) || int_is_zero(wr) || int_is_zero(ws)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    DO(wa_change_len(wr, params->n->len));
    DO(wa_change_len(ws, params->n->len));

    DO(sm2dsa_hash_to_wa(params, H, &e));

    /* B5: t = (r + s) mod n, t = 0 - підпис неправильний */
    CHECK_NOT_NULL(t = wa_alloc(params->n->len));
    gfp_mod_add(params->gfn, wr, ws, t);
    if (int_is_zero(t)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    /* B6, B7: підпис правильний, якщо (e + x(s * P + t * Q)) mod n = r */
    CHECK_NOT_NULL(C = ec_point_alloc(ec_field_len(params)));
    DO(ec_mul_verify(params, ws, ctx->pub_key, t, C));
    gfp_mod(params->gfn, C->x, t);
    gfp_mod_add(params->gfn, t, e, t);
    if (!int_equals(t, wr)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

cleanup:

    wa_free(e);
    wa_free(t);
    wa_free(wr);
    wa_free(ws);
    ec_point_free(C);

    return ret;
}

static HashCtx* hash_alloc_za(const EcCtx* ctx, HashAlg hash_alg, const ByteArray* id, const ByteArray* qx, const ByteArray* qy, ByteArray** za)
{
    int ret = RET_OK;
    HashCtx* hash_ctx = NULL;
    ByteArray* tmp = NULL;
    size_t params_len = 0;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(qx != NULL);
    CHECK_PARAM(qy != NULL);

    CHECK_NOT_NULL(hash_ctx = hash_alloc(hash_alg));

    if (id != NULL) {
        size_t id_bit_len = id->len * 8;

        CHECK_PARAM(id_bit_len <= 65535);
        CHECK_NOT_NULL(tmp = ba_alloc_by_len(2));

        tmp->buf[0] = (id_bit_len >> 8) & 0xFF;
        tmp->buf[1] = id_bit_len & 0xFF;
        DO(hash_update(hash_ctx, tmp));
        DO(hash_update(hash_ctx, id));
        ba_free(tmp);
        tmp = NULL;
    }

    if (ctx->params->ec_field == EC_FIELD_PRIME) {
        params_len = (int_bit_len(ctx->params->ecp->gfp->p) + 7) / 8;
                
        CHECK_NOT_NULL(tmp = wa_to_ba(ctx->params->ecp->a));
        DO(ba_change_len(tmp, params_len));
        DO(ba_swap(tmp));
        DO(hash_update(hash_ctx, tmp));
        ba_free(tmp);
        tmp = NULL;

        CHECK_NOT_NULL(tmp = wa_to_ba(ctx->params->ecp->b));
        DO(ba_change_len(tmp, params_len));
        DO(ba_swap(tmp));
        DO(hash_update(hash_ctx, tmp));
        ba_free(tmp);
        tmp = NULL;
    }
    else {
        params_len = ((size_t)ctx->params->ec2m->gf2m->f[0] + 7) / 8;

        CHECK_NOT_NULL(tmp = ba_alloc_by_len(1));
        tmp->buf[0] = (uint8_t)ctx->params->ec2m->a;
        DO(ba_change_len(tmp, params_len));
        DO(ba_swap(tmp));
        DO(hash_update(hash_ctx, tmp));
        ba_free(tmp);
        tmp = NULL;

        CHECK_NOT_NULL(tmp = wa_to_ba(ctx->params->ec2m->b));
        DO(ba_change_len(tmp, params_len));
        DO(ba_swap(tmp));
        DO(hash_update(hash_ctx, tmp));
        ba_free(tmp);
        tmp = NULL;
    }

    CHECK_NOT_NULL(tmp = wa_to_ba(ctx->params->p->x));
    DO(ba_change_len(tmp, params_len));
    DO(ba_swap(tmp));
    DO(hash_update(hash_ctx, tmp));
    ba_free(tmp);
    tmp = NULL;

    CHECK_NOT_NULL(tmp = wa_to_ba(ctx->params->p->y));
    DO(ba_change_len(tmp, params_len));
    DO(ba_swap(tmp));
    DO(hash_update(hash_ctx, tmp));
    ba_free(tmp);
    tmp = NULL;

    DO(hash_update(hash_ctx, qx));
    DO(hash_update(hash_ctx, qy));
    DO(hash_final(hash_ctx, &tmp));

    DO(hash_update(hash_ctx, tmp));
    if (za != NULL) {
        CHECK_NOT_NULL(*za = ba_copy_with_alloc(tmp, 0, 0));
    }

cleanup:
    if (ret != RET_OK) {
        hash_free(hash_ctx);
        hash_ctx = NULL;
    }
    ba_free(tmp);
    return hash_ctx;
}

HashCtx* sm2dsa_hash_alloc(const EcCtx* ctx, HashAlg hash_alg, const ByteArray* id, const ByteArray* qx, const ByteArray* qy)
{
    return hash_alloc_za(ctx, hash_alg, id, qx, qy, NULL);
}

int sm2dsa_za(const EcCtx* ctx, HashAlg hash_alg, const ByteArray* id, const ByteArray* qx, const ByteArray* qy, ByteArray** za)
{
    HashCtx* hash_ctx = NULL;

    if (za == NULL) {
        return RET_INVALID_PARAM;
    }
    hash_ctx = hash_alloc_za(ctx, hash_alg, id, qx, qy, za);
    if (hash_ctx == NULL) {
        return RET_INVALID_PARAM;
    }
    hash_free(hash_ctx);
    return RET_OK;
}

#include "self-test/sm2dsa.inc"
