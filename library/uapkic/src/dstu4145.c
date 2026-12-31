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

#define FILE_MARKER "uapkic/dstu4145.c"

#include <string.h>

#include "dstu4145.h"
#include "self-test-internal.h"
#include "drbg.h"
#include "ec-internal.h"
#include "ec-mul-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"

int dstu4145_generate_privkey(const EcCtx *ctx, ByteArray **d)
{
    int ret = RET_OK;
    size_t n_bit_len;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(d != NULL);

    n_bit_len = int_bit_len(ctx->params->n);

    CHECK_NOT_NULL(*d = ba_alloc_by_len((n_bit_len + 7) / 8));

    /* Генерація особистого ключа. */
    do {
        DO(drbg_random(*d));
        DO(ba_truncate(*d, n_bit_len - 1));
    } while (ba_is_zero(*d));

cleanup:

    return ret;

}

int dstu4145_get_pubkey(const EcCtx *ctx, const ByteArray *d, ByteArray **qx, ByteArray **qy)
{
    const EcParamsCtx *params;
    WordArray *d_wa = NULL;
    ECPoint *Q = NULL;
    int ret = RET_OK;

    if (self_test_require(SELF_TEST_ID_DSTU4145) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(d != NULL);
    CHECK_PARAM(qx != NULL);
    CHECK_PARAM(qy != NULL);
    CHECK_PARAM(ctx->params->ec_field == EC_FIELD_BINARY);

    params = ctx->params;

    /* 0 < d < n */
    CHECK_NOT_NULL(d_wa = wa_alloc_from_ba(d));
    if (int_is_zero(d_wa) || int_cmp(d_wa, params->n) >= 0) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    DO(wa_change_len(d_wa, params->n->len));

    /* Q = -(d * P), де -(x, y) = (x, x + y) */
    CHECK_NOT_NULL(Q = ec_point_alloc(params->ec2m->len));
    DO(ec_mul_base(params, d_wa, Q));
    gf2m_mod_add(Q->x, Q->y, Q->y);

    if (params->is_onb) {
        DO(pb_to_onb(params, Q->x));
        DO(pb_to_onb(params, Q->y));
    }

    CHECK_NOT_NULL(*qx = wa_to_ba(Q->x));
    CHECK_NOT_NULL(*qy = wa_to_ba(Q->y));
    DO(ba_change_len(*qx, ec_field_bytes(params)));
    DO(ba_change_len(*qy, ec_field_bytes(params)));

cleanup:

    ec_point_free(Q);
    wa_free_private(d_wa);

    return ret;
}

int dstu4145_compress_pubkey(const EcCtx *ctx, const ByteArray *qx, const ByteArray *qy, ByteArray **q)
{
    int ret = RET_OK;
    int trace;
    size_t q_len;
    ECPoint *ec_point = NULL;
    ByteArray* tmp_qx = NULL;
    ByteArray* tmp_qy = NULL;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(qx != NULL);
    CHECK_PARAM(qy != NULL);
    CHECK_PARAM(q != NULL);
    CHECK_PARAM(ctx->params->ec_field == EC_FIELD_BINARY);

    CHECK_NOT_NULL(tmp_qx = ba_alloc_from_uint8_be(qx->buf, qx->len));
    CHECK_NOT_NULL(tmp_qy = ba_alloc_from_uint8_be(qy->buf, qy->len));
    DO(public_key_to_ec_point(ctx->params, tmp_qx, tmp_qy, &ec_point));

    q_len = (ctx->params->m + 7) / 8;
    if (int_is_zero(ec_point->x)) {
        CHECK_NOT_NULL(*q = ba_alloc_by_len(qx->len));
        memset((*q)->buf, 0, q_len);
        ret = RET_OK;
        goto cleanup;
    }

    CHECK_NOT_NULL(*q = ba_alloc_from_uint8(qx->buf, qx->len));

    gf2m_mod_inv(ctx->params->ec2m->gf2m, ec_point->x, ec_point->x);
    gf2m_mod_mul(ctx->params->ec2m->gf2m, ec_point->x, ec_point->y, ec_point->y);
    trace = gf2m_mod_trace(ctx->params->ec2m->gf2m, ec_point->y);

    if (((*q)->buf[0] ^ trace) & 1) {
        (*q)->buf[0] ^= 1;
    }

    DO(ba_change_len(*q, q_len));

cleanup:

    ba_free(tmp_qx);
    ba_free(tmp_qy);
    ec_point_free(ec_point);

    return ret;
}

int dstu4145_decompress_pubkey(const EcCtx *ctx, const ByteArray *q, ByteArray **qx, ByteArray **qy)
{
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(ctx->params->ec_field == EC_FIELD_BINARY);

    DO(ec2m_decompress_point_core(ctx->params, q, 0, qx, qy));

cleanup:

    return ret;
}

/* Геш як елемент поля; нульовий замінюється одиницею */
static int dstu4145_hash_to_wa(const EcParamsCtx *params, const ByteArray *H, WordArray **out)
{
    WordArray *h = NULL;
    int ret = RET_OK;

    CHECK_NOT_NULL(h = wa_alloc_from_ba(H));
    int_truncate(h, params->m);
    DO(wa_change_len(h, params->ec2m->len));

    if (params->is_onb) {
        DO(onb_to_pb(params, h));
    }
    if (int_is_zero(h)) {
        h->buf[0] = 1;
    }

    *out = h;
    h = NULL;

cleanup:

    wa_free(h);

    return ret;
}

/* r - молодші L(n) - 1 біт добутку h * x, де x - координата точки на кривій */
static int dstu4145_get_r(const EcParamsCtx *params, const WordArray *h, const WordArray *x, WordArray **r)
{
    WordArray *y = NULL;
    int ret = RET_OK;

    CHECK_NOT_NULL(y = wa_alloc(params->ec2m->len));
    gf2m_mod_mul(params->ec2m->gf2m, x, h, y);
    if (params->is_onb) {
        DO(pb_to_onb(params, y));
    }
    int_truncate(y, int_bit_len(params->n) - 1);
    DO(wa_change_len(y, params->n->len));

    *r = y;
    y = NULL;

cleanup:

    wa_free(y);

    return ret;
}

/* Підпис з одноразовим числом e; -1, якщо потрібне інше e */
static int dstu4145_sign_internal(const EcCtx* ctx, const ByteArray* H, const WordArray* e, ByteArray** r, ByteArray** s)
{
    const EcParamsCtx* params = ctx->params;
    const size_t n_bytes = (int_bit_len(params->n) + 7) / 8;
    WordArray* h = NULL;
    WordArray* wr = NULL;
    WordArray* ws = NULL;
    ByteArray* r_ba = NULL;
    ByteArray* s_ba = NULL;
    ECPoint* R = NULL;
    int ret = RET_OK;

    DO(dstu4145_hash_to_wa(params, H, &h));
    CHECK_NOT_NULL(R = ec_point_alloc(params->ec2m->len));
    CHECK_NOT_NULL(ws = wa_alloc(params->n->len));

    DO(ec_mul_base(params, e, R));
    DO(dstu4145_get_r(params, h, R->x, &wr));

    /* s = (e + d * r) mod n */
    gfp_mod_mul(params->gfn, ctx->priv_key, wr, ws);
    gfp_mod_add(params->gfn, ws, e, ws);

    if (int_is_zero(wr) || int_is_zero(ws)) {
        ret = -1;
        goto cleanup;
    }

    CHECK_NOT_NULL(r_ba = wa_to_ba(wr));
    CHECK_NOT_NULL(s_ba = wa_to_ba(ws));
    DO(ba_change_len(r_ba, n_bytes));
    DO(ba_change_len(s_ba, n_bytes));

    *r = r_ba;
    *s = s_ba;
    r_ba = NULL;
    s_ba = NULL;

cleanup:

    wa_free(h);
    wa_free(wr);
    wa_free_private(ws);
    ba_free(r_ba);
    ba_free(s_ba);
    ec_point_free(R);

    return ret;
}

/* Випадкове ціле число за 6.3: L(n) - 1 випадкових бітів */
static int dstu4145_rand(const WordArray *n, WordArray *a)
{
    ByteArray *bits = NULL;
    int ret = RET_OK;

    CHECK_NOT_NULL(bits = ba_alloc_by_len(n->len * WORD_BYTE_LENGTH));
    DO(drbg_random(bits));
    DO(wa_from_ba(bits, a));
    int_truncate(a, int_bit_len(n) - 1);

cleanup:

    ba_free_private(bits);

    return ret;
}

int dstu4145_sign(const EcCtx *ctx, const ByteArray *H, ByteArray **r, ByteArray **s)
{
    if (self_test_require(SELF_TEST_ID_DSTU4145) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    WordArray *e = NULL;
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(H != NULL);
    CHECK_PARAM((H->len == 32) || (H->len == 48) || (H->len == 64));
    CHECK_PARAM(r != NULL);
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(ctx->params->ec_field == EC_FIELD_BINARY);

    if (ctx->priv_key == NULL) {
        SET_ERROR(RET_INVALID_CTX_MODE);
    }

    CHECK_NOT_NULL(e = wa_alloc(ctx->params->n->len));

    /* Розділ 11: e - випадкове число за 6.3, нульове не береться */
    do {
        DO(dstu4145_rand(ctx->params->n, e));
        ret = int_is_zero(e) ? -1 : dstu4145_sign_internal(ctx, H, e, r, s);
    } while (ret == -1);

cleanup:

    wa_free_private(e);
    return ret;
}

int dstu4145_verify(const EcCtx *ctx, const ByteArray *H, const ByteArray *r, const ByteArray *s)
{
    const EcParamsCtx *params;
    WordArray *ws = NULL;
    WordArray *wr = NULL;
    WordArray *r_act = NULL;
    WordArray *h = NULL;
    ECPoint *R = NULL;
    int ret = RET_OK;

    if (self_test_require(SELF_TEST_ID_DSTU4145) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(H != NULL);
    CHECK_PARAM((H->len == 32) || (H->len == 48) || (H->len == 64));
    CHECK_PARAM(r != NULL);
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(ctx->params->ec_field == EC_FIELD_BINARY);

    if (ctx->pub_key == NULL) {
        SET_ERROR(RET_INVALID_CTX_MODE);
    }
    params = ctx->params;

    /* ДСТУ 4145, розділ 13, крок 3: LD кратне 16 і не менше 2L(n); r і s - його половини. */
    if ((ba_get_len(r) != ba_get_len(s)) || (8 * ba_get_len(r) < int_bit_len(params->n))) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    /* 0 < r < n і 0 < s < n, інакше підпис неправильний. */
    CHECK_NOT_NULL(wr = wa_alloc_from_ba(r));
    CHECK_NOT_NULL(ws = wa_alloc_from_ba(s));
    if ((int_cmp(wr, params->n) >= 0) || (int_cmp(ws, params->n) >= 0) || int_is_zero(wr) || int_is_zero(ws)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    DO(wa_change_len(wr, params->n->len));
    DO(wa_change_len(ws, params->n->len));

    /* R = s * P + r * Q */
    DO(dstu4145_hash_to_wa(params, H, &h));
    CHECK_NOT_NULL(R = ec_point_alloc(params->ec2m->len));
    DO(ec_mul_verify(params, ws, ctx->pub_key, wr, R));
    DO(dstu4145_get_r(params, h, R->x, &r_act));

    if (!int_equals(r_act, wr)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

cleanup:

    wa_free(wr);
    wa_free(ws);
    wa_free(r_act);
    wa_free(h);
    ec_point_free(R);

    return ret;
}

#include "self-test/dstu4145.inc"
