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

#define FILE_MARKER "uapkic/ec_params.c"

#include <string.h>
#include "ec-internal.h"
#include "ec-mul-internal.h"
#include "self-test-internal.h"
#include "pthread-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"

/* Параметри кривої після створення не змінюються, тому одні параметри мають багато власників - контекстів */
#if defined(_MSC_VER)
#include <intrin.h>
#define REF_INC(_ref) _InterlockedIncrement(_ref)
#define REF_DEC(_ref) _InterlockedDecrement(_ref)
#else
#define REF_INC(_ref) __atomic_add_fetch(_ref, 1, __ATOMIC_RELAXED)
#define REF_DEC(_ref) __atomic_sub_fetch(_ref, 1, __ATOMIC_ACQ_REL)
#endif

static EcParamsCtx* ec_params_ref(EcParamsCtx* params)
{
    if (params != NULL) {
        REF_INC(&params->ref_count);
    }

    return params;
}

static void ec_params_free(EcParamsCtx* params)
{
    size_t i;

    if ((params == NULL) || (REF_DEC(&params->ref_count) > 0)) {
        return;
    }

    for (i = 0; (params->to_pb != NULL) && (i < params->m); i++) {
        wa_free(params->to_pb[i]);
    }
    for (i = 0; (params->to_onb != NULL) && (i < params->m); i++) {
        wa_free(params->to_onb[i]);
    }
    free(params->to_pb);
    free(params->to_onb);
    ec2m_free(params->ec2m);
    ecp_free(params->ecp);
    gfp_free(params->gfn);
    wa_free(params->n);
    ec_point_free(params->p);
    ec_precomp_free(params->base);
    free(params);
}

/* Арифметика за модулем порядку n і таблиця кратних базової точки: повна (full_table) прискорює підпис,
   але будується довше, ніж один підпис без неї */
static int ec_params_complete(EcParamsCtx* params, bool full_table)
{
    int ret = RET_OK;

    DO(wa_change_len(params->n, WA_LEN_FROM_BITS(int_bit_len(params->n))));
    CHECK_NOT_NULL(params->gfn = gfp_alloc(params->n));
    DO(ec_precomp_alloc(params, params->p, full_table ? (int_bit_len(params->n) + 3) / 4 : 1, &params->base));

cleanup:

    return ret;
}

static EcParamsCtx* ec_params_alloc_prime(const EcpDefaultParamsCtx* def)
{
    size_t bytes = (size_t)def->len;
    EcParamsCtx* params = NULL;
    WordArray* p = NULL;
    WordArray* a = NULL;
    WordArray* b = NULL;
    WordArray* px = NULL;
    WordArray* py = NULL;
    int ret = RET_OK;

    CALLOC_CHECKED(params, sizeof(EcParamsCtx));
    params->ref_count = 1;
    params->ec_field = EC_FIELD_PRIME;

    CHECK_NOT_NULL(params->n = wa_alloc_from_le(def->n, bytes));

    /* Координати - без нульових старших байтів, якими доповнені числа в таблиці */
    while (def->p[bytes - 1] == 0) {
        bytes--;
    }
    CHECK_NOT_NULL(p = wa_alloc_from_le(def->p, bytes));
    CHECK_NOT_NULL(a = wa_alloc_from_le(def->a, bytes));
    CHECK_NOT_NULL(b = wa_alloc_from_le(def->b, bytes));
    CHECK_NOT_NULL(px = wa_alloc_from_le(def->px, bytes));
    CHECK_NOT_NULL(py = wa_alloc_from_le(def->py, bytes));
    CHECK_NOT_NULL(params->ecp = ecp_alloc(p, a, b));
    CHECK_NOT_NULL(params->p = ec_point_aff_alloc(px, py));
    DO(ec_params_complete(params, true));

cleanup:

    if (ret != RET_OK) {
        ec_params_free(params);
        params = NULL;
    }

    wa_free(p);
    wa_free(a);
    wa_free(b);
    wa_free(px);
    wa_free(py);

    return params;
}

static EcParamsCtx* ec_params_alloc_binary(const int* f, size_t f_len, size_t a, const ByteArray* b,
    const ByteArray* n, const ByteArray* px, const ByteArray* py, bool is_onb, bool full_table)
{
    EcParamsCtx* params = NULL;
    WordArray* px_wa = NULL;
    WordArray* py_wa = NULL;
    WordArray* b_wa = NULL;
    ByteArray* qx = NULL;
    ByteArray* qy = NULL;
    int ret = RET_OK;

    CHECK_PARAM(f != NULL);
    CHECK_PARAM(f_len == 3 || f_len == 5);
    CHECK_PARAM(b != NULL);
    CHECK_PARAM(n != NULL);
    CHECK_PARAM(px != NULL);

    CALLOC_CHECKED(params, sizeof(EcParamsCtx));

    params->ref_count = 1;
    params->ec_field = EC_FIELD_BINARY;
    params->is_onb = is_onb;

    CHECK_NOT_NULL(b_wa = wa_alloc_from_ba(b));
    CHECK_NOT_NULL(params->ec2m = ec2m_alloc(f, f_len, a, b_wa));

    CHECK_NOT_NULL(params->n = wa_alloc_from_ba(n));
    DO(wa_change_len(params->n, WA_LEN_FROM_BITS(int_bit_len(params->n))));
    params->m = f[0];

    if (is_onb) {
        DO(init_onb_params(params, f[0]));

        /* b належить GF(2^m). */
        if (int_bit_len(params->ec2m->b) > params->m) {
            SET_ERROR(RET_INVALID_EC_PARAMS);
        }
        DO(onb_to_pb(params, params->ec2m->b));
    }

    /* Ініціалізація базової точки. */
    if (py == NULL) {
        DO(ec2m_decompress_point_core(params, px, 0, &qx, &qy));
        CHECK_NOT_NULL(px_wa = wa_alloc_from_ba(qx));
        CHECK_NOT_NULL(py_wa = wa_alloc_from_ba(qy));
    }
    else {
        CHECK_NOT_NULL(px_wa = wa_alloc_from_ba(px));
        CHECK_NOT_NULL(py_wa = wa_alloc_from_ba(py));
    }

    DO(wa_change_len(px_wa, params->ec2m->len));
    DO(wa_change_len(py_wa, params->ec2m->len));

    if (is_onb) {
        DO(onb_to_pb(params, px_wa));
        DO(onb_to_pb(params, py_wa));
    }
    CHECK_NOT_NULL(params->p = ec_point_aff_alloc(px_wa, py_wa));
    DO(ec_params_complete(params, full_table));

cleanup:

    if (ret != RET_OK) {
        ec_params_free(params);
        params = NULL;
    }

    wa_free(b_wa);
    wa_free(px_wa);
    wa_free(py_wa);

    ba_free(qx);
    ba_free(qy);

    return params;
}

static EcParamsCtx* ec_params_alloc_default(EcParamsId params_id)
{
    const void* def;
    const Ec2mDefaultParamsCtx* def2m;
    EcFieldType field_type;
    EcParamsCtx* params = NULL;
    ByteArray* b = NULL;
    ByteArray* n = NULL;
    ByteArray* px = NULL;
    ByteArray* py = NULL;
    size_t len;
    int ret = RET_OK;

    CHECK_NOT_NULL(def = ec_get_defaut_params(params_id, &field_type));
    if (field_type == EC_FIELD_PRIME) {
        return ec_params_alloc_prime(def);
    }

    def2m = def;
    len = ((size_t)def2m->f[0] + 7) / 8;
    CHECK_NOT_NULL(b = ba_alloc_from_uint8(def2m->b, len));
    CHECK_NOT_NULL(n = ba_alloc_from_uint8(def2m->n, len));
    CHECK_NOT_NULL(px = ba_alloc_from_uint8(def2m->px, len));
    CHECK_NOT_NULL(py = ba_alloc_from_uint8(def2m->py, len));
    CHECK_NOT_NULL(params = ec_params_alloc_binary(def2m->f, 5, def2m->a, b, n, px, py, def2m->is_onb, true));

cleanup:

    ba_free(b);
    ba_free(n);
    ba_free(px);
    ba_free(py);

    return params;
}

/* Параметри стандартних кривих створюються при першому використанні і живуть до uapkic_deinit */
#define EC_PARAMS_ID_MAX EC_PARAMS_ID_DSTU4145_M163_PB_TEST

static EcParamsCtx* default_params[EC_PARAMS_ID_MAX + 1];
static pthread_mutex_t default_params_mutex = PTHREAD_MUTEX_INITIALIZER;

static EcParamsCtx* ec_params_get_default(EcParamsId params_id)
{
    EcParamsCtx* params;

    if ((unsigned int)params_id > EC_PARAMS_ID_MAX) {
        return NULL;
    }

    pthread_mutex_lock(&default_params_mutex);
    if (default_params[params_id] == NULL) {
        default_params[params_id] = ec_params_alloc_default(params_id);
    }
    params = ec_params_ref(default_params[params_id]);
    pthread_mutex_unlock(&default_params_mutex);

    return params;
}

void ec_params_free_default(void)
{
    size_t i;

    pthread_mutex_lock(&default_params_mutex);
    for (i = 0; i <= EC_PARAMS_ID_MAX; i++) {
        ec_params_free(default_params[i]);
        default_params[i] = NULL;
    }
    pthread_mutex_unlock(&default_params_mutex);
}

/* Контекст стає власником params */
static EcCtx* ec_alloc(EcParamsCtx* params)
{
    EcCtx* ctx = NULL;
    int ret = RET_OK;

    CHECK_NOT_NULL(params);
    CALLOC_CHECKED(ctx, sizeof(EcCtx));
    ctx->params = params;
    params = NULL;

cleanup:

    ec_params_free(params);

    return ctx;
}

EcCtx* ec_alloc_default(EcParamsId params_id)
{
    return ec_alloc(ec_params_get_default(params_id));
}

EcCtx* ec_alloc_binary_pb(const int* f, size_t f_len, size_t a, const ByteArray* b, const ByteArray* n,
    const ByteArray* px, const ByteArray* py)
{
    return ec_alloc(ec_params_alloc_binary(f, f_len, a, b, n, px, py, false, false));
}

EcCtx* ec_alloc_binary_onb(size_t m, size_t a, const ByteArray* b, const ByteArray* n, const ByteArray* px,
    const ByteArray* py)
{
    return ec_alloc(ec_params_alloc_binary(get_defaut_f_onb(m), 5, a, b, n, px, py, true, false));
}

EcCtx* ec_copy_params_with_alloc(const EcCtx* param)
{
    return (param != NULL) ? ec_alloc(ec_params_ref(param->params)) : NULL;
}

void ec_free(EcCtx* ctx)
{
    if (ctx != NULL) {
        wa_free_private(ctx->priv_key);
        ec_precomp_free(ctx->pub_key);
        ec_params_free(ctx->params);
        free(ctx);
    }
}

int ec_get_params(const EcCtx* ctx, EcFieldType* field_type, ByteArray** p, int** f, ByteArray** a, ByteArray** b, 
    ByteArray** n, ByteArray** px, ByteArray** py)
{
    int ret = RET_OK;
    WordArray* tmp = NULL;
    size_t params_len;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(field_type != NULL);
    *field_type = ctx->params->ec_field;

    if (EC_FIELD_PRIME == *field_type) {
        params_len = (int_bit_len(ctx->params->ecp->gfp->p) + 7) / 8;

        if (p) {
            CHECK_NOT_NULL(*p = wa_to_ba(ctx->params->ecp->gfp->p));
            DO(ba_change_len(*p, params_len));
        }

        if (a) {
            CHECK_NOT_NULL(*a = wa_to_ba(ctx->params->ecp->a));
            DO(ba_change_len(*a, params_len));
        }

        if (b) {
            CHECK_NOT_NULL(*b = wa_to_ba(ctx->params->ecp->b));
            DO(ba_change_len(*b, params_len));
        }
    }
    else {
        size_t len = (ctx->params->ec2m->gf2m->f[2] == 0 ? 3 : 5);
        params_len = ((size_t)ctx->params->ec2m->gf2m->f[0] + 7) >> 3;

        if (f) {
            MALLOC_CHECKED(*f, len * sizeof(int));
            memcpy(*f, ctx->params->ec2m->gf2m->f, len * sizeof(int));
        }

        if (a) {
            uint8_t tmp_a = (uint8_t) ctx->params->ec2m->a;
            CHECK_NOT_NULL(*a = ba_alloc_from_uint8(&tmp_a, 1));
        }

        if (b) {
            if (ctx->params->is_onb) {
                CHECK_NOT_NULL(tmp = wa_copy_with_alloc(ctx->params->ec2m->b));
                DO(pb_to_onb(ctx->params, tmp));
                CHECK_NOT_NULL(*b = wa_to_ba(tmp));
                wa_free(tmp);
                tmp = NULL;
            }
            else {
                CHECK_NOT_NULL(*b = wa_to_ba(ctx->params->ec2m->b));
            }
            DO(ba_change_len(*b, params_len));
        }
    }

    if (n) {
        CHECK_NOT_NULL(*n = wa_to_ba(ctx->params->n));
        DO(ba_change_len(*n, params_len));
    }

    if (px) {
        if (ctx->params->is_onb) {
            CHECK_NOT_NULL(tmp = wa_copy_with_alloc(ctx->params->p->x));
            DO(pb_to_onb(ctx->params, tmp));
            CHECK_NOT_NULL(*px = wa_to_ba(tmp));
            wa_free(tmp);
            tmp = NULL;
        }
        else {
            CHECK_NOT_NULL(*px = wa_to_ba(ctx->params->p->x));
        }
        DO(ba_change_len(*px, params_len));
    }

    if (py) {
        if (ctx->params->is_onb) {
            CHECK_NOT_NULL(tmp = wa_copy_with_alloc(ctx->params->p->y));
            DO(pb_to_onb(ctx->params, tmp));
            CHECK_NOT_NULL(*py = wa_to_ba(tmp));
        }
        else {
            CHECK_NOT_NULL(*py = wa_to_ba(ctx->params->p->y));
        }
        DO(ba_change_len(*py, params_len));
    }

cleanup:
    wa_free(tmp);

    return ret;
}

int public_key_to_ec_point(const EcParamsCtx* params, const ByteArray* qx, const ByteArray* qy, ECPoint** q)
{
    WordArray* wqx = NULL;
    WordArray* wqy = NULL;
    ECPoint* tmp = NULL;
    int ret = RET_OK;

    CHECK_PARAM(params != NULL);
    CHECK_PARAM(qx != NULL);
    CHECK_PARAM(qy != NULL);
    CHECK_PARAM(q != NULL);

    CHECK_NOT_NULL(wqx = wa_alloc_from_be(qx->buf, qx->len));
    CHECK_NOT_NULL(wqy = wa_alloc_from_be(qy->buf, qy->len));

    /* NIST SP 800-56A Rev.3. #5.6.2.3.3 step 1, ДСТУ 4145 п.10.1 крок 1 (Q != O) */
    if (int_is_zero(wqx) && int_is_zero(wqy)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }

    if (params->ec_field == EC_FIELD_PRIME) {
        /* NIST SP 800-56A Rev.3. #5.6.2.3.3 step 2 */
        if (int_cmp(wqx, params->ecp->gfp->p) >= 0 ||
            int_cmp(wqy, params->ecp->gfp->p) >= 0) {
            SET_ERROR(RET_INVALID_PUBLIC_KEY);
        }

        DO(wa_change_len(wqx, params->ecp->len));
        DO(wa_change_len(wqy, params->ecp->len));

        /* NIST SP 800-56A Rev.3. #5.6.2.3.3 step 3 */
        if (!ecp_is_on_curve(params->ecp, wqx, wqy)) {
            SET_ERROR(RET_INVALID_PUBLIC_KEY);
        }
    }
    else {
        /* NIST SP 800-56A Rev.3. #5.6.2.3.3 step 2, ДСТУ 4145 п.10.1 крок 2 */
        if (int_bit_len(wqx) > params->m ||
            int_bit_len(wqy) > params->m) {
            SET_ERROR(RET_INVALID_PUBLIC_KEY);
        }

        DO(wa_change_len(wqx, params->ec2m->len));
        DO(wa_change_len(wqy, params->ec2m->len));

        if (params->is_onb) {
            DO(onb_to_pb(params, wqx));
            DO(onb_to_pb(params, wqy));
        }

        /* NIST SP 800-56A Rev.3. #5.6.2.3.3 step 3, ДСТУ 4145 п.10.1 крок 3 */
        if (!ec2m_is_on_curve(params->ec2m, wqx, wqy)) {
            SET_ERROR(RET_INVALID_PUBLIC_KEY);
        }
    }

    CHECK_NOT_NULL(*q = ec_point_aff_alloc(wqx, wqy));

    if (params->ec_field == EC_FIELD_BINARY) {
        /* NIST SP 800-56A Rev.3. #5.6.2.3.3 step 4, ДСТУ 4145 п.10.1 крок 4 (n*Q = O) */
        CHECK_NOT_NULL(tmp = ec_point_alloc(params->ec2m->len));
        DO(ec_mul_point(params, *q, params->n, int_bit_len(params->n), tmp));
        if ((int_is_zero(tmp->x) == false) || (int_is_zero(tmp->y) == false)) {
            SET_ERROR(RET_INVALID_PUBLIC_KEY);
        }
    }

cleanup:

    ec_point_free(tmp);
    wa_free(wqx);
    wa_free(wqy);
    return ret;
}

/* Особистий ключ - число d, 0 < d < n */
static int ec_privkey_to_wa(const EcParamsCtx* params, const ByteArray* d, WordArray** out)
{
    WordArray* wd = NULL;
    int ret = RET_OK;

    CHECK_NOT_NULL(wd = wa_alloc_from_be(d->buf, d->len));
    if (int_is_zero(wd) || (int_cmp(wd, params->n) >= 0)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    DO(wa_change_len(wd, params->n->len));

    *out = wd;
    wd = NULL;

cleanup:

    wa_free_private(wd);

    return ret;
}

int ec_point_decompress(const EcCtx* ctx, const ByteArray* q, int compressed_y, ByteArray** qy)
{
    WordArray* x = NULL;
    WordArray* y = NULL;
    size_t blen;
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(qy != NULL);
    CHECK_PARAM(q != NULL);

    if (compressed_y != 0 && compressed_y != 1) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    CHECK_NOT_NULL(x = wa_alloc_from_be(q->buf, q->len));

    if (ctx->params->ec_field == EC_FIELD_PRIME) {
        GfpCtx* gfp = ctx->params->ecp->gfp;

        /* Порівнюється число повної довжини: скорочення до довжини поля відкинуло б старші октети */
        if (int_cmp(x, gfp->p) >= 0) {
            SET_ERROR(RET_INVALID_PARAM);
        }
        DO(wa_change_len(x, ctx->params->ecp->len));

        CHECK_NOT_NULL(y = wa_alloc(ctx->params->ecp->len));
        gfp_mod_sqr(gfp, x, y);
        gfp_mod_add(gfp, y, ctx->params->ecp->a, y);
        gfp_mod_mul(gfp, x, y, y);
        gfp_mod_add(gfp, y, ctx->params->ecp->b, y);
        if (!gfp_mod_sqrt(gfp, y, y)) {
            SET_ERROR(RET_POINT_NOT_ON_CURVE);
        }

        if (int_get_bit(y, 0) != compressed_y) {
            gfp_mod_sub(gfp, gfp->p, y, y);
        }

        blen = (int_bit_len(gfp->p) + 7) / 8;

        *qy = wa_to_ba(y);
        DO(ba_change_len(*qy, blen));
        DO(ba_swap(*qy));
    }
    else {
        //!!!to be
        DO(ec2m_decompress_point_core(ctx->params, q, compressed_y, NULL, qy));
    }

cleanup:

    wa_free(x);
    wa_free(y);

    return ret;
}

int ec_calc_pubkey(const EcCtx* ctx, const ByteArray* d, ByteArray** qx, ByteArray** qy)
{
    const EcParamsCtx* params;
    WordArray* wd = NULL;
    ECPoint* q = NULL;
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(d != NULL);
    CHECK_PARAM(qx != NULL);
    CHECK_PARAM(qy != NULL);

    params = ctx->params;
    DO(ec_privkey_to_wa(params, d, &wd));
    CHECK_NOT_NULL(q = ec_point_alloc(ec_field_len(params)));
    DO(ec_mul_base(params, wd, q));
    if (params->is_onb) {
        DO(pb_to_onb(params, q->x));
        DO(pb_to_onb(params, q->y));
    }
    CHECK_NOT_NULL(*qx = wa_to_be(q->x, ec_field_bytes(params)));
    CHECK_NOT_NULL(*qy = wa_to_be(q->y, ec_field_bytes(params)));

cleanup:

    ec_point_free(q);
    wa_free_private(wd);

    return ret;
}

int ec_init_sign(EcCtx* ctx, const ByteArray* d)
{
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(d != NULL);

    ec_precomp_free(ctx->pub_key);
    ctx->pub_key = NULL;
    wa_free_private(ctx->priv_key);
    ctx->priv_key = NULL;

    DO(ec_privkey_to_wa(ctx->params, d, &ctx->priv_key));

cleanup:

    return ret;
}

int ec_init_verify(EcCtx* ctx, const ByteArray* qx, const ByteArray* qy)
{
    ECPoint* q = NULL;
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(qx != NULL);
    CHECK_PARAM(qy != NULL);

    ec_precomp_free(ctx->pub_key);
    ctx->pub_key = NULL;
    wa_free_private(ctx->priv_key);
    ctx->priv_key = NULL;

    DO(public_key_to_ec_point(ctx->params, qx, qy, &q));
    DO(ec_precomp_alloc(ctx->params, q, 1, &ctx->pub_key));

cleanup:

    ec_point_free(q);

    return ret;
}

/* Кофактор h = |E| / n: за теоремою Гассе порядок групи |E| відрізняється від 2^m не більше ніж на 2^(m/2 + 1) + 1,
   тому h - це 2^m / n, округлене до найближчого цілого */
static int ec2m_get_cofactor(const EcParamsCtx* params, WordArray** cofactor)
{
    const size_t len = params->n->len;
    WordArray* t = NULL;
    WordArray* half_n = NULL;
    int ret = RET_OK;

    CHECK_PARAM(params->m < 2 * len * WORD_BIT_LENGTH);

    CHECK_NOT_NULL(half_n = wa_copy_with_alloc(params->n));
    int_rshift(0, half_n, 1, half_n);
    DO(wa_change_len(half_n, 2 * len));

    CHECK_NOT_NULL(t = wa_alloc_with_zero(2 * len));
    t->buf[params->m / WORD_BIT_LENGTH] = (word_t)1 << (params->m % WORD_BIT_LENGTH);
    int_add(t, half_n, t);
    int_div(t, params->n, t, NULL);

    *cofactor = t;
    t = NULL;

cleanup:

    wa_free(t);
    wa_free(half_n);

    return ret;
}

int ec_dh(const EcCtx* ctx, bool with_cofactor, const ByteArray* d, const ByteArray* qx,
    const ByteArray* qy, ByteArray** zx, ByteArray** zy)
{
    const EcParamsCtx* params;
    WordArray* wd = NULL;
    WordArray* cofactor = NULL;
    ECPoint* q = NULL;
    ECPoint* z = NULL;
    int ret = RET_OK;

    if (self_test_require(SELF_TEST_ID_ECDH) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(d != NULL);
    CHECK_PARAM(qx != NULL);
    CHECK_PARAM(qy != NULL);
    CHECK_PARAM(zx != NULL);

    params = ctx->params;
    DO(public_key_to_ec_point(params, qx, qy, &q));
    DO(ec_privkey_to_wa(params, d, &wd));

    CHECK_NOT_NULL(z = ec_point_alloc(ec_field_len(params)));
    DO(ec_mul_point(params, q, wd, int_bit_len(params->n), z));

    /* Кофактор кривих над простим полем дорівнює 1 */
    if (with_cofactor && (params->ec_field == EC_FIELD_BINARY)) {
        DO(ec2m_get_cofactor(params, &cofactor));
        DO(ec_mul_point(params, z, cofactor, int_bit_len(cofactor), z));
    }

    /* NIST SP 800-56A Rev.3, 5.7.1.2, крок 2: спільна точка не нульова */
    if (int_is_zero(z->x) && int_is_zero(z->y)) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    if (params->is_onb) {
        DO(pb_to_onb(params, z->x));
        DO(pb_to_onb(params, z->y));
    }

    CHECK_NOT_NULL(*zx = wa_to_be(z->x, ec_field_bytes(params)));
    if (zy != NULL) {
        CHECK_NOT_NULL(*zy = wa_to_be(z->y, ec_field_bytes(params)));
    }

cleanup:

    wa_free_private(wd);
    wa_free(cofactor);
    ec_point_free(q);
    ec_point_free(z);

    return ret;
}

#include "self-test/ec.inc"
