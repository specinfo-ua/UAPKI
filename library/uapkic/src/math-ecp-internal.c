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

#define FILE_MARKER "uapkic/math-ecp-internal.c"

#include "math-ecp-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"

/* Найдовше поле - 521 біт (P-521): проміжні значення операцій над точками лежать у стеку */
#define ECP_MAX_LEN WA_LEN_FROM_BITS(521)

EcGfpCtx *ecp_alloc(const WordArray *p, const WordArray *a, const WordArray *b)
{
    EcGfpCtx *ctx = NULL;
    WordArray *t = NULL;
    int ret = RET_OK;

    CHECK_PARAM(p != NULL);
    CHECK_PARAM(a != NULL);
    CHECK_PARAM(b != NULL);
    CHECK_PARAM(p->len <= ECP_MAX_LEN);
    CHECK_PARAM(p->len == a->len);
    CHECK_PARAM(p->len == b->len);

    CALLOC_CHECKED(ctx, sizeof(EcGfpCtx));
    ctx->len = p->len;
    CHECK_NOT_NULL(ctx->gfp = gfp_alloc(p));
    CHECK_NOT_NULL(ctx->a = wa_copy_with_alloc(a));
    CHECK_NOT_NULL(ctx->b = wa_copy_with_alloc(b));
    CHECK_NOT_NULL(ctx->a_mont = wa_alloc(p->len));
    gfp_mont_mul(ctx->gfp, a, ctx->gfp->mont_r2, ctx->a_mont);

    CHECK_NOT_NULL(t = wa_alloc(p->len));
    int_sub(p, a, t);
    ctx->a_equal_minus_3 = (int_bit_len(t) == 2) && (t->buf[0] == 3);

cleanup:

    wa_free(t);
    if (ret != RET_OK) {
        ecp_free(ctx);
        ctx = NULL;
    }

    return ctx;
}

void ecp_free(EcGfpCtx *ctx)
{
    if (ctx != NULL) {
        gfp_free(ctx->gfp);
        wa_free(ctx->a);
        wa_free(ctx->b);
        wa_free(ctx->a_mont);
        free(ctx);
    }
}

bool ecp_is_on_curve(const EcGfpCtx *ctx, const WordArray *px, const WordArray *py)
{
    word_t buf[2][ECP_MAX_LEN];
    WordArray left = { buf[0], ctx->len };
    WordArray right = { buf[1], ctx->len };

    ASSERT(ctx->len == px->len);
    ASSERT(ctx->len == py->len);

    /* y^2 = (x^2 + a) * x + b */
    gfp_mod_sqr(ctx->gfp, py, &left);
    gfp_mod_sqr(ctx->gfp, px, &right);
    gfp_mod_add(ctx->gfp, &right, ctx->a, &right);
    gfp_mod_mul(ctx->gfp, &right, px, &right);
    gfp_mod_add(ctx->gfp, &right, ctx->b, &right);

    return int_equals(&left, &right);
}

void ecp_point_load(const EcGfpCtx *ctx, const ECPoint *p, ECPoint *r)
{
    gfp_mont_mul(ctx->gfp, p->x, ctx->gfp->mont_r2, r->x);
    gfp_mont_mul(ctx->gfp, p->y, ctx->gfp->mont_r2, r->y);
    wa_copy(ctx->gfp->mont_one, r->z);
}

void ecp_point_store(const EcGfpCtx *ctx, ECPoint *r)
{
    gfp_mont_mul(ctx->gfp, r->x, ctx->gfp->one, r->x);
    gfp_mont_mul(ctx->gfp, r->y, ctx->gfp->one, r->y);
    wa_one(r->z);
}

void ecp_point_double(const EcGfpCtx *ctx, ECPoint *r)
{
    const GfpCtx *gfp = ctx->gfp;
    word_t buf[4][ECP_MAX_LEN];
    WordArray w[4] = { { buf[0], ctx->len }, { buf[1], ctx->len }, { buf[2], ctx->len }, { buf[3], ctx->len } };
    WordArray *t1 = &w[0], *t2 = &w[1], *t3 = &w[2], *t4 = &w[3];

    if (int_is_zero(r->y)) {
        ec_point_zero(r);
        return;
    }

    /* t1 = Y^2, t2 = 4 * X * Y^2 */
    gfp_mont_mul(gfp, r->y, r->y, t1);
    gfp_mont_mul(gfp, r->x, t1, t2);
    gfp_mod_add(gfp, t2, t2, t2);
    gfp_mod_add(gfp, t2, t2, t2);

    /* t3 = 3 * X^2 + a * Z^4 */
    gfp_mont_mul(gfp, r->z, r->z, t4);
    if (ctx->a_equal_minus_3) {
        /* t3 = 3 * (X - Z^2) * (X + Z^2) */
        gfp_mod_add(gfp, r->x, t4, t3);
        gfp_mod_sub(gfp, r->x, t4, t4);
        gfp_mont_mul(gfp, t3, t4, t3);
        gfp_mod_add(gfp, t3, t3, t4);
        gfp_mod_add(gfp, t3, t4, t3);
    }
    else {
        gfp_mont_mul(gfp, t4, t4, t4);
        gfp_mont_mul(gfp, t4, ctx->a_mont, t4);
        gfp_mont_mul(gfp, r->x, r->x, t3);
        gfp_mod_add(gfp, t4, t3, t4);
        gfp_mod_add(gfp, t3, t3, t3);
        gfp_mod_add(gfp, t3, t4, t3);
    }

    /* X' = t3^2 - 2 * t2 */
    gfp_mont_mul(gfp, t3, t3, r->x);
    gfp_mod_sub(gfp, r->x, t2, r->x);
    gfp_mod_sub(gfp, r->x, t2, r->x);

    /* Z' = 2 * Y * Z */
    gfp_mont_mul(gfp, r->y, r->z, r->z);
    gfp_mod_add(gfp, r->z, r->z, r->z);

    /* Y' = t3 * (t2 - X') - 8 * Y^4 */
    gfp_mod_add(gfp, t1, t1, t1);
    gfp_mont_mul(gfp, t1, t1, t1);
    gfp_mod_add(gfp, t1, t1, t1);
    gfp_mod_sub(gfp, t2, r->x, t2);
    gfp_mont_mul(gfp, t3, t2, r->y);
    gfp_mod_sub(gfp, r->y, t1, r->y);
}

void ecp_point_add(const EcGfpCtx *ctx, ECPoint *r, const WordArray *qx, const WordArray *qy)
{
    const GfpCtx *gfp = ctx->gfp;
    word_t buf[4][ECP_MAX_LEN];
    WordArray w[4] = { { buf[0], ctx->len }, { buf[1], ctx->len }, { buf[2], ctx->len }, { buf[3], ctx->len } };
    WordArray *t1 = &w[0], *t2 = &w[1], *t3 = &w[2], *t4 = &w[3];

    /* r = 0 */
    if (int_is_zero(r->x) && int_is_zero(r->y)) {
        wa_copy(qx, r->x);
        wa_copy(qy, r->y);
        wa_copy(gfp->mont_one, r->z);
        return;
    }

    /* Q = 0 */
    if (int_is_zero(qx) && int_is_zero(qy)) {
        return;
    }

    /* t1 = qx * Z^2 - X, t2 = qy * Z^3 - Y */
    gfp_mont_mul(gfp, r->z, r->z, t2);
    gfp_mont_mul(gfp, qx, t2, t1);
    gfp_mod_sub(gfp, t1, r->x, t1);
    gfp_mont_mul(gfp, t2, r->z, t2);
    gfp_mont_mul(gfp, qy, t2, t2);
    gfp_mod_sub(gfp, t2, r->y, t2);

    if (int_is_zero(t1)) {
        /* r = Q або r = -Q */
        if (int_is_zero(t2)) {
            ecp_point_double(ctx, r);
        }
        else {
            ec_point_zero(r);
        }
        return;
    }

    /* t3 = X * t1^2, t4 = t1^3 */
    gfp_mont_mul(gfp, t1, t1, t3);
    gfp_mont_mul(gfp, t1, t3, t4);
    gfp_mont_mul(gfp, r->x, t3, t3);

    /* Z' = Z * t1 */
    gfp_mont_mul(gfp, r->z, t1, r->z);

    /* X' = t2^2 - t1^3 - 2 * t3 */
    gfp_mont_mul(gfp, t2, t2, r->x);
    gfp_mod_sub(gfp, r->x, t4, r->x);
    gfp_mod_sub(gfp, r->x, t3, r->x);
    gfp_mod_sub(gfp, r->x, t3, r->x);

    /* Y' = t2 * (t3 - X') - Y * t1^3 */
    gfp_mont_mul(gfp, r->y, t4, t4);
    gfp_mod_sub(gfp, t3, r->x, t3);
    gfp_mont_mul(gfp, t2, t3, r->y);
    gfp_mod_sub(gfp, r->y, t4, r->y);
}

void ecp_points_to_affine(const EcGfpCtx *ctx, ECPoint *const *points, size_t count)
{
    const GfpCtx *gfp = ctx->gfp;
    word_t prod_buf[ECP_MAX_POINTS][ECP_MAX_LEN];
    word_t inv_buf[ECP_MAX_LEN];
    word_t z_buf[ECP_MAX_LEN];
    WordArray prod[ECP_MAX_POINTS];
    WordArray inv = { inv_buf, ctx->len };
    WordArray z = { z_buf, ctx->len };
    size_t i;

    ASSERT(count >= 1 && count <= ECP_MAX_POINTS);

    /* prod[i] = Z[0] * ... * Z[i] */
    prod[0].buf = prod_buf[0];
    prod[0].len = ctx->len;
    wa_copy(points[0]->z, &prod[0]);
    for (i = 1; i < count; i++) {
        prod[i].buf = prod_buf[i];
        prod[i].len = ctx->len;
        gfp_mont_mul(gfp, &prod[i - 1], points[i]->z, &prod[i]);
    }

    /* inv = (Z[0] * ... * Z[count - 1])^(-1) у поданні Монтгомері */
    gfp_mod_inv(gfp, &prod[count - 1], &inv);
    gfp_mont_mul(gfp, &inv, gfp->mont_r2, &inv);
    gfp_mont_mul(gfp, &inv, gfp->mont_r2, &inv);

    for (i = count; i-- > 0;) {
        /* z = Z[i]^(-1), inv = (Z[0] * ... * Z[i - 1])^(-1) */
        if (i == 0) {
            wa_copy(&inv, &z);
        }
        else {
            gfp_mont_mul(gfp, &inv, &prod[i - 1], &z);
            gfp_mont_mul(gfp, &inv, points[i]->z, &inv);
        }

        gfp_mont_mul(gfp, points[i]->y, &z, points[i]->y);
        gfp_mont_mul(gfp, &z, &z, &z);
        gfp_mont_mul(gfp, points[i]->x, &z, points[i]->x);
        gfp_mont_mul(gfp, points[i]->y, &z, points[i]->y);
        wa_copy(gfp->mont_one, points[i]->z);
    }
}
