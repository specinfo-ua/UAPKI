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

#define FILE_MARKER "uapkic/math-ec2m-internal.c"

#include "math-ec2m-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"

EcGf2mCtx *ec2m_alloc(const int *f, size_t f_len, size_t a, const WordArray *b)
{
    EcGf2mCtx *ctx = NULL;
    int ret = RET_OK;

    CHECK_PARAM(f != NULL);
    CHECK_PARAM(b != NULL);
    CHECK_PARAM(f[0] % 2 == 1);

    CALLOC_CHECKED(ctx, sizeof(EcGf2mCtx));
    CHECK_NOT_NULL(ctx->gf2m = gf2m_alloc(f, f_len));
    ctx->len = ctx->gf2m->len;
    ctx->a = a;
    CHECK_NOT_NULL(ctx->b = wa_copy_with_alloc(b));
    DO(wa_change_len(ctx->b, ctx->len));

cleanup:

    if (ret != RET_OK) {
        ec2m_free(ctx);
        ctx = NULL;
    }

    return ctx;
}

void ec2m_free(EcGf2mCtx *ctx)
{
    if (ctx != NULL) {
        gf2m_free(ctx->gf2m);
        wa_free(ctx->b);
        free(ctx);
    }
}

bool ec2m_is_on_curve(const EcGf2mCtx *ctx, const WordArray *px, const WordArray *py)
{
    const Gf2mCtx *gf2m = ctx->gf2m;
    word_t buf[2][GF2M_MAX_LEN];
    WordArray t1 = { buf[0], ctx->len };
    WordArray t2 = { buf[1], ctx->len };

    ASSERT(ctx->len == px->len);
    ASSERT(ctx->len == py->len);

    /* y^2 + x * y = x^3 + a * x^2 + b */
    gf2m_mod_add(px, py, &t1);
    gf2m_mod_mul(gf2m, &t1, py, &t1);
    gf2m_mod_sqr(gf2m, px, &t2);
    if (ctx->a == 1) {
        gf2m_mod_add(&t1, &t2, &t1);
    }
    gf2m_mod_mul(gf2m, px, &t2, &t2);
    gf2m_mod_add(&t1, &t2, &t1);

    return int_equals(&t1, ctx->b);
}

void ec2m_point_double(const EcGf2mCtx *ctx, ECPoint *r)
{
    const Gf2mCtx *gf2m = ctx->gf2m;
    word_t buf[2][GF2M_MAX_LEN];
    WordArray w[2] = { { buf[0], ctx->len }, { buf[1], ctx->len } };
    WordArray *t1 = &w[0], *t2 = &w[1];

    if (int_is_zero(r->x)) {
        ec_point_zero(r);
        return;
    }

    /* Z' = X^2 * Z^2, t2 = b * Z^4 */
    gf2m_mod_sqr(gf2m, r->x, t1);
    gf2m_mod_sqr(gf2m, r->z, r->z);
    gf2m_mod_sqr(gf2m, r->z, t2);
    gf2m_mod_mul(gf2m, t2, ctx->b, t2);
    gf2m_mod_mul(gf2m, t1, r->z, r->z);

    /* X' = X^4 + b * Z^4 */
    gf2m_mod_sqr(gf2m, t1, t1);
    gf2m_mod_add(t1, t2, r->x);

    /* Y' = b * Z^4 * Z' + X' * (a * Z' + Y^2 + b * Z^4) */
    gf2m_mod_sqr(gf2m, r->y, t1);
    gf2m_mod_add(t1, t2, t1);
    if (ctx->a == 1) {
        gf2m_mod_add(t1, r->z, t1);
    }
    gf2m_mod_mul(gf2m, r->x, t1, t1);
    gf2m_mod_mul(gf2m, r->z, t2, r->y);
    gf2m_mod_add(r->y, t1, r->y);
}

void ec2m_point_add(const EcGf2mCtx *ctx, ECPoint *r, const WordArray *qx, const WordArray *qy)
{
    const Gf2mCtx *gf2m = ctx->gf2m;
    word_t buf[3][GF2M_MAX_LEN];
    WordArray w[3] = { { buf[0], ctx->len }, { buf[1], ctx->len }, { buf[2], ctx->len } };
    WordArray *t1 = &w[0], *t2 = &w[1], *t3 = &w[2];

    /* Q = 0 */
    if (int_is_zero(qx) && int_is_zero(qy)) {
        return;
    }

    /* r = 0 */
    if (int_is_zero(r->x) && int_is_zero(r->y)) {
        wa_copy(qx, r->x);
        wa_copy(qy, r->y);
        wa_one(r->z);
        return;
    }

    /* t1 = qy * Z^2 + Y, t2 = qx * Z + X */
    gf2m_mod_sqr(gf2m, r->z, t1);
    gf2m_mod_mul(gf2m, qy, t1, t1);
    gf2m_mod_add(t1, r->y, t1);
    gf2m_mod_mul(gf2m, qx, r->z, t2);
    gf2m_mod_add(t2, r->x, t2);

    if (int_is_zero(t2)) {
        /* r = Q або r = -Q */
        if (int_is_zero(t1)) {
            ec2m_point_double(ctx, r);
        }
        else {
            ec_point_zero(r);
        }
        return;
    }

    /* t3 = t2 * Z, Z' = t3^2 */
    gf2m_mod_mul(gf2m, t2, r->z, t3);
    gf2m_mod_sqr(gf2m, t3, r->z);

    /* X' = t1^2 + t3 * (t1 + t2^2 + a * t3) */
    gf2m_mod_sqr(gf2m, t2, t2);
    gf2m_mod_add(t1, t2, t2);
    if (ctx->a == 1) {
        gf2m_mod_add(t2, t3, t2);
    }
    gf2m_mod_mul(gf2m, t3, t2, t2);
    gf2m_mod_sqr(gf2m, t1, r->x);
    gf2m_mod_add(r->x, t2, r->x);

    /* Y' = (t1 * t3 + Z') * (qx * Z' + X') + (qx + qy) * Z'^2 */
    gf2m_mod_add(qx, qy, t2);
    gf2m_mod_sqr(gf2m, r->z, r->y);
    gf2m_mod_mul(gf2m, t2, r->y, r->y);
    gf2m_mod_mul(gf2m, qx, r->z, t2);
    gf2m_mod_add(t2, r->x, t2);
    gf2m_mod_mul(gf2m, t3, t1, t1);
    gf2m_mod_add(t1, r->z, t1);
    gf2m_mod_mul(gf2m, t1, t2, t1);
    gf2m_mod_add(t1, r->y, r->y);
}

void ec2m_points_to_affine(const EcGf2mCtx *ctx, ECPoint *const *points, size_t count)
{
    const Gf2mCtx *gf2m = ctx->gf2m;
    word_t prod_buf[EC2M_MAX_POINTS][GF2M_MAX_LEN];
    word_t inv_buf[GF2M_MAX_LEN];
    word_t z_buf[GF2M_MAX_LEN];
    WordArray prod[EC2M_MAX_POINTS];
    WordArray inv = { inv_buf, ctx->len };
    WordArray z = { z_buf, ctx->len };
    size_t i;

    ASSERT(count >= 1 && count <= EC2M_MAX_POINTS);

    /* prod[i] = Z[0] * ... * Z[i] */
    prod[0].buf = prod_buf[0];
    prod[0].len = ctx->len;
    wa_copy(points[0]->z, &prod[0]);
    for (i = 1; i < count; i++) {
        prod[i].buf = prod_buf[i];
        prod[i].len = ctx->len;
        gf2m_mod_mul(gf2m, &prod[i - 1], points[i]->z, &prod[i]);
    }

    gf2m_mod_inv(gf2m, &prod[count - 1], &inv);

    for (i = count; i-- > 0;) {
        /* z = Z[i]^(-1), inv = (Z[0] * ... * Z[i - 1])^(-1) */
        if (i == 0) {
            wa_copy(&inv, &z);
        }
        else {
            gf2m_mod_mul(gf2m, &inv, &prod[i - 1], &z);
            gf2m_mod_mul(gf2m, &inv, points[i]->z, &inv);
        }

        gf2m_mod_mul(gf2m, points[i]->x, &z, points[i]->x);
        gf2m_mod_sqr(gf2m, &z, &z);
        gf2m_mod_mul(gf2m, points[i]->y, &z, points[i]->y);
        wa_one(points[i]->z);
    }
}
