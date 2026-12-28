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

#ifndef UAPKIC_MATH_ECP_H
#define UAPKIC_MATH_ECP_H

#include <stdbool.h>

#include "math-ec-point-internal.h"
#include "math-gfp-internal.h"

#ifdef  __cplusplus
extern "C" {
#endif

/* Крива y^2 = x^3 + a * x + b над GF(p) */
typedef struct EcGfpCtx_st {
    GfpCtx *gfp;
    WordArray *a;
    WordArray *b;
    WordArray *a_mont;      /* a * R mod p */
    bool a_equal_minus_3;
    size_t len;             /* Довжина координати в словах */
} EcGfpCtx;

/* p, a, b - однакової довжини, не більше 521 біта */
EcGfpCtx *ecp_alloc(const WordArray *p, const WordArray *a, const WordArray *b);
void ecp_free(EcGfpCtx *ctx);

bool ecp_is_on_curve(const EcGfpCtx *ctx, const WordArray *px, const WordArray *py);

/*
 * Точки у функціях нижче - у координатах Якобі (x = X / Z^2, y = Y / Z^3), координати помножені на R (поле у поданні
 * Монтгомері). Точка на нескінченності: X = Y = 0. ecp_point_load переводить афінну точку в це подання,
 * ecp_point_store - назад, якщо Z = 1.
 */
void ecp_point_load(const EcGfpCtx *ctx, const ECPoint *p, ECPoint *r);
void ecp_point_store(const EcGfpCtx *ctx, ECPoint *r);

/* r = 2 * r */
void ecp_point_double(const EcGfpCtx *ctx, ECPoint *r);

/* r = r + (qx, qy) */
void ecp_point_add(const EcGfpCtx *ctx, ECPoint *r, const WordArray *qx, const WordArray *qy);

/* Приводить до Z = 1 від однієї до ECP_MAX_POINTS точок з одним оберненням у полі */
#define ECP_MAX_POINTS 8
void ecp_points_to_affine(const EcGfpCtx *ctx, ECPoint *const *points, size_t count);

#ifdef  __cplusplus
}
#endif

#endif
