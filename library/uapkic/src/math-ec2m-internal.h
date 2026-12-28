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

#ifndef UAPKIC_MATH_EC2M_H
#define UAPKIC_MATH_EC2M_H

#include <stdbool.h>

#include "math-ec-point-internal.h"
#include "math-gf2m-internal.h"

#ifdef  __cplusplus
extern "C" {
#endif

/* Крива y^2 + x * y = x^3 + a * x^2 + b над GF(2^m) */
typedef struct EcGf2mCtx_st {
    Gf2mCtx *gf2m;
    size_t a;               /* 0 або 1 */
    WordArray *b;
    size_t len;             /* Довжина координати в словах */
} EcGf2mCtx;

/* f - степені ненульових членів многочлена, f_len = 3 або 5 */
EcGf2mCtx *ec2m_alloc(const int *f, size_t f_len, size_t a, const WordArray *b);
void ec2m_free(EcGf2mCtx *ctx);

bool ec2m_is_on_curve(const EcGf2mCtx *ctx, const WordArray *px, const WordArray *py);

/*
 * Точки у функціях нижче - у координатах Лопеса - Дахаба (x = X / Z, y = Y / Z^2).
 * Точка на нескінченності: X = Y = 0.
 */

/* r = 2 * r */
void ec2m_point_double(const EcGf2mCtx *ctx, ECPoint *r);

/* r = r + (qx, qy) */
void ec2m_point_add(const EcGf2mCtx *ctx, ECPoint *r, const WordArray *qx, const WordArray *qy);

/* Приводить до Z = 1 від однієї до EC2M_MAX_POINTS точок з одним оберненням у полі */
#define EC2M_MAX_POINTS 8
void ec2m_points_to_affine(const EcGf2mCtx *ctx, ECPoint *const *points, size_t count);

#ifdef  __cplusplus
}
#endif

#endif
