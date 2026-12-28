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

#ifndef UAPKIC_MATH_GFP_H
#define UAPKIC_MATH_GFP_H

#include <stdbool.h>

#include "word-internal.h"

#ifdef  __cplusplus
extern "C" {
#endif

typedef struct GfpCtx_st {
    WordArray *p;
    WordArray *one;
    WordArray *two;
    /* Множення Монтгомері, R = 2^(бітова довжина слова * p->len) */
    word_t mont_n0;         /* -p^(-1) mod 2^(довжина слова) */
    WordArray *mont_one;    /* R mod p */
    WordArray *mont_r2;     /* R^2 mod p */
} GfpCtx;

/* Модуль p непарний, не довший за 8192 біти */
GfpCtx *gfp_alloc(const WordArray *p);
void gfp_mod_add(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out);
void gfp_mod_sub(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out);
void gfp_mod_mul(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out);
void gfp_mod_sqr(const GfpCtx *ctx, const WordArray *a, WordArray *out);
/* out = a * b / R mod p: удвічі швидше за gfp_mod_mul, якщо всі числа зберігати помноженими на R */
void gfp_mont_mul(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out);
/* out = a mod p; a - не довше ніж подвоєна довжина p. Час не залежить від значень */
void gfp_mod(const GfpCtx *ctx, const WordArray *a, WordArray *out);
/* out = a^(-1) mod p, p просте; час не залежить від значення a */
void gfp_mod_inv(const GfpCtx *ctx, const WordArray *a, WordArray *out);
/* out = a^x mod p; час залежить лише від бітової довжини x */
void gfp_mod_pow(const GfpCtx *ctx, const WordArray *a, const WordArray *x, WordArray *out);

/**
 * Обчислює один із квадратних коренів елемента поля GF(p).
 *
 * @param a елемент поля
 * @param out масив для a^(1/2) (mod p)
 *
 * @return чи можна отримати корінь
 */
bool gfp_mod_sqrt(const GfpCtx *ctx, const WordArray *a, WordArray *out);

void gfp_free(GfpCtx *ctx);

#ifdef  __cplusplus
}
#endif

#endif
