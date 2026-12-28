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

#ifndef UAPKIC_EC_MUL_INTERNAL_H
#define UAPKIC_EC_MUL_INTERNAL_H

#include "ec-internal.h"

#ifdef  __cplusplus
extern "C" {
#endif

/*
 * Множення точок однакове для кривих над GF(p) і GF(2^m). Число записується цифрами від -15 до 15, усі вони непарні:
 *     k | 1 = 16^n + d[n - 1] * 16^(n - 1) + ... + d[1] * 16 + d[0].
 * Тому на кожну цифру припадає одне додавання, хоч би яким було k, а таблиця містить лише непарні кратні точки.
 */

/* Таблиця кратних точки P: рядок i містить 16^i * (P, 3P, 5P, ..., 15P), після останнього рядка - 16^rows * P */
struct EcPrecomp_st {
    size_t rows;
    size_t len;         /* Довжина координати в словах */
    word_t *points;     /* Координати x і y усіх точок поспіль */
};

int ec_precomp_alloc(const EcParamsCtx *params, const ECPoint *p, size_t rows, EcPrecomp **precomp);
void ec_precomp_free(EcPrecomp *precomp);

/*
 * r = k * P, r = k * Q: послідовність дій і звернень до пам'яті не залежить від k.
 * P - базова точка, k менше за її порядок; для Q число k має не більше k_bits біт.
 */
int ec_mul_base(const EcParamsCtx *params, const WordArray *k, ECPoint *r);
int ec_mul_point(const EcParamsCtx *params, const ECPoint *q, const WordArray *k, size_t k_bits, ECPoint *r);

/* r = k * P + n * Q для перевірки підпису: k і n відкриті, їх довжина - довжина порядку базової точки */
int ec_mul_verify(const EcParamsCtx *params, const WordArray *k, const EcPrecomp *q, const WordArray *n, ECPoint *r);

#ifdef  __cplusplus
}
#endif

#endif
