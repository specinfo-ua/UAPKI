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

#define FILE_MARKER "uapkic/ec-mul-internal.c"

#include <string.h>
#include "ec-mul-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"

/* Точок у рядку таблиці */
#define ROW_POINTS 8

/* Дії з точками у внутрішньому поданні кривої (math-ecp-internal.h, math-ec2m-internal.h) */
static void point_load(const EcParamsCtx *params, const ECPoint *p, ECPoint *r)
{
    if (params->ec_field == EC_FIELD_PRIME) {
        ecp_point_load(params->ecp, p, r);
    }
    else {
        ec_point_copy(p, r);
    }
}

/* z = 1: координати x і y вже афінні */
static void point_set_affine(const EcParamsCtx *params, ECPoint *r)
{
    if (params->ec_field == EC_FIELD_PRIME) {
        wa_copy(params->ecp->gfp->mont_one, r->z);
    }
    else {
        wa_one(r->z);
    }
}

static void point_double(const EcParamsCtx *params, ECPoint *r)
{
    if (params->ec_field == EC_FIELD_PRIME) {
        ecp_point_double(params->ecp, r);
    }
    else {
        ec2m_point_double(params->ec2m, r);
    }
}

/* r = r + (q->x, q->y) */
static void point_add(const EcParamsCtx *params, ECPoint *r, const ECPoint *q)
{
    if (params->ec_field == EC_FIELD_PRIME) {
        ecp_point_add(params->ecp, r, q->x, q->y);
    }
    else {
        ec2m_point_add(params->ec2m, r, q->x, q->y);
    }
}

/* y точки -(x, y) */
static void point_neg_y(const EcParamsCtx *params, const WordArray *x, const WordArray *y, WordArray *out)
{
    if (params->ec_field == EC_FIELD_PRIME) {
        int_sub(params->ecp->gfp->p, y, out);
    }
    else {
        gf2m_mod_add(x, y, out);
    }
}

static void points_to_affine(const EcParamsCtx *params, ECPoint *const *points, size_t count)
{
    if (params->ec_field == EC_FIELD_PRIME) {
        ecp_points_to_affine(params->ecp, points, count);
    }
    else {
        ec2m_points_to_affine(params->ec2m, points, count);
    }
}

/* Результат множення: афінна точка у звичайному поданні */
static void point_store(const EcParamsCtx *params, ECPoint *r)
{
    points_to_affine(params, &r, 1);
    if (params->ec_field == EC_FIELD_PRIME) {
        ecp_point_store(params->ecp, r);
    }
}

static void precomp_write(EcPrecomp *t, size_t index, const ECPoint *p)
{
    memcpy(t->points + 2 * t->len * index, p->x->buf, t->len * sizeof(word_t));
    memcpy(t->points + 2 * t->len * index + t->len, p->y->buf, t->len * sizeof(word_t));
}

static void precomp_read(const EcPrecomp *t, size_t index, ECPoint *p)
{
    memcpy(p->x->buf, t->points + 2 * t->len * index, t->len * sizeof(word_t));
    memcpy(p->y->buf, t->points + 2 * t->len * index + t->len, t->len * sizeof(word_t));
}

/* q = d * 16^row * P, де d = 2 * digit - 15. З таблиці читаються всі точки рядка, щоб адреси звернень
   не залежали від digit */
static void precomp_select(const EcParamsCtx *params, const EcPrecomp *t, size_t row, word_t digit, ECPoint *q)
{
    const word_t *point = t->points + 2 * t->len * ROW_POINTS * row;
    const word_t is_negative = 1 - (digit >> 3);
    const word_t index = (digit ^ ((word_t)0 - is_negative)) & (ROW_POINTS - 1);
    word_t i;

    wa_zero(q->x);
    wa_zero(q->y);
    for (i = 0; i < ROW_POINTS; i++) {
        words_select(i == index, q->x->buf, point, t->len, q->x->buf);
        words_select(i == index, q->y->buf, point + t->len, t->len, q->y->buf);
        point += 2 * t->len;
    }

    point_neg_y(params, q->x, q->y, q->z);
    words_select(is_negative, q->y->buf, q->z->buf, t->len, q->y->buf);
}

void ec_precomp_free(EcPrecomp *precomp)
{
    if (precomp != NULL) {
        free(precomp->points);
        free(precomp);
    }
}

int ec_precomp_alloc(const EcParamsCtx *params, const ECPoint *p, size_t rows, EcPrecomp **precomp)
{
    const size_t len = ec_field_len(params);
    EcPrecomp *t = NULL;
    ECPoint *odd[ROW_POINTS + 1] = { NULL };
    ECPoint *twice = NULL;
    size_t row, i;
    int ret = RET_OK;

    CALLOC_CHECKED(t, sizeof(EcPrecomp));
    t->rows = rows;
    t->len = len;
    MALLOC_CHECKED(t->points, (ROW_POINTS * rows + 1) * 2 * len * sizeof(word_t));
    CHECK_NOT_NULL(twice = ec_point_alloc(len));
    for (i = 0; i <= ROW_POINTS; i++) {
        CHECK_NOT_NULL(odd[i] = ec_point_alloc(len));
    }

    point_load(params, p, odd[0]);
    for (row = 0; row < rows; row++) {
        /* odd = P, 3P, 5P, ..., 15P, 16P, де P - перша точка рядка */
        ec_point_copy(odd[0], twice);
        point_double(params, twice);
        points_to_affine(params, &twice, 1);
        for (i = 1; i < ROW_POINTS; i++) {
            ec_point_copy(odd[i - 1], odd[i]);
            point_add(params, odd[i], twice);
        }
        ec_point_copy(odd[ROW_POINTS - 1], odd[ROW_POINTS]);
        point_add(params, odd[ROW_POINTS], odd[0]);
        points_to_affine(params, odd + 1, ROW_POINTS);

        for (i = 0; i < ROW_POINTS; i++) {
            precomp_write(t, ROW_POINTS * row + i, odd[i]);
        }
        ec_point_copy(odd[ROW_POINTS], odd[0]);
    }
    precomp_write(t, ROW_POINTS * rows, odd[0]);

    *precomp = t;
    t = NULL;

cleanup:

    ec_precomp_free(t);
    ec_point_free(twice);
    for (i = 0; i <= ROW_POINTS; i++) {
        ec_point_free(odd[i]);
    }

    return ret;
}

/* r = k * P, k має не більше 4 * digits біт. У повній таблиці (рядок на кожну цифру) множення на 16^i уже виконані,
   з одним рядком - чотири подвоєння на цифру */
static int ec_mul(const EcParamsCtx *params, const EcPrecomp *t, const WordArray *k, size_t digits, ECPoint *r)
{
    const size_t len = ec_field_len(params);
    const bool full_table = (t->rows > 1);
    ECPoint *q = NULL;
    ECPoint *even = NULL;
    word_t digit, is_even;
    size_t i, j;
    int ret = RET_OK;

    CHECK_NOT_NULL(q = ec_point_alloc(len));
    CHECK_NOT_NULL(even = ec_point_alloc(len));

    /* Початкова точка: 16^digits * P або P, яка стане нею після подвоєнь */
    precomp_read(t, full_table ? ROW_POINTS * digits : 0, r);
    point_set_affine(params, r);

    for (i = digits; i-- > 0;) {
        digit = 0;
        for (j = 4; j > 0; j--) {
            digit = (digit << 1) | (word_t)int_get_bit(k, 4 * i + j);
            if (!full_table) {
                point_double(params, r);
            }
        }
        precomp_select(params, t, full_table ? i : 0, digit, q);
        point_add(params, r, q);
    }

    /* Обчислено (k | 1) * P; для парного k відняти P: цифра 7 - це множник -1 */
    is_even = 1 - (word_t)int_get_bit(k, 0);
    precomp_select(params, t, 0, 7, q);
    ec_point_copy(r, even);
    point_add(params, even, q);
    words_select(is_even, r->x->buf, even->x->buf, len, r->x->buf);
    words_select(is_even, r->y->buf, even->y->buf, len, r->y->buf);
    words_select(is_even, r->z->buf, even->z->buf, len, r->z->buf);

    point_store(params, r);

cleanup:

    ec_point_free(q);
    ec_point_free(even);

    return ret;
}

int ec_mul_base(const EcParamsCtx *params, const WordArray *k, ECPoint *r)
{
    return ec_mul(params, params->base, k, (int_bit_len(params->n) + 3) / 4, r);
}

int ec_mul_point(const EcParamsCtx *params, const ECPoint *q, const WordArray *k, size_t k_bits, ECPoint *r)
{
    EcPrecomp *t = NULL;
    int ret = RET_OK;

    DO(ec_precomp_alloc(params, q, 1, &t));
    DO(ec_mul(params, t, k, (k_bits + 3) / 4, r));

cleanup:

    ec_precomp_free(t);

    return ret;
}

int ec_mul_verify(const EcParamsCtx *params, const WordArray *k, const EcPrecomp *q, const WordArray *n, ECPoint *r)
{
    int *k_naf = NULL;
    int *n_naf = NULL;
    ECPoint *t = NULL;
    size_t i;
    int ret = RET_OK;

    CHECK_PARAM(k->len == n->len);
    CHECK_NOT_NULL(t = ec_point_alloc(ec_field_len(params)));

    /* Цифри NAF ширини 5: нульові або непарні від -15 до 15 */
    DO(int_get_naf(k, 5, &k_naf));
    DO(int_get_naf(n, 5, &n_naf));

    ec_point_zero(r);
    for (i = k->len * WORD_BIT_LENGTH + 1; i-- > 0;) {
        point_double(params, r);
        if (k_naf[i] != 0) {
            precomp_select(params, params->base, 0, (word_t)(k_naf[i] + 15) / 2, t);
            point_add(params, r, t);
        }
        if (n_naf[i] != 0) {
            precomp_select(params, q, 0, (word_t)(n_naf[i] + 15) / 2, t);
            point_add(params, r, t);
        }
    }

    point_store(params, r);

cleanup:

    free(k_naf);
    free(n_naf);
    ec_point_free(t);

    return ret;
}
