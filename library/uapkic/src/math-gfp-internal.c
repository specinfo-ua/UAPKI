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

#define FILE_MARKER "uapkic/math-gfp-internal.c"

#include "math-gfp-internal.h"
#include "math-int-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

/*
 * Множення Монтгомері: добуток за непарним модулем без ділення, R = 2^(бітова довжина слова * n).
 * Числа зберігаються у звичайному поданні: gfp_mod_mul множить двічі (a * b / R, потім на R^2 mod p).
 * Додавання, віднімання, множення і піднесення до степеня не мають розгалужень і звернень до пам'яті,
 * які залежать від значень: серед них є таємні.
 */
#define GFP_MONT_MAX_LEN (8192 / WORD_BIT_LENGTH)

/* Добуток двох слів: молодше слово повертається, старше - у hi */
static word_t mul_wide(word_t a, word_t b, word_t *hi)
{
#if defined(ARCH64) && defined(__SIZEOF_INT128__)
    const unsigned __int128 r = (unsigned __int128)a * b;
    *hi = (word_t)(r >> 64);
    return (word_t)r;
#elif defined(ARCH64) && defined(_MSC_VER) && defined(_M_X64)
    return _umul128(a, b, hi);
#else
    const word_t a_lo = WORD_LO(a), a_hi = WORD_HI(a), b_lo = WORD_LO(b), b_hi = WORD_HI(b);
    const word_t ab_mid = a_hi * b_lo, ba_mid = b_hi * a_lo, ab_lo = a_lo * b_lo;
    const word_t carry = WORD_HI(WORD_LO(ab_mid) + WORD_LO(ba_mid) + WORD_HI(ab_lo));
    *hi = a_hi * b_hi + WORD_HI(ab_mid) + WORD_HI(ba_mid) + carry;
    return (ab_mid << HALF_WORD_BIT_LENGTH) + (ba_mid << HALF_WORD_BIT_LENGTH) + ab_lo;
#endif
}

#if defined(_MSC_VER)
#define FORCE_INLINE static __forceinline
#else
#define FORCE_INLINE static inline __attribute__((always_inline))
#endif

/* out = a * b / R mod p; a, b < R, n <= GFP_MONT_MAX_LEN */
FORCE_INLINE void mont_mul_n(const word_t *p, size_t n, word_t n0, const word_t *a, const word_t *b, word_t *out)
{
    word_t t[GFP_MONT_MAX_LEN + 2];
    word_t d[GFP_MONT_MAX_LEN];
    word_t hi, lo, c, m, s;
    size_t i, j;

    memset(t, 0, (n + 2) * sizeof(word_t));

    for (i = 0; i < n; i++) {
        /* t += a * b[i] */
        c = 0;
        for (j = 0; j < n; j++) {
            lo = mul_wide(a[j], b[i], &hi);
            lo += t[j];
            hi += (lo < t[j]);
            lo += c;
            hi += (lo < c);
            t[j] = lo;
            c = hi;
        }
        s = t[n] + c;
        t[n + 1] = (s < c);
        t[n] = s;

        /* t = (t + m * p) / 2^(довжина слова): m таке, що молодше слово суми нульове */
        m = t[0] * n0;
        lo = mul_wide(m, p[0], &hi);
        lo += t[0];
        c = hi + (lo < t[0]);
        for (j = 1; j < n; j++) {
            lo = mul_wide(m, p[j], &hi);
            lo += t[j];
            hi += (lo < t[j]);
            lo += c;
            hi += (lo < c);
            t[j - 1] = lo;
            c = hi;
        }
        s = t[n] + c;
        t[n - 1] = s;
        t[n] = t[n + 1] + (s < c);
    }

    /* t < R + p: якщо t >= p, результат t - p */
    c = 0;
    for (j = 0; j < n; j++) {
        s = t[j] - p[j];
        d[j] = s - c;
        c = (t[j] < p[j]) | (s < c);
    }
    words_select((t[n] != 0) | (c == 0), t, d, n, out);
}

/* Для полів кривих (256, 384, 521 біт) довжина стала: компілятор розгортає цикли вбудованої mont_mul_n,
   це прискорює криві в 1,7 раза */
static void mont_mul(const word_t *p, size_t n, word_t n0, const word_t *a, const word_t *b, word_t *out)
{
    switch (n * WORD_BIT_LENGTH) {
    case 256:
        mont_mul_n(p, 256 / WORD_BIT_LENGTH, n0, a, b, out);
        break;
    case 384:
        mont_mul_n(p, 384 / WORD_BIT_LENGTH, n0, a, b, out);
        break;
    case 576:
        mont_mul_n(p, 576 / WORD_BIT_LENGTH, n0, a, b, out);
        break;
    default:
        mont_mul_n(p, n, n0, a, b, out);
        break;
    }
}

GfpCtx *gfp_alloc(const WordArray *p)
{
    GfpCtx *ctx = NULL;
    WordArray *rr = NULL;
    word_t inv;
    int i;
    int ret = RET_OK;

    CHECK_PARAM(p != NULL);
    CHECK_PARAM((p->buf[0] & 1) == 1);
    CHECK_PARAM(int_bit_len(p) > 1);
    CHECK_PARAM(p->len <= GFP_MONT_MAX_LEN);

    CALLOC_CHECKED(ctx, sizeof(GfpCtx));
    CHECK_NOT_NULL(ctx->p = wa_copy_with_alloc(p));
    CHECK_NOT_NULL(ctx->one = wa_alloc_with_one(p->len));
    CHECK_NOT_NULL(ctx->two = wa_alloc_with_zero(p->len));
    ctx->two->buf[0] = 2;

    /* mont_n0 = -p^(-1) mod 2^(довжина слова), метод Ньютона */
    inv = p->buf[0];
    for (i = 0; i < 6; i++) {
        inv *= 2 - p->buf[0] * inv;
    }
    ctx->mont_n0 = (word_t)0 - inv;

    /* mont_one = R mod p, mont_r2 = R^2 mod p */
    CHECK_NOT_NULL(ctx->mont_one = wa_alloc_with_zero(p->len));
    CHECK_NOT_NULL(rr = wa_alloc_with_zero(2 * p->len));
    rr->buf[p->len] = 1;
    int_div(rr, p, NULL, ctx->mont_one);
    int_mul(ctx->mont_one, ctx->mont_one, rr);
    CHECK_NOT_NULL(ctx->mont_r2 = wa_alloc_with_zero(p->len));
    int_div(rr, p, NULL, ctx->mont_r2);

cleanup:

    wa_free_private(rr);
    if (ret != RET_OK) {
        gfp_free(ctx);
        ctx = NULL;
    }

    return ctx;
}

void gfp_mod_add(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out)
{
    word_t t[GFP_MONT_MAX_LEN];
    WordArray sub = { t, ctx->p->len };
    word_t carry;
    int borrow;

    ASSERT(a->len == ctx->p->len);

    carry = int_add(a, b, out);
    borrow = int_sub(out, ctx->p, &sub);

    words_select(carry | (borrow == 0), out->buf, t, out->len, out->buf);
}

void gfp_mod_sub(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out)
{
    word_t t[GFP_MONT_MAX_LEN];
    WordArray sum = { t, ctx->p->len };
    int borrow;

    ASSERT(a->len == ctx->p->len);

    borrow = int_sub(a, b, out);
    int_add(out, ctx->p, &sum);

    words_select(borrow != 0, out->buf, t, out->len, out->buf);
}

void gfp_mod_mul(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out)
{
    word_t t[GFP_MONT_MAX_LEN];

    ASSERT(a->len == ctx->p->len);
    ASSERT(b->len == ctx->p->len);
    ASSERT(out->len == ctx->p->len);

    mont_mul(ctx->p->buf, a->len, ctx->mont_n0, a->buf, b->buf, t);
    mont_mul(ctx->p->buf, a->len, ctx->mont_n0, t, ctx->mont_r2->buf, out->buf);
}

void gfp_mod_sqr(const GfpCtx *ctx, const WordArray *a, WordArray *out)
{
    gfp_mod_mul(ctx, a, a, out);
}

void gfp_mont_mul(const GfpCtx *ctx, const WordArray *a, const WordArray *b, WordArray *out)
{
    ASSERT(a->len == ctx->p->len);
    ASSERT(b->len == ctx->p->len);
    ASSERT(out->len == ctx->p->len);

    mont_mul(ctx->p->buf, a->len, ctx->mont_n0, a->buf, b->buf, out->buf);
}

void gfp_mod(const GfpCtx *ctx, const WordArray *a, WordArray *out)
{
    const size_t n = ctx->p->len;
    word_t t[2 * GFP_MONT_MAX_LEN];
    WordArray lo = { t, n };
    WordArray hi = { t + n, n };

    ASSERT(a->len <= 2 * n);

    memset(t, 0, 2 * n * sizeof(word_t));
    memcpy(t, a->buf, a->len * sizeof(word_t));

    /* a = hi * R + lo; множення на R^2 дає hi * R mod p і, разом із множенням на 1, lo mod p */
    gfp_mont_mul(ctx, &hi, ctx->mont_r2, &hi);
    gfp_mod_mul(ctx, &lo, ctx->one, &lo);
    gfp_mod_add(ctx, &hi, &lo, out);

    secure_zero(t, 2 * n * sizeof(word_t));
}

void gfp_mod_pow(const GfpCtx *ctx, const WordArray *a, const WordArray *x, WordArray *out)
{
    const size_t n = ctx->p->len;
    const word_t *p = ctx->p->buf;
    const word_t n0 = ctx->mont_n0;
    word_t table[16][GFP_MONT_MAX_LEN];
    word_t acc[GFP_MONT_MAX_LEN];
    word_t factor[GFP_MONT_MAX_LEN];
    size_t i, k, w;

    ASSERT(a->len == n);
    ASSERT(out->len == n);

    /* table[k] = a^k */
    memcpy(table[0], ctx->mont_one->buf, n * sizeof(word_t));
    mont_mul(p, n, n0, a->buf, ctx->mont_r2->buf, table[1]);
    for (k = 2; k < 16; k++) {
        mont_mul(p, n, n0, table[k - 1], table[1], table[k]);
    }

    /* На кожні 4 біти показника w - чотири квадрати і множення на a^w. З таблиці читаються всі рядки,
       щоб адреси звернень не залежали від показника */
    memcpy(acc, table[0], n * sizeof(word_t));
    memset(factor, 0, n * sizeof(word_t));
    for (i = (int_bit_len(x) + 3) / 4; i-- > 0;) {
        w = 0;
        for (k = 4; k-- > 0;) {
            mont_mul(p, n, n0, acc, acc, acc);
            w = (w << 1) | (size_t)int_get_bit(x, 4 * i + k);
        }
        for (k = 0; k < 16; k++) {
            words_select(k == w, factor, table[k], n, factor);
        }
        mont_mul(p, n, n0, acc, factor, acc);
    }
    mont_mul(p, n, n0, acc, ctx->one->buf, out->buf);

    secure_zero(table, sizeof(table));
    secure_zero(acc, sizeof(acc));
    secure_zero(factor, sizeof(factor));
}

void gfp_mod_inv(const GfpCtx *ctx, const WordArray *a, WordArray *out)
{
    word_t t[GFP_MONT_MAX_LEN];
    WordArray x = { t, ctx->p->len };

    /* Мала теорема Ферма: a^(p - 2) = a^(-1) mod p */
    int_sub(ctx->p, ctx->two, &x);
    gfp_mod_pow(ctx, a, &x, out);
}

/**
 * Генерує послідовності Люка.
 * c[0] = 2, c[1] = a, c[k] = a * c[k - 1] - b * c[k - 2] (mod p).
 *
 * @param ctx контекст простого скінченного поля
 * @param a початкове значення для генерації послідовності
 * @param b початкове значення для генерації послідовності
 * @param k номер елемента послідовності Люка
 * @param ck = c[k] (mod p)
 * @param bk = b^[k/2] (mod p)
 */
static void gfp_mod_lucas_seq(const GfpCtx *ctx, const WordArray *a, const WordArray *b,
        const WordArray *k, WordArray *ck, WordArray *bk)
{
    WordArray *b0 = NULL;
    WordArray *b1 = NULL;
    WordArray *c0 = NULL;
    WordArray *c1 = NULL;
    WordArray *t = NULL;
    int i;
    int ret = RET_OK;

    CHECK_NOT_NULL(b0 = wa_copy_with_alloc(ctx->one));
    CHECK_NOT_NULL(b1 = wa_copy_with_alloc(ctx->one));
    CHECK_NOT_NULL(c0 = wa_copy_with_alloc(ctx->two));
    CHECK_NOT_NULL(c1 = wa_copy_with_alloc(a));
    CHECK_NOT_NULL(t = wa_alloc(ctx->p->len));

    for (i = (int)int_bit_len(k) - 1; i >= 0; i--) {
        gfp_mod_mul(ctx, b0, b1, b0);
        if (int_get_bit(k, i) == 1) {
            gfp_mod_mul(ctx, b0, b, b1);
            gfp_mod_mul(ctx, c0, c1, c0);
            gfp_mod_mul(ctx, b0, a, t);
            gfp_mod_sub(ctx, c0, t, c0);
            gfp_mod_sqr(ctx, c1, c1);
            gfp_mod_add(ctx, b1, b1, t);
            gfp_mod_sub(ctx, c1, t, c1);
        } else {
            wa_copy(b0, b1);
            gfp_mod_mul(ctx, c0, c1, c1);
            gfp_mod_mul(ctx, b0, a, t);
            gfp_mod_sub(ctx, c1, t, c1);
            gfp_mod_sqr(ctx, c0, c0);
            gfp_mod_add(ctx, b0, b0, t);
            gfp_mod_sub(ctx, c0, t, c0);
        }
    }

    wa_copy(c0, ck);
    wa_copy(b0, bk);
cleanup:
    wa_free(b0);
    wa_free(b1);
    wa_free(c0);
    wa_free(c1);
    wa_free(t);
}

bool gfp_mod_sqrt(const GfpCtx *ctx, const WordArray *a, WordArray *out)
{
    ASSERT(ctx != NULL);
    ASSERT(a != NULL);
    ASSERT(out != NULL);
    ASSERT(a->len == ctx->p->len);
    ASSERT(out->len == ctx->p->len);
    int ret = RET_OK;

    size_t len = ctx->p->len;
    word_t carry;
    WordArray *b = wa_alloc(len);
    WordArray *c = wa_alloc(len);
    WordArray *d = wa_alloc(len);
    WordArray *e = wa_alloc(len);
    WordArray *k = wa_alloc(len);
    WordArray *ck = wa_alloc(len);
    bool answ = false;

    CHECK_NOT_NULL(b);
    CHECK_NOT_NULL(c);
    CHECK_NOT_NULL(d);
    CHECK_NOT_NULL(e);
    CHECK_NOT_NULL(k);
    CHECK_NOT_NULL(ck);

    if (int_is_zero(a) || int_equals(a, ctx->one)) {
        wa_copy(a, out);
        answ = true;
        goto cleanup;
    }

    if ((ctx->p->buf[0] & 3) == 3) {
        /* p = 3 (mod 4). */
        int_rshift(0, ctx->p, 2, b);
        int_add(b, ctx->one, b);
        gfp_mod_pow(ctx, a, b, c);
        gfp_mod_sqr(ctx, c, d);

        if (int_equals(d, a)) {
            wa_copy(c, out);
            answ = true;
        }
    } else if ((ctx->p->buf[0] & 7) == 5) {
        /* p = 5 (mod 8). */
        gfp_mod_add(ctx, a, a, b);
        int_rshift(0, ctx->p, 3, d);
        gfp_mod_pow(ctx, b, d, c);

        gfp_mod_sqr(ctx, c, e);
        gfp_mod_mul(ctx, e, b, e);
        gfp_mod_sub(ctx, e, ctx->one, e);
        gfp_mod_mul(ctx, e, c, e);
        gfp_mod_mul(ctx, a, e, k);
        gfp_mod_sqr(ctx, k, ck);

        if (int_equals(ck, a)) {
            wa_copy(k, out);
            answ = true;
        }
    } else {
        /* p = 1 (mod 8). */
        int_sub(ctx->p, ctx->one, e);

        carry = int_add(ctx->p, ctx->one, k);
        int_rshift(carry, k, 1, k);
        wa_copy(a, c);

        do {
            /* Генерація випадкового числа 1 < b < p. */
            DO(int_rand(ctx->p, b));

            /* d = d[k] (mod p) і ck = c^[k/2] (mod p). */
            gfp_mod_lucas_seq(ctx, b, c, k, d, ck);

            /* Якщо 1 < ck < p - 1, то a - квадратичний нелишок. */
            if ((int_cmp(ck, ctx->one) > 0) && (int_cmp(ck, e) < 0)) {
                answ = false;
                goto cleanup;
            }

            /* d = d/2 (mod p). */
            carry = 0;
            if (int_get_bit(d, 0)) {
                carry = int_add(d, ctx->p, d);
            }
            int_rshift(carry, d, 1, d);

            /* Якщо d^2 = a (mod p), то повернути результат. */
            gfp_mod_sqr(ctx, d, b);

            if (int_equals(b, a)) {
                wa_copy(d, out);
                answ = true;
                goto cleanup;
            }
        } while (true);
    }

cleanup:

    wa_free(b);
    wa_free(c);
    wa_free(d);
    wa_free(e);
    wa_free(k);
    wa_free(ck);

    return answ;
}

void gfp_free(GfpCtx *ctx)
{
    if (ctx) {
        wa_free_private(ctx->p);
        wa_free_private(ctx->mont_one);
        wa_free_private(ctx->mont_r2);
        wa_free(ctx->one);
        wa_free(ctx->two);
        free(ctx);
    }
}
