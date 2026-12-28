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

#define FILE_MARKER "uapkic/dstu8961.c"

#include <string.h>
#include "dstu8961.h"
#include "self-test-internal.h"
#include "dstu7564.h"
#include "dstu8845.h"
#include "drbg.h"
#include "byte-array-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"

/*
 * ДСТУ 8961:2019. Номери розділів і кроків у коментарях - за стандартом.
 *
 * Поліном з R/q - це n коефіцієнтів uint16_t в [0, q); там, де стандарт має на увазі
 * коефіцієнт з [-(q-1)/2, (q-1)/2], його дає centre(). Поліном з R/3 - це n коефіцієнтів
 * -1, 0, 1 типу int8_t.
 *
 * Особистий ключ, поліном r, рядок b і повідомлення - секретні. За ними немає розгалужень і
 * ними нічого не індексується: до місця в масиві доходять проходом по масиву з маскою, частка
 * від ділення на відкрите число обчислюється множенням, обернений до f знаходиться за фіксовану
 * кількість кроків ділення замість алгоритму Евкліда з 6.2.5 (обернений елемент єдиний, тому
 * результат той самий), розшифрування виконує всю роботу, яка б перевірка не була пройдена.
 * Вибірка з відхиленням показує лише те, що значення відкинуто.
 */

#define MAX_N       1471
#define MAX_SEED    64
#define RAND_CAP    8192
#define ATTEMPTS    100

typedef struct {
    int n, t, q, q_bits, c_bits;
    int seed;                       /* lambda / 8: байтів у b */
} Set;

/* Додаток А */
static const Set sets[3] = {
    {  881, 159,  7673, 13, 11, 32 },
    { 1201, 192,  9227, 14, 12, 48 },
    { 1471, 255, 12269, 14, 12, 64 }
};

/* Тестові значення стандарту: OID 0, 0, 1 та "IIT Encapsulate" із завершальним нулем, кожен байт інвертовано */
static const uint8_t test_m_kem[16] = {
    0xB6, 0xB6, 0xAB, 0xDF, 0xBA, 0x91, 0x9C, 0x9E, 0x8F, 0x8C, 0x8A, 0x93, 0x9E, 0x8B, 0x9A, 0xFF
};
static const Dstu8961Mech test_mech = { { 0, 0, 1 }, test_m_kem, sizeof(test_m_kem) };

static const Set *get_set(Dstu8961Params params)
{
    return (params >= DSTU8961_256_128 && params <= DSTU8961_512_256) ? &sets[params - 1] : NULL;
}

/* Таблиця 7.3 */
static size_t gen_key_len(const Set *s) { return (s->seed == 32) ? 32 : 64; }
static size_t rq_len(const Set *s) { return ((size_t)s->n * s->q_bits + 7) / 8; }
static size_t buffer_len(const Set *s) { return (((size_t)s->n - 1) / 2 * 3 + 7) / 8; }
static size_t mgf_len(const Set *s) { return ((size_t)s->n + 3) / 4; }
static size_t signs_len(const Set *s) { return (2 * (size_t)s->t + 7) / 8; }
static size_t r3_len(const Set *s) { return signs_len(s) + ((size_t)s->n + 15) / 16 * 2; }
static size_t c_len(const Set *s) { return (s->seed == 32) ? 32 : 64; }

/*
 * maxMsgLenBytes = bufferLenBytes - lambda / 8 - 1. Для n = 1471 - на одиницю менше: три біти
 * буфера стають двома коефіцієнтами, а 276 байтів цього режиму - це 1472 коефіцієнти, на один
 * більше, ніж їх є, тож останній байт відновлювався б не завжди.
 */
static size_t max_msg_len(const Set *s)
{
    size_t lossy = (8 * buffer_len(s) / 3 * 2 > (size_t)s->n) ? 1 : 0;
    return buffer_len(s) - s->seed - 1 - lossy;
}

size_t dstu8961_seed_size(Dstu8961Params params) { const Set *s = get_set(params); return s ? gen_key_len(s) + 32 : 0; }
size_t dstu8961_pubkey_size(Dstu8961Params params) { const Set *s = get_set(params); return s ? rq_len(s) : 0; }
size_t dstu8961_privkey_size(Dstu8961Params params) { const Set *s = get_set(params); return s ? r3_len(s) + rq_len(s) : 0; }
size_t dstu8961_ciphertext_size(Dstu8961Params params) { const Set *s = get_set(params); return s ? rq_len(s) : 0; }
size_t dstu8961_kem_size(Dstu8961Params params) { const Set *s = get_set(params); return s ? c_len(s) + rq_len(s) : 0; }
size_t dstu8961_max_msg_size(Dstu8961Params params) { const Set *s = get_set(params); return s ? max_msg_len(s) : 0; }
size_t dstu8961_rnd_size(Dstu8961Params params) { const Set *s = get_set(params); return s ? (size_t)s->seed : 0; }

/* ---- Арифметика ---- */

/* усі одиниці, якщо x != 0 */
static uint32_t nonzero(uint32_t x) { return 0u - ((x | (0u - x)) >> 31); }

/* усі одиниці, якщо a < b, для a, b < 2^31 */
static uint32_t less(uint32_t a, uint32_t b) { return 0u - ((a - b) >> 31); }

/* x mod q для будь-якого 32-бітового x */
static uint16_t reduce(const Set *s, uint32_t x)
{
    const uint32_t q = (uint32_t)s->q;
    x -= (uint32_t)(((uint64_t)x * (0xFFFFFFFFu / q)) >> 32) * q;      /* менше за 2q */
    x -= q & ~less(x, q);
    x -= q & ~less(x, q);
    return (uint16_t)x;
}

/* Коефіцієнт з [-(q-1)/2, (q-1)/2] */
static int32_t centre(const Set *s, uint16_t x)
{
    return (int32_t)x - (int32_t)((uint32_t)s->q & less((uint32_t)(s->q - 1) / 2, x));
}

/* x mod 3 як -1, 0, 1 для |x| < 2^16 */
static int8_t trit(int32_t x)
{
    uint32_t u = (uint32_t)(x + 65538);                                 /* 65538 = 3 * 21846 */
    u -= 3 * (uint32_t)(((uint64_t)u * 0xAAAAAAABu) >> 33);
    return (int8_t)((int32_t)u - 3 * (int32_t)(u >> 1));                /* 2 - це -1 */
}

/* a ^ (q - 2); показник степеня відкритий */
static uint16_t recip(const Set *s, uint16_t a)
{
    uint16_t r = 1;
    int bit;
    for (bit = 15; bit >= 0; bit--) {
        r = reduce(s, (uint32_t)r * r);
        if (((uint32_t)(s->q - 2) >> bit) & 1) {
            r = reduce(s, (uint32_t)r * a);
        }
    }
    return r;
}

/*
 * c = a * b в R/q для b з R/3 (6.2.3): звичайний добуток з 2n - 1 сум, кожна щонайбільше з n
 * чисел, менших за q, потім x^(n + k) = x^(k + 1) + x^k. В acc є місце для 2n слів.
 */
static void mul_small(const Set *s, uint16_t *c, const uint16_t *a, const int8_t *b, uint32_t *acc)
{
    const int n = s->n;
    const uint32_t q = (uint32_t)s->q;
    int i, j;

    memset(acc, 0, sizeof(uint32_t) * (size_t)(2 * n));
    for (i = 0; i < n; i++) {
        const uint32_t minus = 0u - ((uint32_t)(uint8_t)b[i] >> 7);
        const uint32_t plus = (0u - ((uint32_t)b[i] & 1)) & ~minus;
        uint32_t *row = acc + i;
        for (j = 0; j < n; j++) {
            row[j] += (a[j] & plus) + ((q - a[j]) & minus);
        }
    }
    for (i = 2 * n - 2; i >= n; i--) {
        acc[i - n + 1] += acc[i];
        acc[i - n] += acc[i];
    }
    for (i = 0; i < n; i++) {
        c[i] = reduce(s, acc[i]);
    }
}

/*
 * out = 1 / in в R/q (6.2.5) за 2n - 1 кроків ділення Д. Бернштейна та Б.-Й. Янга
 * ("Fast constant-time gcd computation and modular inversion", 2019) над x^n - x - 1 та in,
 * обидва з коефіцієнтами у зворотному порядку. x^n - x - 1 незвідний, тому обернений до
 * ненульового полінома існує.
 */
static int invert(const Set *s, uint16_t *out, const uint16_t *in)
{
    int ret = RET_OK;
    const int n = s->n;
    const uint32_t q = (uint32_t)s->q;
    uint16_t *work = NULL, *f, *g, *v, *r, scale;
    int32_t delta = 1;
    int i, step;

    CALLOC_CHECKED(work, sizeof(uint16_t) * 4 * (size_t)(n + 1));
    f = work;
    g = f + n + 1;
    v = g + n + 1;
    r = v + n + 1;
    f[0] = 1;
    f[n - 1] = (uint16_t)(q - 1);
    f[n] = (uint16_t)(q - 1);
    for (i = 0; i < n; i++) {
        g[n - 1 - i] = in[i];
    }
    r[0] = 1;

    for (step = 0; step < 2 * n - 1; step++) {
        uint32_t swap, f0, g0;
        uint16_t swap16, t;

        for (i = n; i > 0; i--) {
            v[i] = v[i - 1];
        }
        v[0] = 0;

        /* f і g, v і r міняються місцями, якщо delta > 0 та g(0) != 0 */
        swap = less(0, (uint32_t)delta & 0x7FFFFFFF) & ~(0u - ((uint32_t)delta >> 31)) & nonzero(g[0]);
        delta = (int32_t)((uint32_t)delta ^ (swap & ((uint32_t)delta ^ (0u - (uint32_t)delta)))) + 1;
        swap16 = (uint16_t)swap;
        for (i = 0; i <= n; i++) {
            t = swap16 & (f[i] ^ g[i]); f[i] ^= t; g[i] ^= t;
            t = swap16 & (v[i] ^ r[i]); v[i] ^= t; r[i] ^= t;
        }

        /* g = (f(0) g - g(0) f) / x, r = f(0) r - g(0) v */
        f0 = f[0];
        g0 = q - g[0];
        for (i = 0; i < n; i++) {
            g[i] = reduce(s, f0 * g[i + 1] + g0 * f[i + 1]);
        }
        g[n] = 0;
        for (i = 0; i <= n; i++) {
            r[i] = reduce(s, f0 * r[i] + g0 * v[i]);
        }
    }

    scale = recip(s, f[0]);
    for (i = 0; i < n; i++) {
        out[i] = reduce(s, (uint32_t)scale * v[n - 1 - i]);
    }

cleanup:
    if (work) { secure_zero(work, sizeof(uint16_t) * 4 * (size_t)(n + 1)); free(work); }
    return ret;
}

/* ---- 6.3: рядки байтів, лівий біт перший ---- */

typedef struct {
    uint8_t *out;
    uint32_t acc;
    int bits;
} Writer;

static void put(Writer *w, uint32_t value, int width)
{
    w->acc = (w->acc << width) | value;
    w->bits += width;
    while (w->bits >= 8) {
        w->bits -= 8;
        *w->out++ = (uint8_t)(w->acc >> w->bits);
    }
}

/* Останній байт доповнюється нулями */
static void finish(Writer *w)
{
    if (w->bits > 0) {
        *w->out++ = (uint8_t)(w->acc << (8 - w->bits));
    }
    w->bits = 0;
    w->acc = 0;
}

typedef struct {
    const uint8_t *in;
    uint32_t acc;
    int bits;
} Reader;

static uint32_t get(Reader *r, int width)
{
    while (r->bits < width) {
        r->acc = (r->acc << 8) | *r->in++;
        r->bits += 8;
    }
    r->bits -= width;
    return (r->acc >> r->bits) & ((1u << width) - 1);
}

/* RQOS (6.3.3) */
static void rq_encode(const Set *s, uint8_t *os, const uint16_t *a)
{
    Writer w = { NULL, 0, 0 };
    int i;
    w.out = os;
    for (i = 0; i < s->n; i++) {
        put(&w, a[i], s->q_bits);
    }
    finish(&w);
}

/*
 * OSRQ (6.3.4). Усі одиниці для рядка, якого RQOS не записує: число, не менше за q, або
 * ненульовий біт у доповненні останнього байта (інакше шифротекст можна було б змінити без
 * зміни того, у що він розшифровується).
 */
static uint32_t rq_decode(const Set *s, uint16_t *a, const uint8_t *os)
{
    Reader r = { NULL, 0, 0 };
    uint32_t v, bad = 0;
    int i;
    r.in = os;
    for (i = 0; i < s->n; i++) {
        v = get(&r, s->q_bits);
        bad |= ~less(v, (uint32_t)s->q);
        a[i] = reduce(s, v);
    }
    bad |= nonzero(r.acc & ((1u << r.bits) - 1));
    return bad;
}

/* RQOS4 (6.3.5): два молодші біти кожного центрованого коефіцієнта */
static void rq_encode4(const Set *s, uint8_t *os, const uint16_t *a)
{
    Writer w = { NULL, 0, 0 };
    int i;
    w.out = os;
    for (i = 0; i < s->n; i++) {
        put(&w, (uint32_t)centre(s, a[i]) & 3, 2);
    }
    finish(&w);
}

/* Code3to2 (6.3.6): три біти - це 3 a + b для двох коефіцієнтів a, b, де 2 означає -1 */
static void code3to2(const Set *s, int8_t *a, const uint8_t *os)
{
    Reader r = { NULL, 0, 0 };
    size_t left = 8 * buffer_len(s);
    int i;
    r.in = os;
    for (i = 0; i < s->n; i += 2) {
        uint32_t v = 0, hi;
        if (left >= 3) {
            v = get(&r, 3);
            left -= 3;
        }
        hi = (v * 11) >> 5;                         /* v / 3 для v < 8 */
        a[i] = trit((int32_t)hi);
        if (i + 1 < s->n) {
            a[i + 1] = trit((int32_t)(v - 3 * hi));
        }
    }
}

/*
 * Code2to3 (6.3.7) у bufferLenBytes байтів. Усі одиниці для пари -1, -1, яка не має коду, та
 * для ненульового коефіцієнта поза тим, що вміщують байти.
 */
static uint32_t code2to3(const Set *s, uint8_t *os, const int8_t *a)
{
    Writer w = { NULL, 0, 0 };
    const size_t groups = 8 * buffer_len(s) / 3;
    size_t g = 0;
    uint32_t bad = 0;
    int i;
    w.out = os;
    for (i = 0; i < s->n; i += 2, g++) {
        uint32_t c0 = (uint32_t)(a[i] + 3 * ((uint8_t)a[i] >> 7));
        uint32_t c1 = (i + 1 < s->n) ? (uint32_t)(a[i + 1] + 3 * ((uint8_t)a[i + 1] >> 7)) : 0;
        uint32_t v = 3 * c0 + c1;
        if (g < groups) {
            bad |= nonzero(v & 8);
            put(&w, v & 7, 3);
        } else {
            bad |= nonzero(v);
        }
    }
    finish(&w);
    return bad;
}

/*
 * R3OS (6.3.1): біт на кожен ненульовий коефіцієнт у порядку їх слідування, 1 для +1, у
 * signs_len байтах; далі біт на кожен коефіцієнт, 1 для ненульового. Місце біта знака - це
 * кількість ненульових коефіцієнтів перед ним, а вона секретна: для кожного коефіцієнта
 * проходиться кожен байт знаків.
 */
static void r3_encode(const Set *s, uint8_t *os, const int8_t *a)
{
    const size_t signs = signs_len(s);
    uint8_t *map = os + signs;
    uint32_t seen = 0;
    size_t j;
    int i;

    memset(os, 0, r3_len(s));
    for (i = 0; i < s->n; i++) {
        const uint32_t nz = (uint32_t)a[i] & 1, plus = nz & ~((uint32_t)(uint8_t)a[i] >> 7);
        const uint8_t bit = (uint8_t)(plus << (7 - (seen & 7)));
        for (j = 0; j < signs; j++) {
            os[j] |= bit & (uint8_t)~nonzero((uint32_t)j ^ (seen >> 3));
        }
        map[i >> 3] |= (uint8_t)(nz << (7 - (i & 7)));
        seen += nz;
    }
}

/* OSR3 (6.3.2). Усі одиниці, якщо ненульовими позначено не рівно 2t коефіцієнтів. */
static uint32_t r3_decode(const Set *s, int8_t *a, const uint8_t *os)
{
    const size_t signs = signs_len(s);
    const uint8_t *map = os + signs;
    uint32_t seen = 0;
    size_t j;
    int i;

    for (i = 0; i < s->n; i++) {
        const uint32_t nz = (map[i >> 3] >> (7 - (i & 7))) & 1u;
        uint32_t octet = 0, plus;
        for (j = 0; j < signs; j++) {
            octet |= os[j] & ~nonzero((uint32_t)j ^ (seen >> 3));
        }
        plus = (octet >> (7 - (seen & 7))) & 1;
        a[i] = (int8_t)((int32_t)nz * (2 * (int32_t)plus - 1));
        seen += nz;
    }
    return nonzero(seen ^ (uint32_t)(2 * s->t));
}

/* ---- 7.1.1: генератор ---- */

static int hash(uint8_t *out, size_t out_len, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
        const uint8_t *c, size_t c_len, const uint8_t *d, size_t d_len)
{
    int ret = RET_OK;
    Dstu7564Ctx *ctx = NULL;
    ByteArray *h = NULL, part;
    const uint8_t *data[4];
    size_t len[4], i;

    data[0] = a; data[1] = b; data[2] = c; data[3] = d;
    len[0] = a_len; len[1] = b_len; len[2] = c_len; len[3] = d_len;
    CHECK_NOT_NULL(ctx = dstu7564_alloc());
    DO(dstu7564_init(ctx, out_len));
    for (i = 0; i < 4; i++) {
        if (len[i] > 0) {
            part.buf = (uint8_t *)data[i];
            part.len = len[i];
            DO(dstu7564_update(ctx, &part));
        }
    }
    DO(dstu7564_final(ctx, &h));
    CHECK_PARAM(h->len == out_len);
    memcpy(out, h->buf, out_len);

cleanup:
    dstu7564_free(ctx);
    ba_free_private(h);
    return ret;
}

/*
 * Послідовність генератора: гама ДСТУ 8845 словами по 64 біти, старший байт слова перший.
 * Згенероване зберігається, доки не буде відкинуте, тому послідовність можна читати з двох
 * місць одночасно і далі за те, що потім відкидається.
 */
typedef struct {
    Dstu8845Ctx *gen;
    size_t have;
    uint8_t buf[RAND_CAP];
} Rand;

static void rand_free(Rand *r)
{
    if (r != NULL) {
        dstu8845_free(r->gen);
        secure_zero(r, sizeof(Rand));
        free(r);
    }
}

/* key та iv - числа, записані з останнього байта */
static int rand_alloc(Rand **out, const uint8_t *key, size_t key_len, const uint8_t *iv)
{
    int ret = RET_OK;
    Rand *r = NULL;
    uint8_t k[64], v[32];
    ByteArray key_ba, iv_ba;
    size_t i;

    CALLOC_CHECKED(r, sizeof(Rand));
    for (i = 0; i < key_len; i++) {
        k[i] = key[key_len - 1 - i];
    }
    for (i = 0; i < 32; i++) {
        v[i] = iv[31 - i];
    }
    key_ba.buf = k; key_ba.len = key_len;
    iv_ba.buf = v; iv_ba.len = 32;
    CHECK_NOT_NULL(r->gen = dstu8845_alloc());
    DO(dstu8845_init(r->gen, &key_ba, &iv_ba));
    *out = r;
    r = NULL;

cleanup:
    secure_zero(k, sizeof(k));
    secure_zero(v, sizeof(v));
    rand_free(r);
    return ret;
}

/* Робить доступним байт зі зміщенням offset */
static int rand_need(Rand *r, size_t offset)
{
    int ret = RET_OK;
    ByteArray word;
    uint8_t t;
    int i;

    CHECK_PARAM(offset < RAND_CAP - 8);
    while (r->have <= offset) {
        word.buf = r->buf + r->have;
        word.len = 8;
        memset(word.buf, 0, 8);
        DO(dstu8845_crypt(r->gen, &word));
        for (i = 0; i < 4; i++) {
            t = word.buf[i]; word.buf[i] = word.buf[7 - i]; word.buf[7 - i] = t;
        }
        r->have += 8;
    }

cleanup:
    return ret;
}

static int rand_drop(Rand *r, size_t len)
{
    int ret = RET_OK;
    if (len > 0) {
        DO(rand_need(r, len - 1));
        memmove(r->buf, r->buf + len, r->have - len);
        r->have -= len;
    }
cleanup:
    return ret;
}

/*
 * PsevdoRandomInit від рядка sdata щонайбільше з чотирьох частин: ключ - геш від sdata на 256
 * бітів для lambda = 256 і на 512 бітів в інших випадках, синхропосилка - геш на 256 бітів від
 * OID || останній байт sdata || 28 нулів.
 */
static int prand_alloc(const Set *s, const Dstu8961Mech *mech, Rand **out, const uint8_t *a, size_t a_len,
        const uint8_t *b, size_t b_len, const uint8_t *c, size_t c_len, const uint8_t *d, size_t d_len)
{
    int ret = RET_OK;
    uint8_t key[64], iv[32], temp[32];

    memset(temp, 0, sizeof(temp));
    memcpy(temp, mech->oid, 3);
    if (a_len > 0) temp[3] = a[a_len - 1];
    if (b_len > 0) temp[3] = b[b_len - 1];
    if (c_len > 0) temp[3] = c[c_len - 1];
    if (d_len > 0) temp[3] = d[d_len - 1];
    DO(hash(key, gen_key_len(s), a, a_len, b, b_len, c, c_len, d, d_len));
    DO(hash(iv, 32, temp, sizeof(temp), NULL, 0, NULL, 0, NULL, 0));
    DO(rand_alloc(out, key, gen_key_len(s), iv));

cleanup:
    secure_zero(key, sizeof(key));
    secure_zero(iv, sizeof(iv));
    secure_zero(temp, sizeof(temp));
    return ret;
}

/* Числа по width бітів з послідовності, починаючи зі зміщення, лівий біт перший */
typedef struct {
    Rand *r;
    size_t offset;
    uint32_t acc;
    int bits;
} Bits;

static int bits_get(Bits *b, int width, uint32_t *value)
{
    int ret = RET_OK;
    while (b->bits < width) {
        DO(rand_need(b->r, b->offset));
        b->acc = (b->acc << 8) | b->r->buf[b->offset++];
        b->bits += 8;
    }
    b->bits -= width;
    *value = (b->acc >> b->bits) & ((1u << width) - 1);
cleanup:
    return ret;
}

/*
 * R3Gen (7.1.2.2): count коефіцієнтів +-1, розставлених тасуванням Фішера - Єйтса. Знаки -
 * перші біти послідовності, індекси по cBits бітів починаються після sigSize + 1 байтів.
 *
 * У кроці 5 commonSize = (sigSize + indSize + 8) / 8 * 8, але в прикладах усіх трьох режимів
 * те, що генерується далі, починається на 8 байтів раніше, з (sigSize + indSize) / 8 * 8:
 * стільки байтів тут і відкидається. Індексів запитується вдвічі більше, ніж потрібно; якщо їх
 * усе ж не вистачить (кроки 27 - 31), індекси продовжуються з місця, де закінчується відкинута
 * частина.
 */
static int r3_gen(const Set *s, Rand *r, int8_t *a, int count)
{
    int ret = RET_OK;
    const int n = s->n;
    const uint32_t max_ind = 1u << s->c_bits;
    const size_t sig_size = (size_t)count / 8;
    size_t ind_count = 2 * (size_t)count, j;
    size_t used = (sig_size + (ind_count * s->c_bits + 7) / 8) / 8 * 8;
    Bits signs, indexes;
    int i = n - count, m;

    memset(a, 0, (size_t)n);
    signs.r = r; signs.offset = 0; signs.acc = 0; signs.bits = 0;
    indexes.r = r; indexes.offset = sig_size + 1; indexes.acc = 0; indexes.bits = 0;
    for (;;) {
        for (j = 0; i < n && j < ind_count; j++) {
            uint32_t ind, sign, old = 0, value;
            DO(bits_get(&indexes, s->c_bits, &ind));
            /* Крок 17: відкинуте число нічого не говорить про ті, що залишаються */
            if (ind >= max_ind - max_ind % (uint32_t)i) {
                continue;
            }
            /* ind mod i: i відкрите, частка щонайбільше на одиницю менша за потрібну */
            ind -= ((ind * ((1u << 20) / (uint32_t)i)) >> 20) * (uint32_t)i;
            ind -= (uint32_t)i & ~less(ind, (uint32_t)i);
            /* Кроки 18, 19: a[i] = a[ind], a[ind] = +-1 */
            DO(bits_get(&signs, 1, &sign));
            value = 2 * sign - 1;
            for (m = 0; m < i; m++) {
                const uint32_t here = ~nonzero((uint32_t)m ^ ind);
                old |= (uint32_t)(uint8_t)a[m] & here;
                a[m] = (int8_t)(((uint32_t)(uint8_t)a[m] & ~here) | (value & here & 0xFF));
            }
            a[i++] = (int8_t)old;
        }
        if (i == n) {
            break;
        }
        ind_count = 2 * (size_t)(n - i);
        indexes.offset = used; indexes.acc = 0; indexes.bits = 0;
        used += (ind_count * s->c_bits + 7) / 8;
    }
    DO(rand_drop(r, used));

cleanup:
    secure_zero(&signs, sizeof(signs));
    secure_zero(&indexes, sizeof(indexes));
    return ret;
}

/* MGF (7.4.2): п'ять коефіцієнтів з кожного байта, меншого за 243 = 3^5, молодший перший */
static int mgf(const Set *s, const Dstu8961Mech *mech, int8_t *a, const uint8_t *seed)
{
    int ret = RET_OK, i = 0, k;
    Rand *r = NULL;

    DO(prand_alloc(s, mech, &r, seed, mgf_len(s), NULL, 0, NULL, 0, NULL, 0));
    while (i < s->n) {
        uint32_t number, next;
        DO(rand_need(r, 0));
        number = r->buf[0];
        DO(rand_drop(r, 1));
        if (number < 243) {
            for (k = 0; k < 5 && i < s->n; k++) {
                next = (number * 171) >> 9;         /* number / 3 для number < 256 */
                a[i++] = trit((int32_t)(number - 3 * next));
                number = next;
            }
        }
    }

cleanup:
    rand_free(r);
    return ret;
}

/* BPGM (7.4.1): r від OID || m || b || перші lambda / 8 байтів відкритого ключа */
static int bpgm(const Set *s, const Dstu8961Mech *mech, int8_t *r, const uint8_t *msg, size_t msg_len, const uint8_t *b,
        const uint8_t *pk)
{
    int ret = RET_OK;
    Rand *g = NULL;

    DO(prand_alloc(s, mech, &g, mech->oid, 3, msg, msg_len, b, (size_t)s->seed, pk, (size_t)s->seed));
    DO(r3_gen(s, g, r, 2 * s->t));

cleanup:
    rand_free(g);
    return ret;
}

/* Count (7.2, крок 17): усі одиниці, якщо ненульових коефіцієнтів менше за 2t або нульових менше за t */
static uint32_t weight(const Set *s, const int8_t *a)
{
    uint32_t count = 0;
    int i;
    for (i = 0; i < s->n; i++) {
        count += (uint32_t)a[i] & 1;
    }
    return less(count, (uint32_t)(2 * s->t)) | less((uint32_t)s->n - count, (uint32_t)s->t);
}

/* ---- Ключі ---- */

int dstu8961_generate_seed(Dstu8961Params params, ByteArray **seed)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *out = NULL;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(seed != NULL);
    CHECK_NOT_NULL(out = ba_alloc_by_len(gen_key_len(s) + 32));
    DO(drbg_random(out));
    *seed = out;
    out = NULL;

cleanup:
    ba_free_private(out);
    return ret;
}

int dstu8961_keypair_from_seed(Dstu8961Params params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey)
{
    if (self_test_require(SELF_TEST_ID_DSTU8961) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK, i;
    const Set *s = get_set(params);
    ByteArray *sk = NULL, *pk = NULL;
    Rand *r = NULL;
    int8_t *small = NULL, *G, *F;
    uint16_t *poly = NULL, *f, *h;
    uint32_t *acc = NULL;
    int n;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(seed != NULL && seed->len == gen_key_len(s) + 32);
    CHECK_PARAM(privkey != NULL || pubkey != NULL);
    n = s->n;
    CALLOC_CHECKED(small, 2 * (size_t)n);
    CALLOC_CHECKED(poly, sizeof(uint16_t) * 2 * (size_t)n);
    CALLOC_CHECKED(acc, sizeof(uint32_t) * 2 * (size_t)n);
    G = small;
    F = small + n;
    f = poly;
    h = poly + n;

    /* Кроки 2, 3 */
    DO(rand_alloc(&r, seed->buf, gen_key_len(s), seed->buf + gen_key_len(s)));
    DO(r3_gen(s, r, G, 2 * n / 3 + 1));
    DO(r3_gen(s, r, F, 2 * s->t));

    /* Кроки 4 - 6: f = 1 + 3 F, h = 3 G / f */
    for (i = 0; i < n; i++) {
        f[i] = reduce(s, (uint32_t)(s->q + 3 * F[i]));
    }
    f[0] = reduce(s, (uint32_t)f[0] + 1);
    DO(invert(s, h, f));
    mul_small(s, f, h, G, acc);
    for (i = 0; i < n; i++) {
        h[i] = reduce(s, 3 * (uint32_t)f[i]);
    }

    /* Крок 7; особистий ключ - це R3OS (F), за яким іде відкритий ключ, потрібний для розшифрування */
    CHECK_NOT_NULL(pk = ba_alloc_by_len(rq_len(s)));
    CHECK_NOT_NULL(sk = ba_alloc_by_len(r3_len(s) + rq_len(s)));
    rq_encode(s, pk->buf, h);
    r3_encode(s, sk->buf, F);
    memcpy(sk->buf + r3_len(s), pk->buf, pk->len);

    if (privkey != NULL) {
        *privkey = sk;
        sk = NULL;
    }
    if (pubkey != NULL) {
        *pubkey = pk;
        pk = NULL;
    }

cleanup:
    rand_free(r);
    if (small) { secure_zero(small, 2 * (size_t)s->n); free(small); }
    if (poly) { secure_zero(poly, sizeof(uint16_t) * 2 * (size_t)s->n); free(poly); }
    if (acc) { secure_zero(acc, sizeof(uint32_t) * 2 * (size_t)s->n); free(acc); }
    ba_free_private(sk);
    ba_free(pk);
    return ret;
}

int dstu8961_get_pubkey(Dstu8961Params params, const ByteArray *privkey, ByteArray **pubkey)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    uint16_t *h = NULL;
    int8_t *F = NULL;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL && pubkey != NULL);
    if (privkey->len != r3_len(s) + rq_len(s)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    CALLOC_CHECKED(h, sizeof(uint16_t) * (size_t)s->n);
    CALLOC_CHECKED(F, (size_t)s->n);
    if ((r3_decode(s, F, privkey->buf) | rq_decode(s, h, privkey->buf + r3_len(s))) != 0) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    CHECK_NOT_NULL(*pubkey = ba_alloc_from_uint8(privkey->buf + r3_len(s), rq_len(s)));

cleanup:
    if (F) { secure_zero(F, (size_t)s->n); free(F); }
    free(h);
    return ret;
}

/* ---- 7.2, 7.3: шифрування ---- */

/* Робоча пам'ять однієї операції */
typedef struct {
    uint16_t *h, *R, *e;
    int8_t *r, *m, *mask, *F;
    uint32_t *acc;
    uint8_t *M;                     /* bufferLenBytes або MGFBytes байтів - що більше */
    size_t M_len;
} Work;

static void work_free(const Set *s, Work *w)
{
    const size_t n = (size_t)s->n;
    if (w->h) { secure_zero(w->h, sizeof(uint16_t) * 3 * n); free(w->h); }
    if (w->r) { secure_zero(w->r, 4 * n); free(w->r); }
    if (w->acc) { secure_zero(w->acc, sizeof(uint32_t) * 2 * n); free(w->acc); }
    if (w->M) { secure_zero(w->M, w->M_len); free(w->M); }
    memset(w, 0, sizeof(Work));
}

static int work_alloc(const Set *s, Work *w)
{
    int ret = RET_OK;
    const size_t n = (size_t)s->n;

    memset(w, 0, sizeof(Work));
    w->M_len = buffer_len(s) > mgf_len(s) ? buffer_len(s) : mgf_len(s);
    CALLOC_CHECKED(w->h, sizeof(uint16_t) * 3 * n);
    CALLOC_CHECKED(w->r, 4 * n);
    CALLOC_CHECKED(w->acc, sizeof(uint32_t) * 2 * n);
    CALLOC_CHECKED(w->M, w->M_len);
    w->R = w->h + n;
    w->e = w->R + n;
    w->m = w->r + n;
    w->mask = w->m + n;
    w->F = w->mask + n;

cleanup:
    if (ret != RET_OK) {
        work_free(s, w);
    }
    return ret;
}

/*
 * ct = RQOS (r * h + m'); r залишається у w->r для інкапсуляції ключа. RET_INVALID_PARAM, якщо
 * крок 17 не приймає це b.
 */
static int encrypt_core(const Set *s, const Dstu8961Mech *mech, Work *w, uint8_t *ct, const uint8_t *pk,
        const uint8_t *msg, size_t msg_len, const uint8_t *b)
{
    int ret = RET_OK, i;

    if (rq_decode(s, w->h, pk) != 0) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }

    /* Кроки 6 - 9: M = b || mLenBytes || m || нулі як поліном з R/3 */
    memset(w->M, 0, w->M_len);
    memcpy(w->M, b, (size_t)s->seed);
    w->M[s->seed] = (uint8_t)msg_len;
    if (msg_len > 0) {
        memcpy(w->M + s->seed + 1, msg, msg_len);
    }
    code3to2(s, w->m, w->M);

    /* Кроки 10 - 12: r, R = r * h */
    DO(bpgm(s, mech, w->r, msg, msg_len, b, pk));
    mul_small(s, w->R, w->h, w->r, w->acc);

    /* Кроки 13 - 15: маска від R */
    rq_encode4(s, w->M, w->R);
    DO(mgf(s, mech, w->mask, w->M));
    for (i = 0; i < s->n; i++) {
        w->m[i] = trit(w->m[i] + w->mask[i]);
    }

    /* Кроки 16 - 19; те, що b не прийнято, однаково видно ззовні */
    if (weight(s, w->m) != 0) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    /* Кроки 21, 22 */
    for (i = 0; i < s->n; i++) {
        w->e[i] = reduce(s, (uint32_t)(w->R[i] + s->q + w->m[i]));
    }
    rq_encode(s, ct, w->e);

cleanup:
    return ret;
}

/* encrypt_core із заданим b або з b бібліотеки, доки якесь не буде прийняте */
static int encrypt_any(const Set *s, const Dstu8961Mech *mech, Work *w, uint8_t *ct, const ByteArray *pubkey,
        const uint8_t *msg, size_t msg_len, const ByteArray *rnd)
{
    int ret = RET_OK, attempt;
    ByteArray *b = NULL;

    /* Стандарт цього не перевіряє, але зашифроване на ключ з нулів не захищене */
    if (pubkey->len != rq_len(s) || ba_is_zero(pubkey)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }
    if (rnd != NULL) {
        CHECK_PARAM(rnd->len == (size_t)s->seed);
        ret = encrypt_core(s, mech, w, ct, pubkey->buf, msg, msg_len, rnd->buf);
        goto cleanup;
    }
    CHECK_NOT_NULL(b = ba_alloc_by_len((size_t)s->seed));
    for (attempt = 0; attempt < ATTEMPTS; attempt++) {
        DO(drbg_random(b));
        ret = encrypt_core(s, mech, w, ct, pubkey->buf, msg, msg_len, b->buf);
        if (ret != RET_INVALID_PARAM) {
            break;
        }
    }

cleanup:
    ba_free_private(b);
    return ret;
}

int dstu8961_encrypt(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *pubkey, const ByteArray *msg,
        const ByteArray *rnd, ByteArray **ciphertext)
{
    if (self_test_require(SELF_TEST_ID_DSTU8961) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *ct = NULL;
    Work w;

    memset(&w, 0, sizeof(w));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL && ciphertext != NULL);
    CHECK_PARAM(msg == NULL || msg->len <= max_msg_len(s));
    if (mech == NULL) {
        mech = &test_mech;
    }
    DO(work_alloc(s, &w));
    CHECK_NOT_NULL(ct = ba_alloc_by_len(rq_len(s)));
    DO(encrypt_any(s, mech, &w, ct->buf, pubkey, msg ? msg->buf : NULL, msg ? msg->len : 0, rnd));
    *ciphertext = ct;
    ct = NULL;

cleanup:
    if (s != NULL) {
        work_free(s, &w);
    }
    ba_free(ct);
    return ret;
}

/*
 * Буфер M (у w->M) та r (у w->r) із шифротексту. Усі одиниці, якщо якусь перевірку з 7.3 не
 * пройдено, і 0 в іншому разі, після однакової роботи в обох випадках; *msg_len - те, що
 * записано в M, або 0.
 */
static int decrypt_core(const Set *s, const Dstu8961Mech *mech, Work *w, const uint8_t *sk, const uint8_t *ct,
        size_t *msg_len, uint32_t *failed)
{
    int ret = RET_OK, i;
    const size_t lb = (size_t)s->seed, blen = buffer_len(s);
    const uint8_t *pk = sk + r3_len(s);
    uint32_t bad, len;
    size_t j;

    /* Крок 2 */
    bad = rq_decode(s, w->e, ct);

    /* Кроки 3, 4: a = f * e = e + 3 (F * e), m' = a mod 3 для центрованого a */
    bad |= r3_decode(s, w->F, sk);
    mul_small(s, w->R, w->e, w->F, w->acc);
    for (i = 0; i < s->n; i++) {
        w->m[i] = trit(centre(s, reduce(s, (uint32_t)w->e[i] + 3 * (uint32_t)w->R[i])));
    }

    /* Кроки 5, 6 */
    bad |= weight(s, w->m);

    /* Кроки 7 - 10: R' = e - m', mTrin = m' - MGF (RQOS4 (R')) */
    for (i = 0; i < s->n; i++) {
        w->R[i] = reduce(s, (uint32_t)(w->e[i] + s->q - w->m[i]));
    }
    rq_encode4(s, w->M, w->R);
    DO(mgf(s, mech, w->mask, w->M));
    for (i = 0; i < s->n; i++) {
        w->m[i] = trit(w->m[i] - w->mask[i]);
    }

    /* Крок 11 */
    memset(w->M, 0, w->M_len);
    bad |= code2to3(s, w->M, w->m);

    /* Кроки 14 - 20: довжина та нулі після повідомлення */
    len = w->M[lb];
    bad |= less((uint32_t)max_msg_len(s), len);
    len &= ~bad;
    for (j = lb + 1; j < blen; j++) {
        bad |= nonzero(w->M[j]) & ~less((uint32_t)(j - lb - 1), len);
    }
    len &= ~bad;

    /* Кроки 22 - 27: з r' від буфера r' * h + m' має дорівнювати e */
    DO(bpgm(s, mech, w->r, w->M + lb + 1, (size_t)len, w->M, pk));
    bad |= rq_decode(s, w->h, pk);
    mul_small(s, w->R, w->h, w->r, w->acc);
    for (i = 0; i < s->n; i++) {
        const int8_t mp = trit(w->m[i] + w->mask[i]);
        bad |= nonzero((uint32_t)(reduce(s, (uint32_t)(w->R[i] + s->q + mp)) ^ w->e[i]));
    }

    *msg_len = (size_t)(len & ~bad);
    *failed = bad;

cleanup:
    return ret;
}

int dstu8961_decrypt(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *privkey, const ByteArray *ciphertext,
        ByteArray **msg)
{
    if (self_test_require(SELF_TEST_ID_DSTU8961) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *out = NULL;
    Work w;
    uint32_t failed = 0;
    size_t len = 0;

    memset(&w, 0, sizeof(w));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL && ciphertext != NULL && msg != NULL);
    if (privkey->len != r3_len(s) + rq_len(s)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    if (ciphertext->len != rq_len(s)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    if (mech == NULL) {
        mech = &test_mech;
    }
    DO(work_alloc(s, &w));
    DO(decrypt_core(s, mech, &w, privkey->buf, ciphertext->buf, &len, &failed));
    if (failed != 0) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    CHECK_NOT_NULL(out = (len > 0) ? ba_alloc_from_uint8(w.M + s->seed + 1, len) : ba_alloc());
    *msg = out;
    out = NULL;

cleanup:
    if (s != NULL) {
        work_free(s, &w);
    }
    ba_free_private(out);
    return ret;
}

/* ---- 8.4, 8.6: інкапсуляція ключа ---- */

/*
 * C та ключ сесії з r (8.4, кроки 26 - 36): для lambda = 256 - половини гешу на 512 бітів від
 * R3OS (r), в інших випадках - геші на 512 бітів від R3OS (r) || 1 та від R3OS (r) || 2, де
 * 1 і 2 - по одному байту.
 */
static int kem_hashes(const Set *s, uint8_t *c, uint8_t *key, const int8_t *r)
{
    int ret = RET_OK;
    uint8_t *os = NULL, both[64], tag;
    const size_t len = r3_len(s);

    CALLOC_CHECKED(os, len);
    r3_encode(s, os, r);
    if (s->seed == 32) {
        DO(hash(both, 64, os, len, NULL, 0, NULL, 0, NULL, 0));
        memcpy(c, both, 32);
        memcpy(key, both + 32, 32);
    } else {
        tag = 1;
        DO(hash(c, 64, os, len, &tag, 1, NULL, 0, NULL, 0));
        tag = 2;
        DO(hash(key, 64, os, len, &tag, 1, NULL, 0, NULL, 0));
    }

cleanup:
    if (os) { secure_zero(os, len); free(os); }
    secure_zero(both, sizeof(both));
    return ret;
}

int dstu8961_encapsulate(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *pubkey, const ByteArray *rnd,
        size_t secret_len, ByteArray **kem, ByteArray **secret)
{
    if (self_test_require(SELF_TEST_ID_DSTU8961) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *out = NULL, *key = NULL;
    Work w;
    uint8_t full[64];

    memset(&w, 0, sizeof(w));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL && kem != NULL && secret != NULL);
    if (mech == NULL) {
        mech = &test_mech;
    }
    CHECK_PARAM(secret_len > 0 && secret_len <= (size_t)s->seed && mech->m_kem_len <= max_msg_len(s));
    DO(work_alloc(s, &w));
    CHECK_NOT_NULL(out = ba_alloc_by_len(c_len(s) + rq_len(s)));

    /* Кроки 9 - 25 - це зашифрування сталого повідомлення */
    DO(encrypt_any(s, mech, &w, out->buf + c_len(s), pubkey, mech->m_kem, mech->m_kem_len, rnd));
    DO(kem_hashes(s, out->buf, full, w.r));
    CHECK_NOT_NULL(key = ba_alloc_from_uint8(full, secret_len));
    *kem = out;
    *secret = key;
    out = NULL;
    key = NULL;

cleanup:
    if (s != NULL) {
        work_free(s, &w);
    }
    secure_zero(full, sizeof(full));
    ba_free(out);
    ba_free_private(key);
    return ret;
}

int dstu8961_decapsulate(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *privkey, const ByteArray *kem,
        size_t secret_len, ByteArray **secret)
{
    if (self_test_require(SELF_TEST_ID_DSTU8961) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *key = NULL;
    Work w;
    uint8_t c[64], full[64];
    uint32_t failed = 0;
    size_t len = 0, i;

    memset(&w, 0, sizeof(w));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL && kem != NULL && secret != NULL);
    if (mech == NULL) {
        mech = &test_mech;
    }
    CHECK_PARAM(secret_len > 0 && secret_len <= (size_t)s->seed && mech->m_kem_len <= max_msg_len(s));
    if (privkey->len != r3_len(s) + rq_len(s)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    if (kem->len != c_len(s) + rq_len(s)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    DO(work_alloc(s, &w));

    /* Кроки 5 - 35 - це розшифрування; повідомлення має бути сталим повідомленням */
    DO(decrypt_core(s, mech, &w, privkey->buf, kem->buf + c_len(s), &len, &failed));
    failed |= nonzero((uint32_t)(len ^ mech->m_kem_len));
    for (i = 0; i < mech->m_kem_len; i++) {
        failed |= nonzero((uint32_t)(w.M[s->seed + 1 + i] ^ mech->m_kem[i]));
    }

    /* Кроки 36 - 48 */
    DO(kem_hashes(s, c, full, w.r));
    for (i = 0; i < c_len(s); i++) {
        failed |= nonzero((uint32_t)(c[i] ^ kem->buf[i]));
    }
    if (failed != 0) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    CHECK_NOT_NULL(key = ba_alloc_from_uint8(full, secret_len));
    *secret = key;
    key = NULL;

cleanup:
    if (s != NULL) {
        work_free(s, &w);
    }
    secure_zero(c, sizeof(c));
    secure_zero(full, sizeof(full));
    ba_free_private(key);
    return ret;
}

#include "self-test/dstu8961.inc"
