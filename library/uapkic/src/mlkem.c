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

#define FILE_MARKER "uapkic/mlkem.c"

#include <string.h>
#include "mlkem.h"
#include "self-test-internal.h"
#include "sha3.h"
#include "drbg.h"
#include "byte-array-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"

/*
 * ML-KEM (FIPS 203). Коефіцієнти зберігаються в [0, q). Над секретними даними немає ні
 * команди ділення, ні розгалуження: частка від ділення на q обчислюється множенням, точним
 * для всіх аргументів, що тут трапляються (перевірено перебором під час вибору константи).
 */

#define N       256
#define Q       3329u
#define SYM     32
#define MAX_K   4

typedef uint16_t Poly[N];

typedef struct {
    int k, eta1, du, dv;
} Set;

static const Set sets[3] = {
    { 2, 3, 10, 4 },
    { 3, 2, 10, 4 },
    { 4, 2, 11, 5 }
};

static const Set *get_set(MlkemParams params)
{
    return (params >= MLKEM_512 && params <= MLKEM_1024) ? &sets[params - 1] : NULL;
}

static size_t ek_size(const Set *s) { return 384 * (size_t)s->k + SYM; }
static size_t dk_size(const Set *s) { return 768 * (size_t)s->k + 3 * SYM; }
static size_t ct_size(const Set *s) { return 32 * (size_t)(s->du * s->k + s->dv); }

size_t mlkem_privkey_size(MlkemParams params) { const Set *s = get_set(params); return s ? dk_size(s) : 0; }

/* ---- Арифметика за модулем q = 3329 ---- */

/* floor(n / q) для n < 2^24: ceil(2^40 / q) = 330282857 */
static uint32_t div_q(uint32_t n)
{
    return (uint32_t)(((uint64_t)n * 330282857u) >> 40);
}

static uint16_t reduce(uint32_t n) { return (uint16_t)(n - div_q(n) * Q); }
static uint16_t add(uint16_t a, uint16_t b) { return reduce((uint32_t)a + b); }
static uint16_t sub(uint16_t a, uint16_t b) { return reduce((uint32_t)a + Q - b); }
static uint16_t mul(uint16_t a, uint16_t b) { return reduce((uint32_t)a * b); }

/* 17 ^ brv7(i) та 17 ^ (2 brv7(i) + 1) mod q */
static const uint16_t zetas[128] = {
    1, 1729, 2580, 3289, 2642,  630, 1897,  848, 1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333, 1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,  650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402, 2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100, 1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,  939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645, 1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886, 1722, 1212, 1874, 1029, 2110, 2935,  885, 2154
};
static const uint16_t gammas[128] = {
    17, 3312, 2761,  568,  583, 2746, 2649,  680, 1637, 1692,  723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662,  667, 3281,   48,  233, 3096,  756, 2573, 2156, 1173, 3015,  314, 3050,  279,
    1703, 1626, 1651, 1678, 2789,  540, 1789, 1540, 1847, 1482,  952, 2377, 1461, 1868, 2687,  642,
     939, 2390, 2308, 1021, 2437,  892, 2388,  941,  733, 2596, 2337,  992,  268, 3061,  641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220,  109,  375, 2954, 2549,  780, 2090, 1239, 1645, 1684,
    1063, 2266,  319, 3010, 2773,  556,  757, 2572, 2099, 1230,  561, 2768, 2466,  863, 2594,  735,
    2804,  525, 1092, 2237,  403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775,  554,  886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935,  394,  885, 2444, 2154, 1175
};

static void ntt(Poly f)
{
    int i = 1, len, start, j;
    for (len = 128; len >= 2; len >>= 1) {
        for (start = 0; start < N; start += 2 * len) {
            uint16_t z = zetas[i++];
            for (j = start; j < start + len; j++) {
                uint16_t t = mul(z, f[j + len]);
                f[j + len] = sub(f[j], t);
                f[j] = add(f[j], t);
            }
        }
    }
}

static void intt(Poly f)
{
    int i = 127, len, start, j;
    for (len = 2; len <= 128; len <<= 1) {
        for (start = 0; start < N; start += 2 * len) {
            uint16_t z = zetas[i--];
            for (j = start; j < start + len; j++) {
                uint16_t t = f[j];
                f[j] = add(t, f[j + len]);
                f[j + len] = mul(z, sub(f[j + len], t));
            }
        }
    }
    for (j = 0; j < N; j++) {
        f[j] = mul(f[j], 3303);          /* 128 ^ -1 mod q */
    }
}

/* r += a * b в області NTT: 128 добутків поліномів першого степеня */
static void mul_add(Poly r, const Poly a, const Poly b)
{
    int i;
    for (i = 0; i < 128; i++) {
        uint16_t a0 = a[2 * i], a1 = a[2 * i + 1], b0 = b[2 * i], b1 = b[2 * i + 1];
        r[2 * i] = add(r[2 * i], add(mul(a0, b0), mul(mul(a1, b1), gammas[i])));
        r[2 * i + 1] = add(r[2 * i + 1], add(mul(a0, b1), mul(a1, b0)));
    }
}

/* ---- Стиснення та пакування ---- */

/* round(2^d / q * x) mod 2^d */
static uint16_t compress(uint16_t x, int d)
{
    return (uint16_t)(div_q(((uint32_t)x << d) + 1664) & ((1u << d) - 1));
}

/* round(q / 2^d * y) */
static uint16_t decompress(uint16_t y, int d)
{
    return (uint16_t)(((uint32_t)y * Q + (1u << (d - 1))) >> d);
}

static void encode(uint8_t *out, const Poly f, int bits)
{
    uint32_t acc = 0;
    int have = 0, i;
    for (i = 0; i < N; i++) {
        acc |= (uint32_t)f[i] << have;
        have += bits;
        while (have >= 8) {
            *out++ = (uint8_t)acc;
            acc >>= 8;
            have -= 8;
        }
    }
}

static void decode(Poly f, const uint8_t *in, int bits)
{
    uint32_t acc = 0;
    int have = 0, i;
    for (i = 0; i < N; i++) {
        while (have < bits) {
            acc |= (uint32_t)(*in++) << have;
            have += 8;
        }
        f[i] = (uint16_t)(acc & ((1u << bits) - 1));
        acc >>= bits;
        have -= bits;
    }
}

/* ---- Гешування буферів ---- */

static int absorb(Sha3Ctx *ctx, const uint8_t *data, size_t len)
{
    ByteArray ba;
    if (len == 0) {
        return RET_OK;
    }
    ba.buf = (uint8_t *)data;
    ba.len = len;
    return sha3_update(ctx, &ba);
}

/* SHA3-256 (H) або SHA3-512 (G) від a || b */
static int sha3(Sha3Variant variant, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, uint8_t *out, size_t out_len)
{
    int ret = RET_OK;
    Sha3Ctx *ctx = NULL;
    ByteArray *digest = NULL;

    CHECK_NOT_NULL(ctx = sha3_alloc(variant));
    DO(absorb(ctx, a, a_len));
    DO(absorb(ctx, b, b_len));
    DO(sha3_final(ctx, &digest));
    CHECK_PARAM(digest->len == out_len);
    memcpy(out, digest->buf, out_len);

cleanup:
    sha3_free(ctx);
    ba_free_private(digest);
    return ret;
}

/* SHAKE128 або SHAKE256 від a || b */
static int shake(Sha3Variant variant, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, uint8_t *out, size_t out_len)
{
    int ret = RET_OK;
    Sha3Ctx *ctx = NULL;
    ByteArray ba;

    CHECK_NOT_NULL(ctx = sha3_alloc(variant));
    DO(absorb(ctx, a, a_len));
    DO(absorb(ctx, b, b_len));
    ba.buf = out;
    ba.len = out_len;
    DO(sha3_shake_final(ctx, &ba));

cleanup:
    sha3_free(ctx);
    return ret;
}

/* ---- Вибірка ---- */

/* SampleNTT: рівномірно розподілений поліном області NTT з rho || j || i */
static int sample_ntt(Poly a, const uint8_t *rho, int i, int j)
{
    int ret = RET_OK, n = 0, p;
    Sha3Ctx *ctx = NULL;
    ByteArray ba;
    uint8_t index[2], block[168];

    index[0] = (uint8_t)j;
    index[1] = (uint8_t)i;
    CHECK_NOT_NULL(ctx = sha3_alloc(SHA3_VARIANT_SHAKE128));
    DO(absorb(ctx, rho, SYM));
    DO(absorb(ctx, index, 2));
    ba.buf = block;
    ba.len = sizeof(block);
    while (n < N) {
        DO(sha3_shake_final(ctx, &ba));
        for (p = 0; p + 3 <= (int)sizeof(block) && n < N; p += 3) {
            uint16_t d1 = (uint16_t)(block[p] | ((block[p + 1] & 15) << 8));
            uint16_t d2 = (uint16_t)((block[p + 1] >> 4) | (block[p + 2] << 4));
            if (d1 < Q) {
                a[n++] = d1;
            }
            if (d2 < Q && n < N) {
                a[n++] = d2;
            }
        }
    }

cleanup:
    sha3_free(ctx);
    return ret;
}

/* SamplePolyCBD від PRF(seed, counter): коефіцієнти в [-eta, eta] */
static int sample_cbd(Poly f, const uint8_t *seed, int counter, int eta)
{
    int ret = RET_OK, i, j;
    uint8_t nonce = (uint8_t)counter, bytes[192];
    size_t len = 64 * (size_t)eta;

    DO(shake(SHA3_VARIANT_SHAKE256, seed, SYM, &nonce, 1, bytes, len));
    for (i = 0; i < N; i++) {
        uint32_t x = 0, y = 0;
        for (j = 0; j < eta; j++) {
            int bit = 2 * i * eta + j;
            x += (bytes[bit >> 3] >> (bit & 7)) & 1;
            bit += eta;
            y += (bytes[bit >> 3] >> (bit & 7)) & 1;
        }
        f[i] = reduce(x + Q - y);
    }

cleanup:
    secure_zero(bytes, sizeof(bytes));
    return ret;
}

static int expand_a(const Set *s, Poly a[MAX_K][MAX_K], const uint8_t *rho)
{
    int ret = RET_OK, i, j;
    for (i = 0; i < s->k; i++) {
        for (j = 0; j < s->k; j++) {
            DO(sample_ntt(a[i][j], rho, i, j));
        }
    }
cleanup:
    return ret;
}

/* ---- K-PKE ---- */

/* ek = ByteEncode12(t) || rho, dk = ByteEncode12(s) з початкового значення d */
static int pke_keygen(const Set *s, const uint8_t *d, uint8_t *ek, uint8_t *dk)
{
    int ret = RET_OK, i, j, counter = 0;
    Poly (*a)[MAX_K] = NULL, *sv = NULL, t;
    uint8_t expanded[2 * SYM], kbyte = (uint8_t)s->k;

    CALLOC_CHECKED(a, sizeof(*a) * MAX_K);
    CALLOC_CHECKED(sv, sizeof(Poly) * 2 * MAX_K);
    DO(sha3(SHA3_VARIANT_512, d, SYM, &kbyte, 1, expanded, sizeof(expanded)));
    DO(expand_a(s, a, expanded));
    for (i = 0; i < 2 * s->k; i++) {
        DO(sample_cbd(sv[i < s->k ? i : MAX_K + i - s->k], expanded + SYM, counter++, s->eta1));
    }
    for (i = 0; i < s->k; i++) {
        ntt(sv[i]);
        ntt(sv[MAX_K + i]);
    }
    for (i = 0; i < s->k; i++) {
        memcpy(t, sv[MAX_K + i], sizeof(Poly));         /* e */
        for (j = 0; j < s->k; j++) {
            mul_add(t, a[i][j], sv[j]);
        }
        encode(ek + 384 * (size_t)i, t, 12);
        encode(dk + 384 * (size_t)i, sv[i], 12);
    }
    memcpy(ek + 384 * (size_t)s->k, expanded, SYM);

cleanup:
    secure_zero(expanded, sizeof(expanded));
    secure_zero(t, sizeof(t));
    if (sv) { secure_zero(sv, sizeof(Poly) * 2 * MAX_K); free(sv); }
    free(a);
    return ret;
}

static int pke_encrypt(const Set *s, const uint8_t *ek, const uint8_t *m, const uint8_t *r, uint8_t *c)
{
    int ret = RET_OK, i, j, counter = 0;
    Poly (*a)[MAX_K] = NULL, *work = NULL, *y, *t, u, v, e;
    const uint8_t *rho = ek + 384 * (size_t)s->k;

    CALLOC_CHECKED(a, sizeof(*a) * MAX_K);
    CALLOC_CHECKED(work, sizeof(Poly) * 2 * MAX_K);
    y = work;
    t = work + MAX_K;
    DO(expand_a(s, a, rho));
    for (i = 0; i < s->k; i++) {
        decode(t[i], ek + 384 * (size_t)i, 12);
        DO(sample_cbd(y[i], r, counter++, s->eta1));
        ntt(y[i]);
    }

    /* u = A^T y + e1 */
    for (i = 0; i < s->k; i++) {
        memset(u, 0, sizeof(u));
        for (j = 0; j < s->k; j++) {
            mul_add(u, a[j][i], y[j]);
        }
        intt(u);
        DO(sample_cbd(e, r, counter++, 2));
        for (j = 0; j < N; j++) {
            u[j] = compress(add(u[j], e[j]), s->du);
        }
        encode(c + 32 * (size_t)(s->du * i), u, s->du);
    }

    /* v = t^T y + e2 + Decompress1(m) */
    memset(v, 0, sizeof(v));
    for (i = 0; i < s->k; i++) {
        mul_add(v, t[i], y[i]);
    }
    intt(v);
    DO(sample_cbd(e, r, counter, 2));
    for (j = 0; j < N; j++) {
        uint16_t bit = (m[j >> 3] >> (j & 7)) & 1;
        v[j] = compress(add(add(v[j], e[j]), (uint16_t)(bit * 1665)), s->dv);
    }
    encode(c + 32 * (size_t)(s->du * s->k), v, s->dv);

cleanup:
    secure_zero(u, sizeof(u));
    secure_zero(v, sizeof(v));
    secure_zero(e, sizeof(e));
    if (work) { secure_zero(work, sizeof(Poly) * 2 * MAX_K); free(work); }
    free(a);
    return ret;
}

static void pke_decrypt(const Set *s, const uint8_t *dk, const uint8_t *c, uint8_t *m)
{
    Poly u, sk, w, v;
    int i, j;

    memset(w, 0, sizeof(w));
    for (i = 0; i < s->k; i++) {
        decode(u, c + 32 * (size_t)(s->du * i), s->du);
        for (j = 0; j < N; j++) {
            u[j] = decompress(u[j], s->du);
        }
        ntt(u);
        decode(sk, dk + 384 * (size_t)i, 12);
        for (j = 0; j < N; j++) {
            sk[j] = reduce(sk[j]);                  /* Некоректний ключ не повинен порушити арифметику */
        }
        mul_add(w, sk, u);
    }
    intt(w);
    decode(v, c + 32 * (size_t)(s->du * s->k), s->dv);
    memset(m, 0, SYM);
    for (j = 0; j < N; j++) {
        uint16_t bit = compress(sub(decompress(v[j], s->dv), w[j]), 1);
        m[j >> 3] |= (uint8_t)(bit << (j & 7));
    }
    secure_zero(u, sizeof(u));
    secure_zero(sk, sizeof(sk));
    secure_zero(w, sizeof(w));
    secure_zero(v, sizeof(v));
}

/* ---- ML-KEM ---- */

int mlkem_generate_seed(ByteArray **seed)
{
    int ret = RET_OK;
    ByteArray *out = NULL;

    CHECK_PARAM(seed != NULL);
    CHECK_NOT_NULL(out = ba_alloc_by_len(MLKEM_SEED_SIZE));
    DO(drbg_random(out));
    *seed = out;
    out = NULL;

cleanup:
    ba_free_private(out);
    return ret;
}

int mlkem_keypair_from_seed(MlkemParams params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey)
{
    if (self_test_require(SELF_TEST_ID_MLKEM) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *dk = NULL, *ek = NULL;
    size_t pke;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(seed != NULL && seed->len == MLKEM_SEED_SIZE);
    CHECK_PARAM(privkey != NULL || pubkey != NULL);

    pke = 384 * (size_t)s->k;
    CHECK_NOT_NULL(dk = ba_alloc_by_len(dk_size(s)));
    CHECK_NOT_NULL(ek = ba_alloc_by_len(ek_size(s)));
    DO(pke_keygen(s, seed->buf, ek->buf, dk->buf));
    /* dk = dk_pke || ek || H(ek) || z */
    memcpy(dk->buf + pke, ek->buf, ek->len);
    DO(sha3(SHA3_VARIANT_256, ek->buf, ek->len, NULL, 0, dk->buf + pke + ek->len, SYM));
    memcpy(dk->buf + pke + ek->len + SYM, seed->buf + SYM, SYM);

    if (privkey != NULL) {
        *privkey = dk;
        dk = NULL;
    }
    if (pubkey != NULL) {
        *pubkey = ek;
        ek = NULL;
    }

cleanup:
    ba_free_private(dk);
    ba_free(ek);
    return ret;
}

int mlkem_check_pubkey(MlkemParams params, const ByteArray *pubkey)
{
    int ret = RET_OK, i, j;
    const Set *s = get_set(params);
    Poly t;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL);
    if (pubkey->len != ek_size(s)) {
        return RET_INVALID_PUBLIC_KEY;
    }
    for (i = 0; i < s->k; i++) {
        decode(t, pubkey->buf + 384 * (size_t)i, 12);
        for (j = 0; j < N; j++) {
            if (t[j] >= Q) {
                return RET_INVALID_PUBLIC_KEY;
            }
        }
    }

cleanup:
    return ret;
}

int mlkem_check_privkey(MlkemParams params, const ByteArray *privkey)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    uint8_t h[SYM];
    size_t pke;

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL);
    if (privkey->len != dk_size(s)) {
        return RET_INVALID_PRIVATE_KEY;
    }
    pke = 384 * (size_t)s->k;
    DO(sha3(SHA3_VARIANT_256, privkey->buf + pke, ek_size(s), NULL, 0, h, SYM));
    if (memcmp(h, privkey->buf + pke + ek_size(s), SYM) != 0) {
        ret = RET_INVALID_PRIVATE_KEY;
    }

cleanup:
    return ret;
}

int mlkem_get_pubkey(MlkemParams params, const ByteArray *privkey, ByteArray **pubkey)
{
    int ret = RET_OK;
    const Set *s = get_set(params);

    CHECK_PARAM(pubkey != NULL);
    DO(mlkem_check_privkey(params, privkey));
    CHECK_NOT_NULL(*pubkey = ba_alloc_from_uint8(privkey->buf + 384 * (size_t)s->k, ek_size(s)));

cleanup:
    return ret;
}

int mlkem_encapsulate(MlkemParams params, const ByteArray *pubkey, const ByteArray *msg, ByteArray **ciphertext, ByteArray **secret)
{
    if (self_test_require(SELF_TEST_ID_MLKEM) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *random = NULL, *c = NULL, *k = NULL;
    uint8_t h[SYM], kr[2 * SYM];

    CHECK_PARAM(ciphertext != NULL && secret != NULL);
    CHECK_PARAM(msg == NULL || msg->len == MLKEM_MSG_SIZE);
    DO(mlkem_check_pubkey(params, pubkey));
    if (msg == NULL) {
        CHECK_NOT_NULL(random = ba_alloc_by_len(MLKEM_MSG_SIZE));
        DO(drbg_random(random));
        msg = random;
    }

    /* (K, r) = G(m || H(ek)) */
    DO(sha3(SHA3_VARIANT_256, pubkey->buf, pubkey->len, NULL, 0, h, SYM));
    DO(sha3(SHA3_VARIANT_512, msg->buf, SYM, h, SYM, kr, sizeof(kr)));
    CHECK_NOT_NULL(c = ba_alloc_by_len(ct_size(s)));
    DO(pke_encrypt(s, pubkey->buf, msg->buf, kr + SYM, c->buf));
    CHECK_NOT_NULL(k = ba_alloc_from_uint8(kr, SYM));
    *ciphertext = c;
    *secret = k;
    c = NULL;
    k = NULL;

cleanup:
    secure_zero(kr, sizeof(kr));
    ba_free_private(random);
    ba_free(c);
    ba_free_private(k);
    return ret;
}

int mlkem_decapsulate(MlkemParams params, const ByteArray *privkey, const ByteArray *ciphertext, ByteArray **secret)
{
    if (self_test_require(SELF_TEST_ID_MLKEM) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *again = NULL, *k = NULL;
    const uint8_t *ek, *h, *z;
    uint8_t m[SYM], kr[2 * SYM], rejected[SYM], differ = 0, mask;
    size_t pke, i;

    CHECK_PARAM(secret != NULL);
    DO(mlkem_check_privkey(params, privkey));
    CHECK_PARAM(ciphertext != NULL && ciphertext->len == ct_size(s));

    pke = 384 * (size_t)s->k;
    ek = privkey->buf + pke;
    h = ek + ek_size(s);
    z = h + SYM;

    pke_decrypt(s, privkey->buf, ciphertext->buf, m);
    DO(sha3(SHA3_VARIANT_512, m, SYM, h, SYM, kr, sizeof(kr)));
    DO(shake(SHA3_VARIANT_SHAKE256, z, SYM, ciphertext->buf, ciphertext->len, rejected, SYM));
    CHECK_NOT_NULL(again = ba_alloc_by_len(ct_size(s)));
    DO(pke_encrypt(s, ek, m, kr + SYM, again->buf));

    /* Повторне зашифрування має дати той самий шифротекст; якщо ні - секретом є значення відмови */
    for (i = 0; i < again->len; i++) {
        differ |= again->buf[i] ^ ciphertext->buf[i];
    }
    mask = (uint8_t)(0u - ((uint32_t)(differ | (uint8_t)(0u - differ)) >> 7));
    for (i = 0; i < SYM; i++) {
        kr[i] = (uint8_t)((kr[i] & ~mask) | (rejected[i] & mask));
    }
    CHECK_NOT_NULL(k = ba_alloc_from_uint8(kr, SYM));
    *secret = k;
    k = NULL;

cleanup:
    secure_zero(m, sizeof(m));
    secure_zero(kr, sizeof(kr));
    secure_zero(rejected, sizeof(rejected));
    ba_free_private(again);
    ba_free_private(k);
    return ret;
}

#include "self-test/mlkem.inc"
