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

#define FILE_MARKER "uapkic/mldsa.c"

#include <string.h>
#include "mldsa.h"
#include "self-test-internal.h"
#include "sha3.h"
#include "drbg.h"
#include "byte-array-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"

/*
 * ML-DSA (FIPS 204). Коефіцієнти зберігаються в [0, q); поліном - 256 слів. Усе, що працює з
 * особистим ключем, не має ділень і розгалужень, залежних від даних, крім відхилень, які
 * приписує сам стандарт.
 */

#define N       256
#define Q       8380417u
#define D       13
#define SEED    32
#define CRH     64
#define TR      64
#define MAX_K   8
#define MAX_L   7

typedef uint32_t Poly[N];

typedef struct {
    int k, l, eta, tau, omega;
    uint32_t beta, gamma1, gamma2;
    int gamma1_bits;        /* бітів на коефіцієнт z у пакованому вигляді */
    int eta_bits;           /* бітів на коефіцієнт s1, s2 у пакованому вигляді */
    int w1_bits;
    size_t ctilde;          /* lambda / 4 */
} Set;

static const Set sets[3] = {
    { 4, 4, 2, 39, 80,  78, 1u << 17, (Q - 1) / 88, 18, 3, 6, 32 },
    { 6, 5, 4, 49, 55, 196, 1u << 19, (Q - 1) / 32, 20, 4, 4, 48 },
    { 8, 7, 2, 60, 75, 120, 1u << 19, (Q - 1) / 32, 20, 3, 4, 64 }
};

static const Set *get_set(MldsaParams params)
{
    return (params >= MLDSA_44 && params <= MLDSA_87) ? &sets[params - 1] : NULL;
}

static size_t pk_size(const Set *s) { return SEED + (size_t)s->k * 320; }
static size_t sk_size(const Set *s) { return SEED + SEED + TR + (size_t)(s->k + s->l) * 32 * s->eta_bits + (size_t)s->k * 416; }
static size_t sig_size(const Set *s) { return s->ctilde + (size_t)s->l * 32 * s->gamma1_bits + s->omega + s->k; }

size_t mldsa_pubkey_size(MldsaParams params) { const Set *s = get_set(params); return s ? pk_size(s) : 0; }
size_t mldsa_privkey_size(MldsaParams params) { const Set *s = get_set(params); return s ? sk_size(s) : 0; }

/* ---- Арифметика за модулем q = 2^23 - 2^13 + 1 ---- */

/* x < 2q -> x mod q */
static uint32_t csub(uint32_t x)
{
    x -= Q;
    x += (0u - (x >> 31)) & Q;
    return x;
}

/* x < 2^46 -> x mod q: 2^23 = 2^13 - 1 (mod q), три згортки дають x < 2q */
static uint32_t reduce(uint64_t x)
{
    x = (x >> 23) * 8191 + (x & 0x7FFFFF);
    x = (x >> 23) * 8191 + (x & 0x7FFFFF);
    x = (x >> 23) * 8191 + (x & 0x7FFFFF);
    return csub((uint32_t)x);
}

static uint32_t add(uint32_t a, uint32_t b) { return csub(a + b); }
static uint32_t sub(uint32_t a, uint32_t b) { return csub(a + Q - b); }
static uint32_t mul(uint32_t a, uint32_t b) { return reduce((uint64_t)a * b); }

/* Відстань x від нуля як центрованого лишку */
static uint32_t centred_abs(uint32_t x)
{
    uint32_t over = 0u - (((Q - 1) / 2 - x) >> 31);       /* усі одиниці, якщо x > (q - 1) / 2 */
    return (x & ~over) | ((Q - x) & over);
}

/* zeta ^ brv8(k) mod q, zeta = 1753 */
static const uint32_t zetas[N] = {
          1, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
    7778734, 3542485, 2682288, 2129892, 3764867, 7375178,  557458, 7159240,
    5010068, 4317364, 2663378, 6705802, 4855975, 7946292,  676590, 7044481,
    5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
    3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
     394148,  928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
    3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
    5483103, 3192354,  556856, 3870317, 2917338, 1853806, 3345963, 1858416,
    3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
    2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
    1528066,  482649, 1148858, 5418153, 7814814,  169688, 2462444, 5046034,
    4213992, 4892034, 1987814, 5183169, 1736313,  235407, 5130263, 3258457,
    5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
    7062739, 2461387, 3035980,  621164, 3901472, 7153756, 2925816, 3374250,
    1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
     348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
       1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
    1182243,   87208,  636927, 4415111, 4423672, 6084020, 5095502, 4663471,
    8352605,  822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
    6695264, 4969849, 2678278, 4611469, 4829411,  635956, 8129971, 5925040,
    4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
    3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
    2998219,  141835, 8291116, 2513018, 7025525,  613238, 7070156, 6161950,
    7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
    6757063, 2105286, 6006015, 6346610,  586241, 7200804,  527981, 5637006,
    6903432, 1994046, 2491325, 6987258,  507927, 7192532, 7655613, 6545891,
    5346675, 8041997, 2647994, 3009748, 5767564, 4148469,  749577, 4357667,
    3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
    3994671, 8368538, 7009900, 3020393, 3363542,  214880,  545376, 7609976,
    3105558, 7277073,  508145, 7826699,  860144, 3430436,  140244, 6866265,
    6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
    8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983
};

static void ntt(Poly w)
{
    int m = 0, len, start, j;
    for (len = 128; len >= 1; len >>= 1) {
        for (start = 0; start < N; start += 2 * len) {
            uint32_t z = zetas[++m];
            for (j = start; j < start + len; j++) {
                uint32_t t = mul(z, w[j + len]);
                w[j + len] = sub(w[j], t);
                w[j] = add(w[j], t);
            }
        }
    }
}

static void intt(Poly w)
{
    int m = N, len, start, j;
    for (len = 1; len < N; len <<= 1) {
        for (start = 0; start < N; start += 2 * len) {
            uint32_t z = Q - zetas[--m];
            for (j = start; j < start + len; j++) {
                uint32_t t = w[j];
                w[j] = add(t, w[j + len]);
                w[j + len] = mul(z, sub(t, w[j + len]));
            }
        }
    }
    for (j = 0; j < N; j++) {
        w[j] = mul(w[j], 8347681u);          /* 256 ^ -1 mod q */
    }
}

static void poly_add(Poly r, const Poly a, const Poly b) { int i; for (i = 0; i < N; i++) r[i] = add(a[i], b[i]); }
static void poly_sub(Poly r, const Poly a, const Poly b) { int i; for (i = 0; i < N; i++) r[i] = sub(a[i], b[i]); }
static void poly_mul(Poly r, const Poly a, const Poly b) { int i; for (i = 0; i < N; i++) r[i] = mul(a[i], b[i]); }

/* r = сума за j добутків a[j] * v[j], усе в області NTT */
static void row_mul(Poly r, const Poly *a, const Poly *v, int l)
{
    int i, j;
    memset(r, 0, sizeof(Poly));
    for (j = 0; j < l; j++) {
        for (i = 0; i < N; i++) {
            r[i] = add(r[i], mul(a[j][i], v[j][i]));
        }
    }
}

static uint32_t poly_norm(const Poly a)
{
    uint32_t worst = 0;
    int i;
    for (i = 0; i < N; i++) {
        uint32_t v = centred_abs(a[i]);
        worst ^= (0u - ((worst - v) >> 31)) & (worst ^ v);        /* worst = max(worst, v) */
    }
    return worst;
}

/* ---- Округлення ---- */

/* r = r1 * 2^d + r0, r0 в (-2^(d-1), 2^(d-1)] (як лишок) */
static void power2round(uint32_t r, uint32_t *r1, uint32_t *r0)
{
    uint32_t high = (r + (1u << (D - 1)) - 1) >> D;
    *r1 = high;
    *r0 = sub(r, high << D);
}

/*
 * Decompose: r = r1 * 2 gamma2 + r0, де r0 в (-gamma2, gamma2], а на верхній межі r1 = 0,
 * r0 = r0 - 1. Дільники задано константами, щоб над секретними даними не було команди ділення.
 */
static void decompose(const Set *s, uint32_t r, uint32_t *r1, uint32_t *r0)
{
    uint32_t alpha = 2 * s->gamma2, low, high, wrap, top;
    if (s->gamma2 == (Q - 1) / 32) {
        high = r / ((Q - 1) / 16);
        low = r - high * ((Q - 1) / 16);
    } else {
        high = r / ((Q - 1) / 44);
        low = r - high * ((Q - 1) / 44);
    }
    /* low > gamma2: остача від'ємна, частка на одиницю більша */
    wrap = 0u - ((s->gamma2 - low) >> 31);
    high += wrap & 1;
    low = csub((low + Q - (wrap & alpha)) );
    /* r - r0 = q - 1: r1 = 0, r0 = r0 - 1 */
    top = 0u - ((high * alpha == Q - 1) ? 1u : 0u);
    *r1 = high & ~top;
    *r0 = sub(low, top & 1);
}

static uint32_t high_bits(const Set *s, uint32_t r)
{
    uint32_t r1, r0;
    decompose(s, r, &r1, &r0);
    return r1;
}

static uint32_t use_hint(const Set *s, uint32_t hint, uint32_t r)
{
    uint32_t m = (Q - 1) / (2 * s->gamma2), r1, r0;
    decompose(s, r, &r1, &r0);
    if (!hint) {
        return r1;
    }
    /* r0 > 0 як центроване значення: 1 .. gamma2 */
    if (r0 != 0 && r0 <= s->gamma2) {
        return (r1 + 1 == m) ? 0 : r1 + 1;
    }
    return (r1 == 0) ? m - 1 : r1 - 1;
}

/* ---- SHAKE над буферами ---- */

static int absorb(Sha3Ctx *xof, const uint8_t *data, size_t len)
{
    ByteArray ba;
    if (len == 0) {
        return RET_OK;
    }
    ba.buf = (uint8_t *)data;
    ba.len = len;
    return sha3_update(xof, &ba);
}

static int squeeze(Sha3Ctx *xof, uint8_t *out, size_t len)
{
    ByteArray ba;
    ba.buf = out;
    ba.len = len;
    return sha3_shake_final(xof, &ba);
}

/* H(a || b || c, out_len) на SHAKE256 */
static int shake256(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, const uint8_t *c, size_t c_len,
        uint8_t *out, size_t out_len)
{
    int ret = RET_OK;
    Sha3Ctx *xof = NULL;

    CHECK_NOT_NULL(xof = sha3_alloc(SHA3_VARIANT_SHAKE256));
    DO(absorb(xof, a, a_len));
    DO(absorb(xof, b, b_len));
    DO(absorb(xof, c, c_len));
    DO(squeeze(xof, out, out_len));

cleanup:
    sha3_free(xof);
    return ret;
}

/* ---- Вибірка ---- */

/* RejNTTPoly: рівномірно розподілений поліном області NTT з rho || s || r */
static int expand_a_entry(Poly a, const uint8_t *rho, int r, int s)
{
    int ret = RET_OK, n = 0, i;
    Sha3Ctx *xof = NULL;
    uint8_t index[2], block[168];

    index[0] = (uint8_t)s;
    index[1] = (uint8_t)r;
    CHECK_NOT_NULL(xof = sha3_alloc(SHA3_VARIANT_SHAKE128));
    DO(absorb(xof, rho, SEED));
    DO(absorb(xof, index, 2));
    while (n < N) {
        DO(squeeze(xof, block, sizeof(block)));
        for (i = 0; i + 3 <= (int)sizeof(block) && n < N; i += 3) {
            uint32_t v = block[i] | ((uint32_t)block[i + 1] << 8) | ((uint32_t)(block[i + 2] & 0x7F) << 16);
            if (v < Q) {
                a[n++] = v;
            }
        }
    }

cleanup:
    sha3_free(xof);
    return ret;
}

static int expand_a(const Set *s, Poly *a, const uint8_t *rho)
{
    int ret = RET_OK, r, c;
    for (r = 0; r < s->k; r++) {
        for (c = 0; c < s->l; c++) {
            DO(expand_a_entry(a[r * s->l + c], rho, r, c));
        }
    }
cleanup:
    return ret;
}

/* RejBoundedPoly: коефіцієнти в [-eta, eta] з rho' || index (16 бітів) */
static int sample_bounded(const Set *s, Poly a, const uint8_t *seed, int index)
{
    int ret = RET_OK, n = 0, i, half;
    Sha3Ctx *xof = NULL;
    uint8_t counter[2], block[136];

    counter[0] = (uint8_t)index;
    counter[1] = (uint8_t)(index >> 8);
    CHECK_NOT_NULL(xof = sha3_alloc(SHA3_VARIANT_SHAKE256));
    DO(absorb(xof, seed, CRH));
    DO(absorb(xof, counter, 2));
    while (n < N) {
        DO(squeeze(xof, block, sizeof(block)));
        for (i = 0; i < (int)sizeof(block) && n < N; i++) {
            for (half = 0; half < 2 && n < N; half++) {
                uint32_t z = (block[i] >> (4 * half)) & 15;
                if (s->eta == 2) {
                    if (z < 15) {
                        a[n++] = sub(2, z % 5);
                    }
                } else if (z < 9) {
                    a[n++] = sub(4, z);
                }
            }
        }
    }

cleanup:
    secure_zero(block, sizeof(block));
    sha3_free(xof);
    return ret;
}

/* ---- Пакування ---- */

/* Коефіцієнти як є, по bits бітів */
static void pack_bits(uint8_t *out, const uint32_t *values, int bits)
{
    uint64_t acc = 0;
    int have = 0, i;
    for (i = 0; i < N; i++) {
        acc |= (uint64_t)values[i] << have;
        have += bits;
        while (have >= 8) {
            *out++ = (uint8_t)acc;
            acc >>= 8;
            have -= 8;
        }
    }
}

static void unpack_bits(uint32_t *values, const uint8_t *in, int bits)
{
    uint64_t acc = 0;
    int have = 0, i;
    for (i = 0; i < N; i++) {
        while (have < bits) {
            acc |= (uint64_t)(*in++) << have;
            have += 8;
        }
        values[i] = (uint32_t)(acc & ((1u << bits) - 1));
        acc >>= bits;
        have -= bits;
    }
}

/* BitPack: b - коефіцієнт, для коефіцієнтів у [-a, b] */
static void pack_centred(uint8_t *out, const Poly p, uint32_t b, int bits)
{
    Poly t;
    int i;
    for (i = 0; i < N; i++) {
        t[i] = sub(b, p[i]);
    }
    pack_bits(out, t, bits);
    secure_zero(t, sizeof(t));
}

/* BitUnpack; false, якщо значення більше за span = a + b */
static bool unpack_centred(Poly p, const uint8_t *in, uint32_t b, int bits, uint32_t span)
{
    bool ok = true;
    int i;
    unpack_bits(p, in, bits);
    for (i = 0; i < N; i++) {
        ok &= (p[i] <= span);
        p[i] = sub(b, p[i] <= span ? p[i] : 0);
    }
    return ok;
}

/* SampleInBall: tau коефіцієнтів +-1, решта - нулі */
static int sample_in_ball(const Set *s, Poly c, const uint8_t *ctilde)
{
    int ret = RET_OK, i;
    Sha3Ctx *xof = NULL;
    uint8_t signs[8], j;
    uint64_t bits = 0;

    memset(c, 0, sizeof(Poly));
    CHECK_NOT_NULL(xof = sha3_alloc(SHA3_VARIANT_SHAKE256));
    DO(absorb(xof, ctilde, s->ctilde));
    DO(squeeze(xof, signs, 8));
    for (i = 0; i < 8; i++) {
        bits |= (uint64_t)signs[i] << (8 * i);
    }
    for (i = N - s->tau; i < N; i++) {
        do {
            DO(squeeze(xof, &j, 1));
        } while (j > i);
        c[i] = c[j];
        c[j] = (bits & 1) ? Q - 1 : 1;
        bits >>= 1;
    }

cleanup:
    sha3_free(xof);
    return ret;
}

/* ---- Ключі ---- */

typedef struct {
    const Set *s;
    Poly *a;                    /* k x l, область NTT */
    Poly *s1, *s2, *t0;         /* як зберігаються (без перетворення) */
    uint8_t rho[SEED], key[SEED], tr[TR];
} Secret;

static void secret_free(Secret *sk)
{
    if (sk->a) { free(sk->a); }
    if (sk->s1) { secure_zero(sk->s1, sizeof(Poly) * (size_t)(sk->s->l + 2 * sk->s->k)); free(sk->s1); }
    secure_zero(sk, sizeof(*sk));
}

static int secret_alloc(Secret *sk, const Set *s)
{
    int ret = RET_OK;
    memset(sk, 0, sizeof(*sk));
    sk->s = s;
    CALLOC_CHECKED(sk->a, sizeof(Poly) * (size_t)(s->k * s->l));
    CALLOC_CHECKED(sk->s1, sizeof(Poly) * (size_t)(s->l + 2 * s->k));
    sk->s2 = sk->s1 + s->l;
    sk->t0 = sk->s2 + s->k;
cleanup:
    return ret;
}

/* t = A s1 + s2 */
static int compute_t(const Secret *sk, Poly *t)
{
    int ret = RET_OK, i;
    const Set *s = sk->s;
    Poly *s1hat = NULL;

    MALLOC_CHECKED(s1hat, sizeof(Poly) * (size_t)s->l);
    memcpy(s1hat, sk->s1, sizeof(Poly) * (size_t)s->l);
    for (i = 0; i < s->l; i++) {
        ntt(s1hat[i]);
    }
    for (i = 0; i < s->k; i++) {
        row_mul(t[i], (const Poly *)(sk->a + i * s->l), (const Poly *)s1hat, s->l);
        intt(t[i]);
        poly_add(t[i], t[i], sk->s2[i]);
    }

cleanup:
    if (s1hat) { secure_zero(s1hat, sizeof(Poly) * (size_t)s->l); free(s1hat); }
    return ret;
}

static void encode_pubkey(const Set *s, uint8_t *pk, const uint8_t *rho, const Poly *t)
{
    Poly t1;
    uint32_t t0;
    int i, j;
    memcpy(pk, rho, SEED);
    for (i = 0; i < s->k; i++) {
        for (j = 0; j < N; j++) {
            power2round(t[i][j], &t1[j], &t0);
        }
        pack_bits(pk + SEED + (size_t)i * 320, t1, 10);
    }
}

static int decode_secret(Secret *sk, const Set *s, const ByteArray *privkey)
{
    int ret = RET_OK, i;
    const uint8_t *p;
    size_t eta_len = 32 * (size_t)s->eta_bits;
    bool ok = true;

    CHECK_PARAM(privkey != NULL);
    if (privkey->len != sk_size(s)) {
        ret = RET_INVALID_PRIVATE_KEY;
        ERROR_CREATE(ret);
        goto cleanup;
    }
    DO(secret_alloc(sk, s));
    p = privkey->buf;
    memcpy(sk->rho, p, SEED);
    memcpy(sk->key, p + SEED, SEED);
    memcpy(sk->tr, p + 2 * SEED, TR);
    p += 2 * SEED + TR;
    for (i = 0; i < s->l + s->k; i++, p += eta_len) {
        ok &= unpack_centred(sk->s1[i], p, (uint32_t)s->eta, s->eta_bits, 2 * (uint32_t)s->eta);
    }
    for (i = 0; i < s->k; i++, p += 416) {
        unpack_centred(sk->t0[i], p, 1u << (D - 1), D, (1u << D) - 1);
    }
    if (!ok) {
        ret = RET_INVALID_PRIVATE_KEY;
        ERROR_CREATE(ret);
        goto cleanup;
    }
    DO(expand_a(s, sk->a, sk->rho));

cleanup:
    if (ret != RET_OK) {
        secret_free(sk);
    }
    return ret;
}

int mldsa_generate_seed(ByteArray **seed)
{
    int ret = RET_OK;
    ByteArray *out = NULL;

    CHECK_PARAM(seed != NULL);
    CHECK_NOT_NULL(out = ba_alloc_by_len(MLDSA_SEED_SIZE));
    DO(drbg_random(out));
    *seed = out;
    out = NULL;

cleanup:
    ba_free_private(out);
    return ret;
}

int mldsa_keypair_from_seed(MldsaParams params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey)
{
    if (self_test_require(SELF_TEST_ID_MLDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK, i, j;
    const Set *s = get_set(params);
    Secret sk;
    Poly *t = NULL;
    ByteArray *pk = NULL, *out = NULL;
    uint8_t expanded[SEED + CRH + SEED], kl[2], *p;
    uint32_t t1;

    memset(&sk, 0, sizeof(sk));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(seed != NULL && seed->len == MLDSA_SEED_SIZE);
    CHECK_PARAM(privkey != NULL || pubkey != NULL);

    kl[0] = (uint8_t)s->k;
    kl[1] = (uint8_t)s->l;
    DO(shake256(seed->buf, SEED, kl, 2, NULL, 0, expanded, sizeof(expanded)));
    DO(secret_alloc(&sk, s));
    memcpy(sk.rho, expanded, SEED);
    memcpy(sk.key, expanded + SEED + CRH, SEED);
    DO(expand_a(s, sk.a, sk.rho));
    for (i = 0; i < s->l; i++) {
        DO(sample_bounded(s, sk.s1[i], expanded + SEED, i));
    }
    for (i = 0; i < s->k; i++) {
        DO(sample_bounded(s, sk.s2[i], expanded + SEED, s->l + i));
    }

    MALLOC_CHECKED(t, sizeof(Poly) * (size_t)s->k);
    DO(compute_t(&sk, t));
    CHECK_NOT_NULL(pk = ba_alloc_by_len(pk_size(s)));
    encode_pubkey(s, pk->buf, sk.rho, (const Poly *)t);

    if (privkey != NULL) {
        size_t eta_len = 32 * (size_t)s->eta_bits;
        DO(shake256(pk->buf, pk->len, NULL, 0, NULL, 0, sk.tr, TR));
        CHECK_NOT_NULL(out = ba_alloc_by_len(sk_size(s)));
        p = out->buf;
        memcpy(p, sk.rho, SEED);
        memcpy(p + SEED, sk.key, SEED);
        memcpy(p + 2 * SEED, sk.tr, TR);
        p += 2 * SEED + TR;
        for (i = 0; i < s->l + s->k; i++, p += eta_len) {
            pack_centred(p, sk.s1[i], (uint32_t)s->eta, s->eta_bits);
        }
        for (i = 0; i < s->k; i++, p += 416) {
            for (j = 0; j < N; j++) {
                power2round(t[i][j], &t1, &sk.t0[i][j]);
            }
            pack_centred(p, sk.t0[i], 1u << (D - 1), D);
        }
        *privkey = out;
        out = NULL;
    }
    if (pubkey != NULL) {
        *pubkey = pk;
        pk = NULL;
    }

cleanup:
    secure_zero(expanded, sizeof(expanded));
    if (t) { secure_zero(t, sizeof(Poly) * (size_t)s->k); free(t); }
    if (sk.s) { secret_free(&sk); }
    ba_free(pk);
    ba_free_private(out);
    return ret;
}

int mldsa_get_pubkey(MldsaParams params, const ByteArray *privkey, ByteArray **pubkey)
{
    if (self_test_require(SELF_TEST_ID_MLDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    const Set *s = get_set(params);
    Secret sk;
    Poly *t = NULL;
    ByteArray *pk = NULL;

    memset(&sk, 0, sizeof(sk));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL);
    DO(decode_secret(&sk, s, privkey));
    MALLOC_CHECKED(t, sizeof(Poly) * (size_t)s->k);
    DO(compute_t(&sk, t));
    CHECK_NOT_NULL(pk = ba_alloc_by_len(pk_size(s)));
    encode_pubkey(s, pk->buf, sk.rho, (const Poly *)t);
    *pubkey = pk;
    pk = NULL;

cleanup:
    if (t) { secure_zero(t, sizeof(Poly) * (size_t)s->k); free(t); }
    if (sk.s) { secret_free(&sk); }
    ba_free(pk);
    return ret;
}

/* ---- Підпис ---- */

/* w1Encode від k поліномів, потім c~ = H(mu || w1, lambda / 4) */
static int challenge(const Set *s, uint8_t *ctilde, const uint8_t *mu, const Poly *w1)
{
    int ret = RET_OK, i;
    Sha3Ctx *xof = NULL;
    uint8_t packed[192];
    size_t len = (size_t)(N * s->w1_bits / 8);

    CHECK_NOT_NULL(xof = sha3_alloc(SHA3_VARIANT_SHAKE256));
    DO(absorb(xof, mu, MLDSA_MU_SIZE));
    for (i = 0; i < s->k; i++) {
        pack_bits(packed, w1[i], s->w1_bits);
        DO(absorb(xof, packed, len));
    }
    DO(squeeze(xof, ctilde, s->ctilde));

cleanup:
    sha3_free(xof);
    return ret;
}

/* ML-DSA.Sign_internal, починаючи з mu */
static int sign_mu(const Set *s, const ByteArray *privkey, const uint8_t *mu, const ByteArray *rnd, ByteArray **sign)
{
    if (self_test_require(SELF_TEST_ID_MLDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK, i, j, kappa = 0, hints;
    Secret sk;
    Poly *work = NULL, *s1hat, *s2hat, *t0hat, *y, *z, *w, *w1, *r, c, tmp;
    ByteArray *random = NULL, *out = NULL;
    uint8_t rho2[CRH], mask[640], ctilde[64], *hint_bytes;
    uint8_t counter[2];
    size_t total;
    bool accepted = false;

    memset(&sk, 0, sizeof(sk));
    CHECK_PARAM(sign != NULL);
    CHECK_PARAM(rnd == NULL || rnd->len == MLDSA_RND_SIZE);
    DO(decode_secret(&sk, s, privkey));

    if (rnd == NULL) {
        CHECK_NOT_NULL(random = ba_alloc_by_len(MLDSA_RND_SIZE));
        DO(drbg_random(random));
        rnd = random;
    }
    DO(shake256(sk.key, SEED, rnd->buf, MLDSA_RND_SIZE, mu, MLDSA_MU_SIZE, rho2, CRH));

    total = (size_t)(3 * s->l + 6 * s->k);
    CALLOC_CHECKED(work, sizeof(Poly) * total);
    s1hat = work;
    s2hat = s1hat + s->l;
    t0hat = s2hat + s->k;
    y = t0hat + s->k;
    z = y + s->l;
    w = z + s->l;
    w1 = w + s->k;
    r = w1 + s->k;
    memcpy(s1hat, sk.s1, sizeof(Poly) * (size_t)(s->l + 2 * s->k));
    for (i = 0; i < s->l + 2 * s->k; i++) {
        ntt(s1hat[i]);
    }
    CHECK_NOT_NULL(out = ba_alloc_by_len(sig_size(s)));

    while (!accepted) {
        size_t mask_len = 32 * (size_t)s->gamma1_bits;
        uint32_t worst = 0;

        /* ExpandMask */
        for (i = 0; i < s->l; i++) {
            counter[0] = (uint8_t)(kappa + i);
            counter[1] = (uint8_t)((kappa + i) >> 8);
            DO(shake256(rho2, CRH, counter, 2, NULL, 0, mask, mask_len));
            unpack_centred(y[i], mask, s->gamma1, s->gamma1_bits, 0xFFFFFFFF);
            memcpy(z[i], y[i], sizeof(Poly));
            ntt(z[i]);
        }
        kappa += s->l;

        /* w = A y, w1 = HighBits(w) */
        for (i = 0; i < s->k; i++) {
            row_mul(w[i], (const Poly *)(sk.a + i * s->l), (const Poly *)z, s->l);
            intt(w[i]);
            for (j = 0; j < N; j++) {
                w1[i][j] = high_bits(s, w[i][j]);
            }
        }
        DO(challenge(s, ctilde, mu, (const Poly *)w1));
        DO(sample_in_ball(s, c, ctilde));
        ntt(c);

        /* z = y + c s1 */
        for (i = 0; i < s->l; i++) {
            uint32_t norm;
            poly_mul(tmp, c, s1hat[i]);
            intt(tmp);
            poly_add(z[i], y[i], tmp);
            norm = poly_norm(z[i]);
            worst = (norm > worst) ? norm : worst;
        }
        if (worst >= s->gamma1 - s->beta) {
            continue;
        }

        /* r = w - c s2; його молодша частина має бути малою */
        worst = 0;
        for (i = 0; i < s->k; i++) {
            poly_mul(tmp, c, s2hat[i]);
            intt(tmp);
            poly_sub(r[i], w[i], tmp);
            for (j = 0; j < N; j++) {
                uint32_t r1, r0, v;
                decompose(s, r[i][j], &r1, &r0);
                v = centred_abs(r0);
                worst = (v > worst) ? v : worst;
            }
        }
        if (worst >= s->gamma2 - s->beta) {
            continue;
        }

        /* Підказки: де HighBits(r) відрізняється від HighBits(r + c t0) = w1 */
        hint_bytes = out->buf + s->ctilde + (size_t)s->l * mask_len;
        memset(hint_bytes, 0, (size_t)(s->omega + s->k));
        hints = 0;
        worst = 0;
        for (i = 0; i < s->k && hints <= s->omega; i++) {
            uint32_t norm;
            poly_mul(tmp, c, t0hat[i]);
            intt(tmp);
            norm = poly_norm(tmp);
            worst = (norm > worst) ? norm : worst;
            for (j = 0; j < N; j++) {
                if (high_bits(s, r[i][j]) != high_bits(s, add(r[i][j], tmp[j]))) {
                    if (hints < s->omega) {
                        hint_bytes[hints] = (uint8_t)j;
                    }
                    hints++;
                }
            }
            hint_bytes[s->omega + i] = (uint8_t)(hints <= s->omega ? hints : 0);
        }
        if (worst >= s->gamma2 || hints > s->omega) {
            continue;
        }

        memcpy(out->buf, ctilde, s->ctilde);
        for (i = 0; i < s->l; i++) {
            pack_centred(out->buf + s->ctilde + (size_t)i * mask_len, z[i], s->gamma1, s->gamma1_bits);
        }
        accepted = true;
    }

    *sign = out;
    out = NULL;

cleanup:
    secure_zero(rho2, sizeof(rho2));
    secure_zero(mask, sizeof(mask));
    secure_zero(tmp, sizeof(tmp));
    secure_zero(c, sizeof(c));
    if (work) { secure_zero(work, sizeof(Poly) * total); free(work); }
    if (sk.s) { secret_free(&sk); }
    ba_free_private(random);
    ba_free(out);
    return ret;
}

/* ML-DSA.Verify_internal, починаючи з mu */
static int verify_mu(const Set *s, const ByteArray *pubkey, const uint8_t *mu, const ByteArray *sign)
{
    if (self_test_require(SELF_TEST_ID_MLDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK, i, j, index = 0;
    Poly *work = NULL, *a, *z, *w1, c, t1, tmp;
    const uint8_t *hint_bytes, *p;
    uint8_t ctilde[64], (*hints)[N] = NULL;
    size_t mask_len = 32 * (size_t)s->gamma1_bits;

    CHECK_PARAM(pubkey != NULL && pubkey->len == pk_size(s));
    CHECK_PARAM(sign != NULL);
    if (sign->len != sig_size(s)) {
        ret = RET_VERIFY_FAILED;
        goto cleanup;
    }

    CALLOC_CHECKED(work, sizeof(Poly) * (size_t)(s->k * s->l + s->l + s->k));
    CALLOC_CHECKED(hints, (size_t)s->k * N);
    a = work;
    z = a + s->k * s->l;
    w1 = z + s->l;

    /* Підказки: позиції строго зростають у межах полінома, після останньої - нічого */
    hint_bytes = sign->buf + s->ctilde + (size_t)s->l * mask_len;
    for (i = 0; i < s->k; i++) {
        int end = hint_bytes[s->omega + i], first = index;
        if (end < index || end > s->omega) {
            ret = RET_VERIFY_FAILED;
            goto cleanup;
        }
        for (; index < end; index++) {
            if (index > first && hint_bytes[index - 1] >= hint_bytes[index]) {
                ret = RET_VERIFY_FAILED;
                goto cleanup;
            }
            hints[i][hint_bytes[index]] = 1;
        }
    }
    for (; index < s->omega; index++) {
        if (hint_bytes[index] != 0) {
            ret = RET_VERIFY_FAILED;
            goto cleanup;
        }
    }

    for (i = 0; i < s->l; i++) {
        unpack_centred(z[i], sign->buf + s->ctilde + (size_t)i * mask_len, s->gamma1, s->gamma1_bits, 0xFFFFFFFF);
        if (poly_norm(z[i]) >= s->gamma1 - s->beta) {
            ret = RET_VERIFY_FAILED;
            goto cleanup;
        }
        ntt(z[i]);
    }

    DO(expand_a(s, a, pubkey->buf));
    DO(sample_in_ball(s, c, sign->buf));
    ntt(c);

    /* w' = A z - c t1 2^d, w1' = UseHint(h, w') */
    p = pubkey->buf + SEED;
    for (i = 0; i < s->k; i++, p += 320) {
        unpack_bits(t1, p, 10);
        for (j = 0; j < N; j++) {
            t1[j] <<= D;
        }
        ntt(t1);
        poly_mul(t1, t1, c);
        row_mul(tmp, (const Poly *)(a + i * s->l), (const Poly *)z, s->l);
        poly_sub(tmp, tmp, t1);
        intt(tmp);
        for (j = 0; j < N; j++) {
            w1[i][j] = use_hint(s, hints[i][j], tmp[j]);
        }
    }
    DO(challenge(s, ctilde, mu, (const Poly *)w1));
    if (memcmp(ctilde, sign->buf, s->ctilde) != 0) {
        ret = RET_VERIFY_FAILED;
    }

cleanup:
    free(work);
    free(hints);
    return ret;
}

/* mu = H(tr || prefix || msg, 64) */
static int message_mu(uint8_t *mu, const uint8_t *tr, const uint8_t *prefix, size_t prefix_len, const ByteArray *msg)
{
    return shake256(tr, TR, prefix, prefix_len, msg ? msg->buf : NULL, msg ? msg->len : 0, mu, MLDSA_MU_SIZE);
}

/* 0 || len(ctx) || ctx або 1 || len(ctx) || ctx || OID геш-функції; повертає довжину префікса */
static int prefix(uint8_t *out, size_t *out_len, const ByteArray *ctx, MldsaPreHash pre_hash, const ByteArray *hash)
{
    /* Розміри гешу за останнім байтом ідентифікатора, 1 .. 12 */
    static const uint8_t sizes[13] = { 0, 32, 48, 64, 28, 28, 32, 28, 32, 48, 64, 32, 64 };
    static const uint8_t oid[10] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };
    int ret = RET_OK;
    size_t ctx_len = ctx ? ctx->len : 0, len = 0;

    CHECK_PARAM(ctx_len <= MLDSA_MAX_CTX_SIZE);
    out[len++] = (hash != NULL) ? 1 : 0;
    out[len++] = (uint8_t)ctx_len;
    if (ctx_len) {
        memcpy(out + len, ctx->buf, ctx_len);
        len += ctx_len;
    }
    if (hash != NULL) {
        if (pre_hash < MLDSA_PH_SHA256 || pre_hash > MLDSA_PH_SHAKE256) {
            ret = RET_UNSUPPORTED;
            ERROR_CREATE(ret);
            goto cleanup;
        }
        if (hash->len != sizes[pre_hash]) {
            ret = RET_INVALID_HASH_LEN;
            ERROR_CREATE(ret);
            goto cleanup;
        }
        memcpy(out + len, oid, sizeof(oid));
        len += sizeof(oid);
        out[len++] = (uint8_t)pre_hash;
    }
    *out_len = len;

cleanup:
    return ret;
}

static int sign_message(MldsaParams params, const ByteArray *privkey, const uint8_t *pre, size_t pre_len, const ByteArray *msg,
        const ByteArray *rnd, ByteArray **sign)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    uint8_t mu[MLDSA_MU_SIZE];

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL && privkey->len == sk_size(s));
    DO(message_mu(mu, privkey->buf + 2 * SEED, pre, pre_len, msg));
    DO(sign_mu(s, privkey, mu, rnd, sign));

cleanup:
    return ret;
}

static int verify_message(MldsaParams params, const ByteArray *pubkey, const uint8_t *pre, size_t pre_len, const ByteArray *msg,
        const ByteArray *sign)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    uint8_t tr[TR], mu[MLDSA_MU_SIZE];

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL && pubkey->len == pk_size(s));
    DO(shake256(pubkey->buf, pubkey->len, NULL, 0, NULL, 0, tr, TR));
    DO(message_mu(mu, tr, pre, pre_len, msg));
    ret = verify_mu(s, pubkey, mu, sign);

cleanup:
    return ret;
}

int mldsa_sign(MldsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *ctx, const ByteArray *rnd,
        ByteArray **sign)
{
    int ret = RET_OK;
    uint8_t pre[2 + MLDSA_MAX_CTX_SIZE + 11];
    size_t pre_len = 0;

    DO(prefix(pre, &pre_len, ctx, MLDSA_PH_SHA256, NULL));
    DO(sign_message(params, privkey, pre, pre_len, msg, rnd, sign));
cleanup:
    return ret;
}

int mldsa_verify(MldsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *ctx, const ByteArray *sign)
{
    int ret = RET_OK;
    uint8_t pre[2 + MLDSA_MAX_CTX_SIZE + 11];
    size_t pre_len = 0;

    DO(prefix(pre, &pre_len, ctx, MLDSA_PH_SHA256, NULL));
    ret = verify_message(params, pubkey, pre, pre_len, msg, sign);
cleanup:
    return ret;
}

int mldsa_sign_hash(MldsaParams params, const ByteArray *privkey, MldsaPreHash pre_hash, const ByteArray *hash, const ByteArray *ctx,
        const ByteArray *rnd, ByteArray **sign)
{
    int ret = RET_OK;
    uint8_t pre[2 + MLDSA_MAX_CTX_SIZE + 11];
    size_t pre_len = 0;

    CHECK_PARAM(hash != NULL);
    DO(prefix(pre, &pre_len, ctx, pre_hash, hash));
    DO(sign_message(params, privkey, pre, pre_len, hash, rnd, sign));
cleanup:
    return ret;
}

int mldsa_verify_hash(MldsaParams params, const ByteArray *pubkey, MldsaPreHash pre_hash, const ByteArray *hash, const ByteArray *ctx,
        const ByteArray *sign)
{
    int ret = RET_OK;
    uint8_t pre[2 + MLDSA_MAX_CTX_SIZE + 11];
    size_t pre_len = 0;

    CHECK_PARAM(hash != NULL);
    DO(prefix(pre, &pre_len, ctx, pre_hash, hash));
    ret = verify_message(params, pubkey, pre, pre_len, hash, sign);
cleanup:
    return ret;
}

int mldsa_sign_internal(MldsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *rnd, ByteArray **sign)
{
    return sign_message(params, privkey, NULL, 0, msg, rnd, sign);
}

int mldsa_verify_internal(MldsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *sign)
{
    return verify_message(params, pubkey, NULL, 0, msg, sign);
}

int mldsa_compute_mu(const ByteArray *pubkey, const ByteArray *msg, const ByteArray *ctx, ByteArray **mu)
{
    if (self_test_require(SELF_TEST_ID_MLDSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    int ret = RET_OK;
    ByteArray *out = NULL;
    uint8_t pre[2 + MLDSA_MAX_CTX_SIZE + 11], tr[TR];
    size_t pre_len = 0;

    CHECK_PARAM(pubkey != NULL && mu != NULL);
    DO(prefix(pre, &pre_len, ctx, MLDSA_PH_SHA256, NULL));
    DO(shake256(pubkey->buf, pubkey->len, NULL, 0, NULL, 0, tr, TR));
    CHECK_NOT_NULL(out = ba_alloc_by_len(MLDSA_MU_SIZE));
    DO(message_mu(out->buf, tr, pre, pre_len, msg));
    *mu = out;
    out = NULL;

cleanup:
    ba_free(out);
    return ret;
}

int mldsa_sign_mu(MldsaParams params, const ByteArray *privkey, const ByteArray *mu, const ByteArray *rnd, ByteArray **sign)
{
    int ret = RET_OK;
    const Set *s = get_set(params);

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(mu != NULL && mu->len == MLDSA_MU_SIZE);
    DO(sign_mu(s, privkey, mu->buf, rnd, sign));
cleanup:
    return ret;
}

int mldsa_verify_mu(MldsaParams params, const ByteArray *pubkey, const ByteArray *mu, const ByteArray *sign)
{
    int ret = RET_OK;
    const Set *s = get_set(params);

    CHECK_PARAM(s != NULL);
    CHECK_PARAM(mu != NULL && mu->len == MLDSA_MU_SIZE);
    ret = verify_mu(s, pubkey, mu->buf, sign);
cleanup:
    return ret;
}

#include "self-test/mldsa.inc"
