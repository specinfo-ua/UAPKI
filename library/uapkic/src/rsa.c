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

#define FILE_MARKER "uapkic/rsa.c"

#include <memory.h>

#include "rsa.h"
#include "self-test-internal.h"
#include "math-int-internal.h"
#include "math-gfp-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"
#include "drbg.h"

typedef enum {
    RSA_MODE_NONE = 0,
    RSA_MODE_ENCRYPT_PKCS,
    RSA_MODE_DECRYPT_PKCS,
    RSA_MODE_ENCRYPT_OAEP,
    RSA_MODE_DECRYPT_OAEP,
    RSA_MODE_SIGN_PKCS,
    RSA_MODE_VERIFY_PKCS,
    RSA_MODE_SIGN_PSS,
    RSA_MODE_VERIFY_PSS
} RsaMode;

struct RsaCtx_st {
    RsaMode mode_id;
    HashAlg hash_alg;
    ByteArray *label;
    size_t salt_len;
    GfpCtx *gfp;
    WordArray *e;
    WordArray *d;
    /* Китайська теорема про лишки (rsa_set_crt): p, q, d mod (p - 1), d mod (q - 1), q^(-1) mod p, e */
    GfpCtx *gfp_p;
    GfpCtx *gfp_q;
    WordArray *dp;
    WordArray *dq;
    WordArray *qinv;
    WordArray *crt_e;
};

static void rsa_crt_free(RsaCtx *ctx)
{
    gfp_free(ctx->gfp_p);
    gfp_free(ctx->gfp_q);
    wa_free_private(ctx->dp);
    wa_free_private(ctx->dq);
    wa_free_private(ctx->qinv);
    wa_free(ctx->crt_e);
    ctx->gfp_p = NULL;
    ctx->gfp_q = NULL;
    ctx->dp = NULL;
    ctx->dq = NULL;
    ctx->qinv = NULL;
    ctx->crt_e = NULL;
}

/* Найменша довжина ключа, який створюється (FIPS 186-5, 5.1), і найбільша довжина будь-якого ключа */
#define MIN_RSA_BITS    (2048)
#define MAX_RSA_BITS    (8192)

/* Кількість ітерацій перевірки простоти: найбільша з таблиці B.1 FIPS 186-5 для p і q від 1024 біт */
#define RSA_PRIME_ITERATIONS 5

/* Число без нульових старших байтів */
static ByteArray *wa_to_be_short(const WordArray *wa)
{
    return wa_to_be(wa, (int_bit_len(wa) + 7) / 8);
}

/* Довжина модуля в байтах */
static size_t rsa_len(const RsaCtx *ctx)
{
    return (int_bit_len(ctx->gfp->p) + 7) / 8;
}

/* Усі одиниці, якщо a = b, інакше 0: без розгалужень */
static size_t mask_equal(size_t a, size_t b)
{
    const size_t x = a ^ b;

    return ((x | ((size_t)0 - x)) >> (8 * sizeof(size_t) - 1)) - 1;
}

static int mgf(HashAlg hash_alg, const void *seed, size_t seed_len, uint8_t *mask, size_t mask_len)
{
    int ret = RET_OK;
    ByteArray *bseed = NULL;
    ByteArray *bhash = NULL;
    ByteArray *count = NULL;
    HashCtx *hash_ctx = NULL;
    size_t hlen;
    size_t offset = 0;
    const int idx = 3;
    size_t iter;

    hlen = hash_get_size(hash_alg);
    iter = 1 + (mask_len - 1) / hlen;

    CHECK_NOT_NULL(count = ba_alloc_by_len(4));
    DO(ba_set(count, 0));

    CHECK_NOT_NULL(bseed = ba_alloc_from_uint8(seed, seed_len));

    CHECK_NOT_NULL(hash_ctx = hash_alloc(hash_alg));

    for (count->buf[idx] = 0; count->buf[idx] < iter; count->buf[idx]++) {
        DO(hash_update(hash_ctx, bseed));
        DO(hash_update(hash_ctx, count));
        ba_free(bhash);
        bhash = NULL;
        DO(hash_final(hash_ctx, &bhash));
        memcpy(mask + offset, bhash->buf, hlen < mask_len - offset ? hlen : mask_len - offset);
        offset += hlen;
    }

cleanup:

    ba_free_private(bseed);
    ba_free_private(bhash);
    ba_free(count);
    hash_free(hash_ctx);

    return ret;
}

static uint8_t* oaep_get_lhash(HashAlg hash_alg, const ByteArray* label)
{
    int ret = RET_OK;
    uint8_t* H = NULL;
    ByteArray* hash_ba = NULL;
    HashCtx* hash_ctx = NULL;

    CHECK_NOT_NULL(hash_ctx = hash_alloc(hash_alg));
    if (label != NULL) {
        DO(hash_update(hash_ctx, label));
    }
    DO(hash_final(hash_ctx, &hash_ba));
    MALLOC_CHECKED(H, hash_ba->len);
    memcpy(H, ba_get_buf_const(hash_ba), ba_get_len(hash_ba));

cleanup:
    hash_free(hash_ctx);
    ba_free(hash_ba);
    if (ret != RET_OK) {
        free(H);
        H = NULL;
    }
    return H;
}

/* Число менше за модуль (RFC 8017, 5.1.1, 5.1.2, 5.2.1, 5.2.2); src зводиться до довжини модуля */
static int rsa_check_range(const GfpCtx *gfp, WordArray *src)
{
    int ret = RET_OK;

    if (int_cmp(src, gfp->p) >= 0) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    DO(wa_change_len(src, gfp->p->len));

cleanup:

    return ret;
}

/* dst = src^x mod n */
static int rsaedp(const GfpCtx *gfp, const WordArray *x, WordArray *src, WordArray **dst)
{
    int ret = RET_OK;

    DO(rsa_check_range(gfp, src));
    CHECK_NOT_NULL(*dst = wa_alloc(gfp->p->len));
    gfp_mod_pow(gfp, src, x, *dst);

cleanup:

    return ret;
}

/* dst = src^d mod n; з множниками модуля (rsa_set_crt) - за китайською теоремою про лишки (RFC 8017, 5.1.2).
   Результат перевіряється відкритою експонентою: помилка в обчисленні видала б множник модуля */
static int rsa_private_op(const RsaCtx *ctx, WordArray *src, WordArray **dst)
{
    int ret = RET_OK;
    WordArray *c = NULL, *m1 = NULL, *m2 = NULL, *t = NULL, *h = NULL, *m = NULL, *m2e = NULL, *chk = NULL;
    size_t k;

    if (ctx->gfp_p == NULL) {
        return rsaedp(ctx->gfp, ctx->d, src, dst);
    }

    DO(rsa_check_range(ctx->gfp, src));

    k = ctx->gfp_p->p->len;
    CHECK_NOT_NULL(c = wa_alloc(k));
    CHECK_NOT_NULL(m1 = wa_alloc(k));
    CHECK_NOT_NULL(m2 = wa_alloc(k));
    CHECK_NOT_NULL(t = wa_alloc(k));
    CHECK_NOT_NULL(h = wa_alloc(k));
    CHECK_NOT_NULL(m = wa_alloc(2 * k));
    CHECK_NOT_NULL(chk = wa_alloc(2 * k));

    /* m1 = src^dP mod p, m2 = src^dQ mod q */
    gfp_mod(ctx->gfp_p, src, c);
    gfp_mod_pow(ctx->gfp_p, c, ctx->dp, m1);
    gfp_mod(ctx->gfp_q, src, c);
    gfp_mod_pow(ctx->gfp_q, c, ctx->dq, m2);

    /* h = qInv * (m1 - m2) mod p, m = m2 + q * h */
    gfp_mod(ctx->gfp_p, m2, t);
    gfp_mod_sub(ctx->gfp_p, m1, t, t);
    gfp_mod_mul(ctx->gfp_p, ctx->qinv, t, h);
    int_mul(h, ctx->gfp_q->p, m);
    CHECK_NOT_NULL(m2e = wa_copy_with_alloc(m2));
    DO(wa_change_len(m2e, 2 * k));
    int_add(m, m2e, m);

    gfp_mod_pow(ctx->gfp, m, ctx->crt_e, chk);
    if (int_equals(chk, src)) {
        *dst = m;
        m = NULL;
    }
    else {
        DO(rsaedp(ctx->gfp, ctx->d, src, dst));
    }

cleanup:
    wa_free_private(c);
    wa_free_private(m1);
    wa_free_private(m2);
    wa_free_private(t);
    wa_free_private(h);
    wa_free_private(m);
    wa_free_private(m2e);
    wa_free_private(chk);
    return ret;
}

static int rsa_encrypt_pkcs1_v1_5(const RsaCtx *ctx, const ByteArray *data, ByteArray **out)
{
    const size_t len = rsa_len(ctx);
    uint8_t *em = NULL;
    ByteArray *ps = NULL;
    ByteArray *rnd = NULL;
    WordArray *wm = NULL;
    WordArray *wc = NULL;
    size_t i;
    int ret = RET_OK;

    if (data->len + 11 > len) {
        SET_ERROR(RET_DATA_TOO_LONG);
    }

    /* PS - випадкові ненульові байти */
    CHECK_NOT_NULL(ps = ba_alloc_by_len(len - data->len - 3));
    DO(drbg_random(ps));
    CHECK_NOT_NULL(rnd = ba_alloc_by_len(1));
    for (i = 0; i < ps->len; i++) {
        while (ps->buf[i] == 0) {
            DO(drbg_random(rnd));
            ps->buf[i] = rnd->buf[0];
        }
    }

    /* EM = 0x00 || 0x02 || PS || 0x00 || M (RFC 8017, 7.2.1) */
    MALLOC_CHECKED(em, len);
    em[0] = 0;
    em[1] = 2;
    memcpy(em + 2, ps->buf, ps->len);
    em[2 + ps->len] = 0;
    memcpy(em + 3 + ps->len, data->buf, data->len);

    CHECK_NOT_NULL(wm = wa_alloc_from_be(em, len));
    DO(rsaedp(ctx->gfp, ctx->e, wm, &wc));
    CHECK_NOT_NULL(*out = wa_to_be(wc, rsa_len(ctx)));

cleanup:

    secure_free(em, len);
    ba_free_private(ps);
    ba_free_private(rnd);
    wa_free_private(wm);
    wa_free(wc);

    return ret;
}

/*
 * Розшифрування (RFC 8017, 7.1.2, 7.2.2). Доповнення перевіряється без розгалужень, а помилка завжди одна:
 * якщо за відповіддю або часом видно, що саме неправильно, підібрані шифротексти розкривають повідомлення
 * (атаки Блейхенбахера і Менгера).
 */
static int rsa_decrypt_pkcs1_v1_5(const RsaCtx *ctx, const ByteArray *data, ByteArray **out)
{
    const size_t len = rsa_len(ctx);
    WordArray *wc = NULL;
    WordArray *wm = NULL;
    ByteArray *em = NULL;
    size_t bad;
    size_t found = 0;
    size_t sep = 0;
    size_t i;
    int ret = RET_OK;

    if ((len < 11) || (data->len != len)) {
        SET_ERROR(RET_RSA_DECRYPTION_ERROR);
    }

    CHECK_NOT_NULL(wc = wa_alloc_from_be(data->buf, data->len));
    if (rsa_private_op(ctx, wc, &wm) != RET_OK) {
        SET_ERROR(RET_RSA_DECRYPTION_ERROR);
    }
    CHECK_NOT_NULL(em = wa_to_be(wm, rsa_len(ctx)));

    /* EM = 0x00 || 0x02 || PS || 0x00 || M: sep - перший нульовий байт після PS, у PS не менше 8 байтів */
    bad = em->buf[0] | (em->buf[1] ^ 2);
    for (i = 2; i < len; i++) {
        const size_t is_zero = mask_equal(em->buf[i], 0);

        sep |= i & is_zero & ~found;
        found |= is_zero;
    }
    bad |= ~found;
    for (i = 2; i < 10; i++) {
        bad |= mask_equal(sep, i);
    }
    if (bad != 0) {
        SET_ERROR(RET_RSA_DECRYPTION_ERROR);
    }

    CHECK_NOT_NULL(*out = ba_alloc_from_uint8(em->buf + sep + 1, len - sep - 1));

cleanup:

    wa_free(wc);
    wa_free_private(wm);
    ba_free_private(em);

    return ret;
}

static int rsa_encrypt_oaep(const RsaCtx *ctx, const ByteArray *msg, const ByteArray *L, const ByteArray* seed, ByteArray **out)
{
    const size_t len = rsa_len(ctx);
    const size_t hlen = hash_get_size(ctx->hash_alg);
    const size_t dblen = len - hlen - 1;
    WordArray *wm = NULL;
    WordArray *wc = NULL;
    uint8_t *em = NULL;
    uint8_t *lhash = NULL;
    uint8_t *masked_seed;
    uint8_t *masked_db;
    size_t i;
    int ret = RET_OK;

    if (msg->len + 2 * hlen + 2 > len) {
        SET_ERROR(RET_DATA_TOO_LONG);
    }

    CHECK_NOT_NULL(lhash = oaep_get_lhash(ctx->hash_alg, L));

    /*
     *                     +--------+------+------+-----+
     *                DB = |  lHash |  PS  | 0x01 |  M  |
     *                     +--------+------+------+-----+
     *                                    |
     *          +----------+              V
     *          |   seed   |--> MGF ---> xor
     *          +----------+              |
     *                |                   |
     *       +--+     V                   |
     *       |00|    xor <----- MGF <-----|
     *       +--+     |                   |
     *         |      |                   |
     *         V      V                   V
     *       +--+----------+----------------------------+
     * EM =  |00|maskedSeed|          maskedDB          |
     *       +--+----------+----------------------------+
     */
    MALLOC_CHECKED(em, len);
    em[0] = 0;
    masked_seed = em + 1;
    masked_db = em + 1 + hlen;

    DO(mgf(ctx->hash_alg, seed->buf, hlen, masked_db, dblen));
    for (i = 0; i < hlen; i++) {
        masked_db[i] ^= lhash[i];
    }
    masked_db[dblen - msg->len - 1] ^= 0x01;
    for (i = 0; i < msg->len; i++) {
        masked_db[dblen - msg->len + i] ^= msg->buf[i];
    }

    DO(mgf(ctx->hash_alg, masked_db, dblen, masked_seed, hlen));
    for (i = 0; i < hlen; i++) {
        masked_seed[i] ^= seed->buf[i];
    }

    CHECK_NOT_NULL(wm = wa_alloc_from_be(em, len));
    DO(rsaedp(ctx->gfp, ctx->e, wm, &wc));
    CHECK_NOT_NULL(*out = wa_to_be(wc, rsa_len(ctx)));

cleanup:

    wa_free_private(wm);
    wa_free(wc);
    secure_free(em, len);
    free(lhash);
    return ret;
}

static int rsa_decrypt_oaep(const RsaCtx *ctx, const ByteArray *data, ByteArray **out)
{
    const size_t len = rsa_len(ctx);
    const size_t hlen = hash_get_size(ctx->hash_alg);
    const size_t dblen = len - hlen - 1;
    WordArray *wc = NULL;
    WordArray *wm = NULL;
    ByteArray *em = NULL;
    uint8_t *lhash = NULL;
    uint8_t *mask = NULL;
    uint8_t *seed;
    uint8_t *db;
    size_t bad;
    size_t found = 0;
    size_t sep = 0;
    size_t i;
    int ret = RET_OK;

    if ((len < 2 * hlen + 2) || (data->len != len)) {
        SET_ERROR(RET_RSA_DECRYPTION_ERROR);
    }

    CHECK_NOT_NULL(lhash = oaep_get_lhash(ctx->hash_alg, ctx->label));

    CHECK_NOT_NULL(wc = wa_alloc_from_be(data->buf, data->len));
    if (rsa_private_op(ctx, wc, &wm) != RET_OK) {
        SET_ERROR(RET_RSA_DECRYPTION_ERROR);
    }
    CHECK_NOT_NULL(em = wa_to_be(wm, rsa_len(ctx)));

    /* EM = Y || maskedSeed || maskedDB */
    MALLOC_CHECKED(mask, dblen);
    seed = em->buf + 1;
    db = em->buf + 1 + hlen;
    DO(mgf(ctx->hash_alg, db, dblen, mask, hlen));
    for (i = 0; i < hlen; i++) {
        seed[i] ^= mask[i];
    }
    DO(mgf(ctx->hash_alg, seed, hlen, mask, dblen));
    for (i = 0; i < dblen; i++) {
        db[i] ^= mask[i];
    }

    /* Y = 0, DB = lHash || PS || 0x01 || M: sep - перший ненульовий байт після lHash, він дорівнює 0x01 */
    bad = em->buf[0];
    for (i = 0; i < hlen; i++) {
        bad |= db[i] ^ lhash[i];
    }
    for (i = hlen; i < dblen; i++) {
        const size_t is_first = ~mask_equal(db[i], 0) & ~found;

        sep |= i & is_first;
        bad |= (db[i] ^ 0x01) & is_first;
        found |= is_first;
    }
    bad |= ~found;
    if (bad != 0) {
        SET_ERROR(RET_RSA_DECRYPTION_ERROR);
    }

    CHECK_NOT_NULL(*out = ba_alloc_from_uint8(db + sep + 1, dblen - sep - 1));

cleanup:

    wa_free(wc);
    wa_free_private(wm);
    ba_free_private(em);
    secure_free(mask, dblen);
    free(lhash);

    return ret;
}

RsaCtx *rsa_alloc(void)
{
    if (self_test_require(SELF_TEST_ID_RSA) != RET_OK) {
        return NULL;
    }

    RsaCtx *ctx = NULL;
    int ret = RET_OK;

    CALLOC_CHECKED(ctx, sizeof(RsaCtx));

    ctx->e = NULL;
    ctx->d = NULL;
    ctx->gfp = NULL;
    ctx->hash_alg = HASH_ALG_UNDEFINED;

cleanup:

    return ctx;
}

/**
 * Генерує просте число для ключа RSA (FIPS 186-5, A.1.3, кроки 4 і 5).
 *
 * @param bits довжина простого числа в бітах
 * @param e відкрита експонента
 * @param p перше просте число, якщо генерується друге, або NULL
 * @param out просте число
 *
 * @return код помилки
 */
static int rsa_gen_prime(size_t bits, const WordArray *e, const WordArray *p, WordArray **out)
{
    const size_t len = WA_LEN_FROM_BITS(bits);
    const size_t max_attempts = (p == NULL) ? 10 * bits : 20 * bits;
    ByteArray *rnd = NULL;
    WordArray *x = NULL;
    WordArray *xx = NULL;
    WordArray *x1 = NULL;
    WordArray *gcd = NULL;
    WordArray *diff = NULL;
    WordArray *min_diff = NULL;
    bool is_prime = false;
    size_t i;
    int ret = RET_OK;

    CHECK_NOT_NULL(rnd = ba_alloc_by_len(len * WORD_BYTE_LENGTH));
    CHECK_NOT_NULL(x = wa_alloc(len));
    CHECK_NOT_NULL(xx = wa_alloc(2 * len));
    CHECK_NOT_NULL(x1 = wa_alloc(len));
    CHECK_NOT_NULL(gcd = wa_alloc(len));
    CHECK_NOT_NULL(diff = wa_alloc(len));

    /* min_diff = 2^(bits - 100) */
    CHECK_NOT_NULL(min_diff = wa_alloc_with_one(len));
    int_lshift(min_diff, bits - 100, min_diff);

    for (i = 0; i < max_attempts; i++) {
        /* Випадкове непарне x >= sqrt(2) * 2^(bits - 1), тобто x^2 має рівно 2 * bits біт */
        do {
            DO(drbg_random(rnd));
            DO(wa_from_ba(rnd, x));
            int_truncate(x, bits);
            x->buf[0] |= 1;
            int_sqr(x, xx);
        } while (int_bit_len(xx) != 2 * bits);

        /* |x - p| > 2^(bits - 100) */
        if (p != NULL) {
            if (int_sub(x, p, diff) < 0) {
                int_sub(p, x, diff);
            }
            if (int_cmp(diff, min_diff) <= 0) {
                continue;
            }
        }

        if (int_has_small_factor(x)) {
            continue;
        }

        /* НСД(x - 1, e) = 1 */
        DO(wa_copy(x, x1));
        x1->buf[0]--;
        DO(int_gcd(x1, e, gcd));
        if (!int_is_one(gcd)) {
            continue;
        }

        DO(int_is_prime(x, RSA_PRIME_ITERATIONS, &is_prime));
        if (is_prime) {
            *out = x;
            x = NULL;
            goto cleanup;
        }
    }

    SET_ERROR(RET_INVALID_RSA_N);

cleanup:

    ba_free_private(rnd);
    wa_free_private(x);
    wa_free_private(xx);
    wa_free_private(x1);
    wa_free_private(gcd);
    wa_free_private(diff);
    wa_free(min_diff);

    return ret;
}

int rsa_generate_privkey_ext(const size_t bits, const ByteArray *e, ByteArray **n,
                             ByteArray **d, ByteArray **p, ByteArray **q, ByteArray **dmp1, ByteArray **dmq1, ByteArray **iqmp)
{
    if (self_test_require(SELF_TEST_ID_RSA) != RET_OK) {
        return RET_SELF_TEST_FAIL;
    }

    WordArray *we = NULL;
    WordArray *wp = NULL;
    WordArray *wq = NULL;
    WordArray *wn = NULL;
    WordArray *wp1 = NULL;
    WordArray *wq1 = NULL;
    WordArray *gcd = NULL;
    WordArray *fi = NULL;
    WordArray *lcm = NULL;
    WordArray *wd = NULL;
    WordArray *wdmp1 = NULL;
    WordArray *wdmq1 = NULL;
    WordArray *wiqmp = NULL;
    GfpCtx *gfp_p = NULL;
    size_t len;
    int ret = RET_OK;

    CHECK_PARAM((bits >= MIN_RSA_BITS) && (bits <= MAX_RSA_BITS) && (bits % 256 == 0));
    CHECK_PARAM(e != NULL);
    CHECK_PARAM(n != NULL);
    CHECK_PARAM(d != NULL);
    CHECK_PARAM(p != NULL);
    CHECK_PARAM(q != NULL);
    CHECK_PARAM(dmp1 != NULL);
    CHECK_PARAM(dmq1 != NULL);
    CHECK_PARAM(iqmp != NULL);

    len = WA_LEN_FROM_BITS(bits / 2);

    /* e непарне, 2^16 < e < 2^256 (FIPS 186-5, A.1.1) */
    CHECK_NOT_NULL(we = wa_alloc_from_be(e->buf, e->len));
    CHECK_PARAM(((we->buf[0] & 1) == 1) && (int_bit_len(we) > 16) && (int_bit_len(we) <= 256));
    DO(wa_change_len(we, len));

    DO(rsa_gen_prime(bits / 2, we, NULL, &wp));
    DO(rsa_gen_prime(bits / 2, we, wp, &wq));

    /* p > q */
    if (int_cmp(wp, wq) < 0) {
        WordArray *tmp = wp;
        wp = wq;
        wq = tmp;
    }

    CHECK_NOT_NULL(wn = wa_alloc(2 * len));
    int_mul(wp, wq, wn);

    /* lcm = НСК(p - 1, q - 1) */
    CHECK_NOT_NULL(wp1 = wa_copy_with_alloc(wp));
    wp1->buf[0]--;
    CHECK_NOT_NULL(wq1 = wa_copy_with_alloc(wq));
    wq1->buf[0]--;
    CHECK_NOT_NULL(fi = wa_alloc(2 * len));
    int_mul(wp1, wq1, fi);
    CHECK_NOT_NULL(gcd = wa_alloc(len));
    DO(int_gcd(wp1, wq1, gcd));
    CHECK_NOT_NULL(lcm = wa_alloc(2 * len));
    int_div(fi, gcd, lcm, NULL);

    /* d = e^(-1) mod lcm, d > 2^(bits / 2) */
    DO(wa_change_len(we, 2 * len));
    CHECK_NOT_NULL(wd = wa_alloc(2 * len));
    DO(int_mod_inv(we, lcm, wd));
    if (int_bit_len(wd) <= bits / 2) {
        SET_ERROR(RET_INVALID_RSA_D);
    }

    /* d mod (p - 1), d mod (q - 1), q^(-1) mod p */
    CHECK_NOT_NULL(wdmp1 = wa_alloc(len));
    int_div(wd, wp1, NULL, wdmp1);
    CHECK_NOT_NULL(wdmq1 = wa_alloc(len));
    int_div(wd, wq1, NULL, wdmq1);
    CHECK_NOT_NULL(gfp_p = gfp_alloc(wp));
    CHECK_NOT_NULL(wiqmp = wa_alloc(len));
    gfp_mod_inv(gfp_p, wq, wiqmp);

    CHECK_NOT_NULL(*n = wa_to_be_short(wn));
    CHECK_NOT_NULL(*p = wa_to_be_short(wp));
    CHECK_NOT_NULL(*q = wa_to_be_short(wq));
    CHECK_NOT_NULL(*d = wa_to_be_short(wd));
    CHECK_NOT_NULL(*dmp1 = wa_to_be_short(wdmp1));
    CHECK_NOT_NULL(*dmq1 = wa_to_be_short(wdmq1));
    CHECK_NOT_NULL(*iqmp = wa_to_be_short(wiqmp));

cleanup:

    wa_free(we);
    wa_free(wn);
    wa_free_private(wp);
    wa_free_private(wq);
    wa_free_private(wp1);
    wa_free_private(wq1);
    wa_free_private(gcd);
    wa_free_private(fi);
    wa_free_private(lcm);
    wa_free_private(wd);
    wa_free_private(wdmp1);
    wa_free_private(wdmq1);
    wa_free_private(wiqmp);
    gfp_free(gfp_p);

    return ret;
}

static int rsa_init_private(RsaCtx* ctx, const ByteArray* n, const ByteArray* d)
{
    int ret = RET_OK;
    WordArray* wn = NULL;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM((ba_get_len(n) != 0) && (ba_get_len(n) <= MAX_RSA_BITS / 8));
    CHECK_PARAM(d != NULL);

    ctx->mode_id = RSA_MODE_NONE;
    rsa_crt_free(ctx);
    wa_free_private(ctx->d);
    CHECK_NOT_NULL(ctx->d = wa_alloc_from_be(d->buf, d->len));

    wa_free(ctx->e);
    ctx->e = NULL;

    gfp_free(ctx->gfp);
    ctx->gfp = NULL;
    CHECK_NOT_NULL(wn = wa_alloc_from_be(n->buf, n->len));
    CHECK_NOT_NULL(ctx->gfp = gfp_alloc(wn));

    CHECK_PARAM(int_cmp(ctx->d, ctx->gfp->p) < 0);
    DO(wa_change_len(ctx->d, ctx->gfp->p->len));

cleanup:
    wa_free(wn);
    return ret;
}

static int rsa_init_public(RsaCtx* ctx, const ByteArray* n, const ByteArray* e)
{
    int ret = RET_OK;
    WordArray* wn = NULL;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM((ba_get_len(n) != 0) && (ba_get_len(n) <= MAX_RSA_BITS / 8));
    CHECK_PARAM(e != NULL);

    ctx->mode_id = RSA_MODE_NONE;
    wa_free_private(ctx->d);
    ctx->d = NULL;

    wa_free(ctx->e);
    CHECK_NOT_NULL(ctx->e = wa_alloc_from_be(e->buf, e->len));
    /* RFC 8017, 3.1: e від 3 до n - 1; взаємно просте з парним lambda(n) - непарне */
    CHECK_PARAM(((ctx->e->buf[0] & 1) == 1) && (int_bit_len(ctx->e) > 1));

    gfp_free(ctx->gfp);
    ctx->gfp = NULL;
    CHECK_NOT_NULL(wn = wa_alloc_from_be(n->buf, n->len));
    CHECK_NOT_NULL(ctx->gfp = gfp_alloc(wn));
    CHECK_PARAM(int_cmp(ctx->e, ctx->gfp->p) < 0);
    DO(wa_change_len(ctx->e, ctx->gfp->p->len));

cleanup:
    wa_free(wn);
    return ret;
}

int rsa_init_encrypt_pkcs1_v1_5(RsaCtx *ctx, const ByteArray *n, const ByteArray *e)
{
    int ret = RET_OK;
    DO(rsa_init_public(ctx, n, e));
    ctx->mode_id = RSA_MODE_ENCRYPT_PKCS;

cleanup:
    return ret;
}

int rsa_init_decrypt_pkcs1_v1_5(RsaCtx *ctx, const ByteArray *n, const ByteArray *d)
{
    int ret = RET_OK;

    DO(rsa_init_private(ctx, n, d));
    ctx->mode_id = RSA_MODE_DECRYPT_PKCS;

cleanup:
    return ret;
}

int rsa_set_crt(RsaCtx *ctx, const ByteArray *e, const ByteArray *p, const ByteArray *q,
        const ByteArray *dp, const ByteArray *dq, const ByteArray *qinv)
{
    int ret = RET_OK;
    WordArray *wp = NULL, *wq = NULL;
    size_t k;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM((ctx->gfp != NULL) && (ctx->d != NULL));
    CHECK_PARAM((e != NULL) && (p != NULL) && (q != NULL) && (dp != NULL) && (dq != NULL) && (qinv != NULL));

    rsa_crt_free(ctx);

    /* Множники однакової довжини, разом - довжини модуля */
    CHECK_NOT_NULL(wp = wa_alloc_from_be(p->buf, p->len));
    CHECK_NOT_NULL(wq = wa_alloc_from_be(q->buf, q->len));
    k = int_word_len(wp);
    if ((k == 0) || (k != int_word_len(wq)) || (2 * k != ctx->gfp->p->len) || !(wp->buf[0] & 1) || !(wq->buf[0] & 1)) {
        SET_ERROR(RET_INVALID_PARAM);
    }
    DO(wa_change_len(wp, k));
    DO(wa_change_len(wq, k));

    CHECK_NOT_NULL(ctx->gfp_p = gfp_alloc(wp));
    CHECK_NOT_NULL(ctx->gfp_q = gfp_alloc(wq));
    CHECK_NOT_NULL(ctx->dp = wa_alloc_from_be(dp->buf, dp->len));
    CHECK_NOT_NULL(ctx->dq = wa_alloc_from_be(dq->buf, dq->len));
    CHECK_NOT_NULL(ctx->qinv = wa_alloc_from_be(qinv->buf, qinv->len));
    CHECK_NOT_NULL(ctx->crt_e = wa_alloc_from_be(e->buf, e->len));
    if ((int_word_len(ctx->dp) > k) || (int_word_len(ctx->dq) > k) || (int_word_len(ctx->qinv) > k)) {
        SET_ERROR(RET_INVALID_PARAM);
    }
    DO(wa_change_len(ctx->dp, k));
    DO(wa_change_len(ctx->dq, k));
    DO(wa_change_len(ctx->qinv, k));

cleanup:
    wa_free_private(wp);
    wa_free_private(wq);
    if (ret != RET_OK && ctx != NULL) {
        rsa_crt_free(ctx);
    }
    return ret;
}

int rsa_init_sign_pkcs1_v1_5(RsaCtx *ctx, HashAlg hash_alg, const ByteArray *n, const ByteArray *d)
{
    int ret = RET_OK;

    DO(rsa_init_private(ctx, n, d));
    ctx->hash_alg = hash_alg;
    ctx->mode_id = RSA_MODE_SIGN_PKCS;

cleanup:
    return ret;
}

int rsa_init_verify_pkcs1_v1_5(RsaCtx *ctx, HashAlg hash_alg, const ByteArray *n, const ByteArray *e)
{
    int ret = RET_OK;

    DO(rsa_init_public(ctx, n, e));
    ctx->hash_alg = hash_alg;
    ctx->mode_id = RSA_MODE_VERIFY_PKCS;

cleanup:
    return ret;
}

int rsa_init_encrypt_oaep(RsaCtx *ctx, HashAlg hash_alg, ByteArray *label, const ByteArray *n, const ByteArray *e)
{
    int ret = RET_OK;

    DO(rsa_init_public(ctx, n, e));

    if (rsa_len(ctx) < 2 * hash_get_size(hash_alg) + 2) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    ctx->label = label;
    ctx->hash_alg = hash_alg;
    ctx->mode_id = RSA_MODE_ENCRYPT_OAEP;

cleanup:
    return ret;
}

int rsa_init_decrypt_oaep(RsaCtx *ctx, HashAlg hash_alg, ByteArray *label, const ByteArray *n, const ByteArray *d)
{
    int ret = RET_OK;

    DO(rsa_init_private(ctx, n, d));

    ctx->hash_alg = hash_alg;
    ctx->label = label;
    ctx->mode_id = RSA_MODE_DECRYPT_OAEP;

cleanup:
    return ret;
}

int rsa_init_sign_pss(RsaCtx* ctx, HashAlg hash_alg, const ByteArray* n, const ByteArray* d)
{
    int ret = RET_OK;
    size_t hlen, modulus_len;

    hlen = hash_get_size(hash_alg);
    if (hlen == 0) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    DO(rsa_init_private(ctx, n, d));
    modulus_len = (int_bit_len(ctx->gfp->p) + 6) / 8;

    if (modulus_len < hlen * 2) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    if (modulus_len >= hlen * 2 + 2) {
        ctx->salt_len = hlen;
    }
    else {
        ctx->salt_len = modulus_len - hlen - 2;
    }

    ctx->hash_alg = hash_alg;
    ctx->mode_id = RSA_MODE_SIGN_PSS;

cleanup:
    return ret;
}

int rsa_init_verify_pss(RsaCtx* ctx, HashAlg hash_alg, size_t salt_len, const ByteArray* n, const ByteArray* e)
{
    int ret = RET_OK;

    if (hash_get_size(hash_alg) == 0) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    DO(rsa_init_public(ctx, n, e));

    ctx->salt_len = salt_len;
    ctx->hash_alg = hash_alg;
    ctx->mode_id = RSA_MODE_VERIFY_PSS;

cleanup:
    return ret;
}

void rsa_free(RsaCtx* ctx)
{
    if (ctx) {
        wa_free_private(ctx->e);
        wa_free_private(ctx->d);
        gfp_free(ctx->gfp);
        rsa_crt_free(ctx);
    }
    free(ctx);
}

int rsa_encrypt(RsaCtx *ctx, const ByteArray *data, ByteArray **encrypted_data)
{
    int ret = RET_OK;
    ByteArray *salt = NULL;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(data != NULL);
    CHECK_PARAM(encrypted_data != NULL);

    switch (ctx->mode_id) {
        case RSA_MODE_ENCRYPT_OAEP:
            CHECK_NOT_NULL(salt = ba_alloc_by_len(hash_get_size(ctx->hash_alg)));
            DO(drbg_random(salt));
            DO(rsa_encrypt_oaep(ctx, data, ctx->label, salt, encrypted_data));
            break;
        case RSA_MODE_ENCRYPT_PKCS:
            DO(rsa_encrypt_pkcs1_v1_5(ctx, data, encrypted_data));
            break;
        default:
        SET_ERROR(RET_INVALID_CTX_MODE);
    }

cleanup:
    ba_free(salt);
    return ret;
}

int rsa_decrypt(RsaCtx *ctx, const ByteArray *encrypted_data, ByteArray **data)
{
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(data != NULL);
    CHECK_PARAM(encrypted_data != NULL);

    switch (ctx->mode_id) {
        case RSA_MODE_DECRYPT_OAEP:
            DO(rsa_decrypt_oaep(ctx, encrypted_data, data));
            break;
        case RSA_MODE_DECRYPT_PKCS:
            DO(rsa_decrypt_pkcs1_v1_5(ctx, encrypted_data, data));
            break;
        default:
        SET_ERROR(RET_INVALID_CTX_MODE);
    }

cleanup:

    return ret;
}

static const uint8_t* pkcs15_get_aid(HashAlg hash_alg, size_t* aid_len)
{
    static const uint8_t AID_SHA1[] = {
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14 };
    static const uint8_t AID_SHA256[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
        0x00, 0x04, 0x20 };
    static const uint8_t AID_SHA512_224[] = {
        0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05, 0x05,
        0x00, 0x04, 0x1c };
    static const uint8_t AID_SHA512_256[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06, 0x05,
        0x00, 0x04, 0x20 };
    static const uint8_t AID_SHA384[] = {
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
        0x00, 0x04, 0x30 };
    static const uint8_t AID_SHA512[] = {
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
        0x00, 0x04, 0x40 };
    static const uint8_t AID_SHA224[] = {
        0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04, 0x05,
        0x00, 0x04, 0x1c };
    static const uint8_t AID_SHA3_224[] = {
        0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x07, 0x05,
        0x00, 0x04, 0x1c };
    static const uint8_t AID_SHA3_256[] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08, 0x05,
        0x00, 0x04, 0x20 };
    static const uint8_t AID_SHA3_384[] = {
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x09, 0x05,
        0x00, 0x04, 0x30 };
    static const uint8_t AID_SHA3_512[] = {
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0A, 0x05,
        0x00, 0x04, 0x40 };


    if (hash_alg == HASH_ALG_SHA1) {
        *aid_len = sizeof(AID_SHA1);
        return AID_SHA1;
    }
    else if (hash_alg == HASH_ALG_SHA256) {
        *aid_len = sizeof(AID_SHA256);
        return AID_SHA256;
    }
    else if (hash_alg == HASH_ALG_SHA384) {
        *aid_len = sizeof(AID_SHA384);
        return AID_SHA384;
    }
    else if (hash_alg == HASH_ALG_SHA512_224) {
        *aid_len = sizeof(AID_SHA512_224);
        return AID_SHA512_224;
    }
    else if (hash_alg == HASH_ALG_SHA512_256) {
        *aid_len = sizeof(AID_SHA512_256);
        return AID_SHA512_256;
    }
    else if (hash_alg == HASH_ALG_SHA512) {
        *aid_len = sizeof(AID_SHA512);
        return AID_SHA512;
    }
    else if (hash_alg == HASH_ALG_SHA224) {
        *aid_len = sizeof(AID_SHA224);
        return AID_SHA224;
    }
    else if (hash_alg == HASH_ALG_SHA3_224) {
        *aid_len = sizeof(AID_SHA3_224);
        return AID_SHA3_224;
    }
    else if (hash_alg == HASH_ALG_SHA3_256) {
        *aid_len = sizeof(AID_SHA3_256);
        return AID_SHA3_256;
    }
    else if (hash_alg == HASH_ALG_SHA3_384) {
        *aid_len = sizeof(AID_SHA3_384);
        return AID_SHA3_384;
    }
    else if (hash_alg == HASH_ALG_SHA3_512) {
        *aid_len = sizeof(AID_SHA3_512);
        return AID_SHA3_512;
    }

    return NULL;
}

static int rsa_sign_pkcs1_v1_5(RsaCtx *ctx, const ByteArray *H, ByteArray **sign)
{
    WordArray *em_wa = NULL;
    WordArray *sign_wa = NULL;
    size_t len;
    uint8_t *em = NULL;
    const uint8_t* aid;
    size_t aid_len;
    size_t hlen;
    int ret = RET_OK;

    len = (int_bit_len(ctx->gfp->p) + 7) >> 3;
    CHECK_NOT_NULL(aid = pkcs15_get_aid(ctx->hash_alg, &aid_len));
    hlen = hash_get_size(ctx->hash_alg);
    if (H->len != hlen) {
        SET_ERROR(RET_INVALID_HASH_LEN);
    }

    CHECK_PARAM((size_t)(aid_len + hlen + 11) <= len);
    CHECK_NOT_NULL(em = malloc(len));

    // EM = 0x00 || 0x01 || PS || 0x00 || AlgorithmIdentifier || HASH.
    em[0] = 0;
    em[1] = 1;
    memset(em + 2, 0xff, len - aid_len - hlen - 3);
    em[len - hlen - aid_len - 1] = 0;
    memcpy(em + len - hlen - aid_len, aid, aid_len);
    DO(ba_to_uint8(H, em + len - hlen, hlen));

    CHECK_NOT_NULL(em_wa = wa_alloc_from_be(em, len));
    DO(rsa_private_op(ctx, em_wa, &sign_wa));

    CHECK_NOT_NULL(*sign = wa_to_be(sign_wa, rsa_len(ctx)));

cleanup:

    wa_free(em_wa);
    wa_free(sign_wa);
    free(em);

    return ret;
}

static int rsa_verify_pkcs1_v1_5(RsaCtx *ctx, const ByteArray* H, const ByteArray *sign)
{
    size_t len;
    uint8_t *em = NULL;
    const uint8_t* aid;
    size_t aid_len;
    size_t hlen;
    WordArray *em_wa = NULL;
    WordArray *sign_wa = NULL;
    int ret = RET_OK;
    size_t i;
    uint8_t aid_noparams[32];

    if (ctx->mode_id != RSA_MODE_VERIFY_PKCS) {
        SET_ERROR(RET_INVALID_CTX_MODE);
    }

    len = ctx->gfp->p->len * WORD_BYTE_LENGTH;
    CHECK_NOT_NULL(em = malloc(len));
    CHECK_NOT_NULL(aid = pkcs15_get_aid(ctx->hash_alg, &aid_len));
    hlen = hash_get_size(ctx->hash_alg);
    if (H->len != hlen) {
        SET_ERROR(RET_INVALID_HASH_LEN);
    }

    /* Підпис - рівно довжини модуля (RFC 8017, 8.2.2, крок 1) */
    if (sign->len != rsa_len(ctx)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    CHECK_NOT_NULL(sign_wa = wa_alloc_from_be(sign->buf, sign->len));
    DO(rsaedp(ctx->gfp, ctx->e, sign_wa, &em_wa));

    DO(wa_to_uint8(em_wa, em, len));
    len = (int_bit_len(ctx->gfp->p) + 7) >> 3;
    DO(uint8_swap(em, len, em, len));

    //  DigestInfo of the signer without the NULL parameters of the hash AlgorithmIdentifier: accepted too
    //  (RFC 8017, B.1: "implementations MUST accept AlgorithmIdentifier values both without parameters and with
    //  NULL parameters"). The block is still compared with an exact encoding, nothing is parsed
    if (
        (aid_len >= 8) && (aid_len <= sizeof(aid_noparams) + 2) && (aid[0] == 0x30) && (aid[2] == 0x30) && (aid[4] == 0x06) &&
        ((size_t)aid[5] + 10 == aid_len) && (aid[6 + aid[5]] == 0x05) && (aid[7 + aid[5]] == 0x00) &&
        (len >= hlen + aid_len + 11) && (em[len - hlen - aid_len - 1] != 0)
    ) {
        const size_t oid_end = 6 + (size_t)aid[5];
        memcpy(aid_noparams, aid, oid_end);
        aid_noparams[1] = (uint8_t)(aid[1] - 2);
        aid_noparams[3] = (uint8_t)(aid[3] - 2);
        memcpy(aid_noparams + oid_end, aid + oid_end + 2, aid_len - oid_end - 2);
        aid = aid_noparams;
        aid_len -= 2;
    }

    if ((len < hlen + aid_len + 11) || (em[0] != 0) || (em[1] != 1) || (em[len - hlen - aid_len - 1] != 0)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    for (i = len - aid_len - hlen - 2; i >= 2; i--) {
        if (em[i] != 0xff) {
            SET_ERROR(RET_VERIFY_FAILED);
        }
    }

    if (memcmp(em + len - aid_len - hlen, aid, aid_len)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    if (memcmp(em + len - hlen, ba_get_buf_const(H), hlen)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

cleanup:

    free(em);
    wa_free(em_wa);
    wa_free(sign_wa);

    return ret;
}

static int rsa_pss_encode(RsaCtx* ctx, const ByteArray* H, const ByteArray* salt, ByteArray** encoded)
{
    int ret = RET_OK;
    HashCtx* hctx = NULL;
    uint8_t* mask = NULL;
    ByteArray* zero = NULL;
    ByteArray* hash = NULL;
    ByteArray* out = NULL;
    size_t i, hlen, modulus_len, msb, salt_len = 0, offset = 0;
    
    hlen = hash_get_size(ctx->hash_alg);
    if (H->len != hlen) {
        SET_ERROR(RET_INVALID_HASH_LEN);
    }

    msb = int_bit_len(ctx->gfp->p) - 1;
    modulus_len = (msb + 8) / 8;

    salt_len = salt->len;

    if (modulus_len < hlen + salt_len + 2) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    CHECK_NOT_NULL(hctx = hash_alloc(ctx->hash_alg));

    // hash = H((eight) 0x00 || msghash || salt)
    CHECK_NOT_NULL(zero = ba_alloc_by_len(8));
    memset(zero->buf, 0, 8);
    DO(hash_update(hctx, zero));
    DO(hash_update(hctx, H));
    DO(hash_update(hctx, salt));
    DO(hash_final(hctx, &hash));

    // generate DB = PS || 0x01 || salt, PS == modulus_len - salt_len - hlen - 2 zero bytes
    CHECK_NOT_NULL(out = ba_alloc_by_len(modulus_len));
    memset(out->buf, 0, modulus_len);
    out->buf[modulus_len - salt_len - hlen - 2] = 0x01;
    memcpy(out->buf + (modulus_len - salt_len - hlen - 1), salt->buf, salt_len);

    if ((msb & 7) == 0) {
        offset = 1;
    }

    MALLOC_CHECKED(mask, modulus_len - hlen - 1 - offset);
    DO(mgf(ctx->hash_alg, hash->buf, hash->len, mask, modulus_len - hlen - 1 - offset));

    // mask DB
    for (i = 0; i < (modulus_len - hlen - 1 - offset); i++) {
        out->buf[i + offset] ^= mask[i];
    }

    // out is DB || hash || 0xBC
    memcpy(out->buf + modulus_len - hlen - 1, hash->buf, hash->len);
    out->buf[modulus_len - 1] = 0xBC;
    out->buf[0] &= 0xFF >> ((modulus_len << 3) - msb);

    *encoded = out;
    out = NULL;

cleanup:
    ba_free(hash);
    ba_free(zero);
    ba_free(out);
    hash_free(hctx);
    free(mask);
    return ret;
}

static int rsa_pss_decode_check(RsaCtx* ctx, const ByteArray* H, const ByteArray* encoded)
{
    int ret = RET_OK;
    HashCtx* hctx = NULL;
    uint8_t* mask = NULL;
    ByteArray* zero = NULL;
    ByteArray* salt = NULL;
    ByteArray* hash = NULL;
    size_t i, hlen, modulus_len, msb, received_salt_len, offset = 0;

    hlen = hash_get_size(ctx->hash_alg);
    if (H->len != hlen) {
        SET_ERROR(RET_INVALID_HASH_LEN);
    }

    msb = int_bit_len(ctx->gfp->p) - 1;
    modulus_len = (msb + 8) / 8;

    if (modulus_len < hlen * 2) {
        SET_ERROR(RET_INVALID_PARAM);
    }

    if (encoded->buf[modulus_len - 1] != 0xBC) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    if ((encoded->buf[0] & ~(0xFF >> ((modulus_len << 3) - msb))) != 0) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    if ((msb & 7) == 0) {
        offset = 1;
    }

    MALLOC_CHECKED(mask, modulus_len - hlen - 1 - offset);
    DO(mgf(ctx->hash_alg, encoded->buf + modulus_len - hlen - 1, hlen, mask, modulus_len - hlen - 1 - offset));

    if (offset == 0) {
        mask[0] &= 0xFF >> ((modulus_len << 3) - msb);
    }

    for (i = 0; i < modulus_len - hlen - 2 - offset; i++) {
        if ((mask[i] ^ encoded->buf[i + offset]) != 0x00) {
            break;
        }
    }

    //check salt len
    received_salt_len = modulus_len - i - hlen - 2 - offset;
    if ((received_salt_len != ctx->salt_len) && (ctx->salt_len != RSASSA_PSS_SALT_LEN_ANY)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    if ((mask[i] ^ encoded->buf[i + offset]) != 0x01) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    CHECK_NOT_NULL(zero = ba_alloc_by_len(8));
    memset(zero->buf, 0, 8);
    CHECK_NOT_NULL(hctx = hash_alloc(ctx->hash_alg));
    DO(hash_update(hctx, zero));
    DO(hash_update(hctx, H));
    if (received_salt_len > 0) {
        CHECK_NOT_NULL(salt = ba_alloc_by_len(received_salt_len));
        for (i = 0; i < received_salt_len; i++) {
            salt->buf[i] = mask[modulus_len - received_salt_len - hlen - 1 - offset + i] ^
                encoded->buf[modulus_len - received_salt_len - hlen - 1 + i];
        }
        DO(hash_update(hctx, salt));
    }
    DO(hash_final(hctx, &hash));

    if (memcmp(encoded->buf + modulus_len - hlen - 1, hash->buf, hash->len) != 0) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

cleanup:
    ba_free(hash);
    ba_free(zero);
    ba_free(salt);
    hash_free(hctx);
    free(mask);
    return ret;
}

static int rsa_sign_pss(RsaCtx* ctx, const ByteArray* H, const ByteArray* salt, ByteArray** sign)
{
    int ret = RET_OK;
    WordArray* wa_sign = NULL;
    WordArray* wa_encoded = NULL;
    ByteArray* ba_encoded = NULL;

    DO(rsa_pss_encode(ctx, H, salt, &ba_encoded));
    CHECK_NOT_NULL(wa_encoded = wa_alloc_from_be(ba_encoded->buf, ba_encoded->len));
    DO(rsa_private_op(ctx, wa_encoded, &wa_sign));
    CHECK_NOT_NULL(*sign = wa_to_be(wa_sign, rsa_len(ctx)));

cleanup:
    wa_free(wa_sign);
    wa_free(wa_encoded);
    ba_free(ba_encoded);
    return ret;
}

static int rsa_verify_pss(RsaCtx* ctx, const ByteArray* H, const ByteArray* sign)
{
    int ret = RET_OK;
    WordArray* wa_sign = NULL;
    WordArray* wa_encoded = NULL;
    ByteArray* ba_encoded = NULL;

    /* Підпис - рівно довжини модуля (RFC 8017, 8.1.2, крок 1) */
    if (sign->len != rsa_len(ctx)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    CHECK_NOT_NULL(wa_sign = wa_alloc_from_be(sign->buf, sign->len));
    DO(rsaedp(ctx->gfp, ctx->e, wa_sign, &wa_encoded));
    CHECK_NOT_NULL(ba_encoded = wa_to_be(wa_encoded, rsa_len(ctx)));
    DO(rsa_pss_decode_check(ctx, H, ba_encoded));

cleanup:
    wa_free(wa_sign);
    wa_free(wa_encoded);
    ba_free(ba_encoded);
    return ret;
}

int rsa_sign(RsaCtx* ctx, const ByteArray* hash, ByteArray** sign)
{
    int ret = RET_OK;
    ByteArray* ba_salt = NULL;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(hash != NULL);
    CHECK_PARAM(sign != NULL);

    switch (ctx->mode_id) {
    case RSA_MODE_SIGN_PKCS:
        DO(rsa_sign_pkcs1_v1_5(ctx, hash, sign));
        break;
    case RSA_MODE_SIGN_PSS:
        if (ctx->salt_len) {
            // generate and hash random salt
            CHECK_NOT_NULL(ba_salt = ba_alloc_by_len(ctx->salt_len));
            DO(drbg_random(ba_salt));
        }
        DO(rsa_sign_pss(ctx, hash, ba_salt, sign));
        break;
    default:
        SET_ERROR(RET_INVALID_CTX_MODE);
    }

cleanup:
    ba_free(ba_salt);
    return ret;
}

int rsa_verify(RsaCtx* ctx, const ByteArray* hash, const ByteArray* sign)
{
    int ret = RET_OK;

    CHECK_PARAM(ctx != NULL);
    CHECK_PARAM(hash != NULL);
    CHECK_PARAM(sign != NULL);

    switch (ctx->mode_id) {
    case RSA_MODE_VERIFY_PKCS:
        DO(rsa_verify_pkcs1_v1_5(ctx, hash, sign));
        break;
    case RSA_MODE_VERIFY_PSS:
        DO(rsa_verify_pss(ctx, hash, sign));
        break;
    default:
        SET_ERROR(RET_INVALID_CTX_MODE);
    }

cleanup:
    return ret;
}

#include "self-test/rsa.inc"
