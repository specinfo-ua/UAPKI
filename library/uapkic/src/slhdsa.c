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

#define FILE_MARKER "uapkic/slhdsa.c"

#include <string.h>
#include "slhdsa.h"
#include "self-test-internal.h"
#include "sha2-internal.h"
#include "sha3-internal.h"
#include "hmac.h"
#include "drbg.h"
#include "byte-array-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"

/*
 * SLH-DSA (FIPS 205). Геш повідомлення підписує ключ FORS, відкритий ключ FORS - ключ WOTS+ з дерева XMSS найнижчого
 * рівня, корінь кожного дерева - ключ WOTS+ з дерева наступного рівня; корінь найвищого дерева - PK.root. Самі ключі не
 * зберігаються: кожен обчислюється з SK.seed і своєї адреси. Біля функцій вказано номери алгоритмів стандарту.
 *
 * Розгалуження й адреси пам'яті залежать лише від гешу повідомлення та індексів ключів, які видно з підпису.
 */

#define W           16      /* довжина ланцюжка WOTS+ */
#define MAX_N       32
#define MAX_LEN     (2 * MAX_N + 3)
#define MAX_K       35
#define MAX_M       49
#define ADRS_SIZE   32

typedef struct {
    int shake;              /* 1 - SHAKE256, 0 - SHA-2 */
    uint32_t n;             /* розмір гешу */
    uint32_t d;             /* рівнів дерев XMSS */
    uint32_t height;        /* h' - висота дерева XMSS */
    uint32_t a;             /* висота дерева FORS */
    uint32_t k;             /* дерев FORS */
    uint32_t m;             /* розмір гешу повідомлення */
} Set;

/* Таблиця 2 */
static const Set sets[12] = {
    { 0, 16,  7, 9, 12, 14, 30 },
    { 0, 16, 22, 3,  6, 33, 34 },
    { 0, 24,  7, 9, 14, 17, 39 },
    { 0, 24, 22, 3,  8, 33, 42 },
    { 0, 32,  8, 8, 14, 22, 47 },
    { 0, 32, 17, 4,  9, 35, 49 },
    { 1, 16,  7, 9, 12, 14, 30 },
    { 1, 16, 22, 3,  6, 33, 34 },
    { 1, 24,  7, 9, 14, 17, 39 },
    { 1, 24, 22, 3,  8, 33, 42 },
    { 1, 32,  8, 8, 14, 22, 47 },
    { 1, 32, 17, 4,  9, 35, 49 }
};

static const Set *get_set(SlhdsaParams params)
{
    return (params >= SLHDSA_SHA2_128S && params <= SLHDSA_SHAKE_256F) ? &sets[params - 1] : NULL;
}

static size_t wots_len(const Set *s) { return 2 * (size_t)s->n + 3; }                       /* значень n байтів */
static size_t fors_size(const Set *s) { return (size_t)s->k * (1 + s->a) * s->n; }
static size_t xmss_size(const Set *s) { return (wots_len(s) + s->height) * s->n; }
static size_t sig_size(const Set *s) { return s->n + fors_size(s) + s->d * xmss_size(s); }

size_t slhdsa_pubkey_size(SlhdsaParams params) { const Set *s = get_set(params); return s ? 2 * (size_t)s->n : 0; }
size_t slhdsa_privkey_size(SlhdsaParams params) { const Set *s = get_set(params); return s ? 4 * (size_t)s->n : 0; }
size_t slhdsa_signature_size(SlhdsaParams params) { const Set *s = get_set(params); return s ? sig_size(s) : 0; }

/* ---- Адреси ADRS (4.2, 4.3) ---- */

enum { WOTS_HASH = 0, WOTS_PK = 1, TREE = 2, FORS_TREE = 3, FORS_ROOTS = 4, WOTS_PRF = 5, FORS_PRF = 6 };

static void put32(uint8_t *out, uint32_t x)
{
    out[0] = (uint8_t)(x >> 24);
    out[1] = (uint8_t)(x >> 16);
    out[2] = (uint8_t)(x >> 8);
    out[3] = (uint8_t)x;
}

/* Дерево XMSS: рівень і номер на рівні; решта адреси - нулі */
static void adrs_init(uint8_t *adrs, uint32_t layer, uint64_t tree)
{
    memset(adrs, 0, ADRS_SIZE);
    put32(adrs, layer);
    put32(adrs + 8, (uint32_t)(tree >> 32));
    put32(adrs + 12, (uint32_t)tree);
}

static void set_type(uint8_t *adrs, uint32_t type)
{
    put32(adrs + 16, type);
    memset(adrs + 20, 0, 12);
}

static void set_keypair(uint8_t *adrs, uint32_t x) { put32(adrs + 20, x); }
static void set_chain(uint8_t *adrs, uint32_t x) { put32(adrs + 24, x); }
static void set_hash(uint8_t *adrs, uint32_t x) { put32(adrs + 28, x); }
static void set_tree_height(uint8_t *adrs, uint32_t x) { put32(adrs + 24, x); }
static void set_tree_index(uint8_t *adrs, uint32_t x) { put32(adrs + 28, x); }

/* Адреса іншого типу для того самого ключа WOTS+ або FORS */
static void adrs_same_key(uint8_t *out, const uint8_t *adrs, uint32_t type)
{
    memcpy(out, adrs, ADRS_SIZE);
    put32(out + 16, type);
    memset(out + 24, 0, 8);
}

/* ---- Геш-функції (11.1, 11.2) ---- */

/* Кожен геш починається з PK.seed (для SHA-2 - доповненого нулями до блоку), тож зберігається стан після нього */
typedef struct {
    const Set *s;
    const uint8_t *sk_seed;     /* NULL, якщо особистий ключ не потрібен */
    Sha2Ctx sha256;
    Sha2Ctx sha512;
    Sha3Ctx shake256;
    Sha2Ctx sha2;               /* робочі: через них проходить SK.seed, тож затираються разом з усім станом */
    Sha3Ctx sha3;
    uint8_t digest[64];
} Hasher;

static void sha2_add(Sha2Ctx *ctx, const uint8_t *data, size_t len)
{
    const ByteArray ba = { (uint8_t *)data, len };
    (void)sha2_update(ctx, &ba);
}

static void shake_add(Sha3Ctx *ctx, const uint8_t *data, size_t len)
{
    const ByteArray ba = { (uint8_t *)data, len };
    (void)sha3_update(ctx, &ba);
}

static void shake_out(Sha3Ctx *ctx, uint8_t *out, size_t len)
{
    ByteArray ba = { out, len };
    (void)sha3_shake_final(ctx, &ba);
}

static void hasher_init(Hasher *h, const Set *s, const uint8_t *sk_seed, const uint8_t *pk_seed)
{
    uint8_t block[SHA512_BLOCK_SIZE] = { 0 };

    h->s = s;
    h->sk_seed = sk_seed;
    memcpy(block, pk_seed, s->n);
    (void)sha2_init(&h->sha256, SHA2_VARIANT_256);
    sha2_add(&h->sha256, block, SHA256_BLOCK_SIZE);
    (void)sha2_init(&h->sha512, SHA2_VARIANT_512);
    sha2_add(&h->sha512, block, SHA512_BLOCK_SIZE);
    (void)sha3_init(&h->shake256, SHA3_VARIANT_SHAKE256);
    shake_add(&h->shake256, pk_seed, s->n);
}

/*
 * PRF і F - над n байтами, H і T_l - над довшими даними: перші n байтів гешу PK.seed || ADRS || data. SHA-2 приймає
 * стиснену адресу; H і T_l для n > 16 використовують SHA-512, решта - SHA-256. out може збігатися з data.
 */
static void adrs_hash(Hasher *h, uint8_t *out, const uint8_t *adrs, const uint8_t *data, size_t len)
{
    const size_t n = h->s->n;
    uint8_t packed[22];

    if (h->s->shake) {
        h->sha3 = h->shake256;
        shake_add(&h->sha3, adrs, ADRS_SIZE);
        shake_add(&h->sha3, data, len);
        shake_out(&h->sha3, out, n);
    }
    else {
        packed[0] = adrs[3];
        memcpy(packed + 1, adrs + 8, 8);
        packed[9] = adrs[19];
        memcpy(packed + 10, adrs + 20, 12);
        h->sha2 = (n > 16 && len > n) ? h->sha512 : h->sha256;
        sha2_add(&h->sha2, packed, sizeof(packed));
        sha2_add(&h->sha2, data, len);
        sha2_final_to(&h->sha2, h->digest);
        memcpy(out, h->digest, n);
    }
}

/* Секретне значення за адресою */
static void prf(Hasher *h, uint8_t *out, const uint8_t *adrs)
{
    adrs_hash(h, out, adrs, h->sk_seed, h->s->n);
}

/* R = PRF_msg(SK.prf, opt_rand, prefix || msg) */
static int prf_msg(const Set *s, uint8_t *r, const uint8_t *sk_prf, const uint8_t *opt_rand, const ByteArray *prefix,
        const ByteArray *msg)
{
    int ret = RET_OK;
    const ByteArray key = { (uint8_t *)sk_prf, s->n }, rnd = { (uint8_t *)opt_rand, s->n };
    Sha3Ctx *sha3 = NULL;
    HmacCtx *hmac = NULL;
    ByteArray *mac = NULL, out = { r, s->n };

    if (s->shake) {
        CHECK_NOT_NULL(sha3 = sha3_alloc(SHA3_VARIANT_SHAKE256));
        DO(sha3_update(sha3, &key));
        DO(sha3_update(sha3, &rnd));
        DO(sha3_update(sha3, prefix));
        DO(sha3_update(sha3, msg));
        DO(sha3_shake_final(sha3, &out));
    }
    else {
        CHECK_NOT_NULL(hmac = hmac_alloc((s->n == 16) ? HASH_ALG_SHA256 : HASH_ALG_SHA512));
        DO(hmac_init(hmac, &key));
        DO(hmac_update(hmac, &rnd));
        DO(hmac_update(hmac, prefix));
        DO(hmac_update(hmac, msg));
        DO(hmac_final(hmac, &mac));
        memcpy(r, mac->buf, s->n);
    }

cleanup:
    sha3_free(sha3);
    hmac_free(hmac);
    ba_free_private(mac);
    return ret;
}

/* H_msg(R, PK.seed, PK.root, prefix || msg), m байтів; для SHA-2 - MGF1 від R || PK.seed || геш */
static void h_msg(const Set *s, uint8_t *out, const uint8_t *r, const uint8_t *pubkey, const ByteArray *prefix, const ByteArray *msg)
{
    const Sha2Variant variant = (s->n == 16) ? SHA2_VARIANT_256 : SHA2_VARIANT_512;
    const size_t digest_len = (s->n == 16) ? 32 : 64;
    Sha3Ctx sha3;
    Sha2Ctx sha2;
    uint8_t digest[64], block[64], counter[4];
    size_t done, part;

    if (s->shake) {
        (void)sha3_init(&sha3, SHA3_VARIANT_SHAKE256);
        shake_add(&sha3, r, s->n);
        shake_add(&sha3, pubkey, 2 * (size_t)s->n);
        shake_add(&sha3, prefix->buf, prefix->len);
        shake_add(&sha3, msg->buf, msg->len);
        shake_out(&sha3, out, s->m);
    }
    else {
        (void)sha2_init(&sha2, variant);
        sha2_add(&sha2, r, s->n);
        sha2_add(&sha2, pubkey, 2 * (size_t)s->n);
        sha2_add(&sha2, prefix->buf, prefix->len);
        sha2_add(&sha2, msg->buf, msg->len);
        sha2_final_to(&sha2, digest);
        for (done = 0; done < s->m; done += part) {
            put32(counter, (uint32_t)(done / digest_len));
            sha2_add(&sha2, r, s->n);
            sha2_add(&sha2, pubkey, s->n);
            sha2_add(&sha2, digest, digest_len);
            sha2_add(&sha2, counter, sizeof(counter));
            sha2_final_to(&sha2, block);
            part = (s->m - done < digest_len) ? s->m - done : digest_len;
            memcpy(out + done, block, part);
        }
    }
}

/* ---- WOTS+ (розділ 5) ---- */

/* 4: count чисел по bits бітів, старші біти - першими */
static void base_2b(uint32_t *out, size_t count, const uint8_t *in, uint32_t bits)
{
    uint32_t total = 0, have = 0;
    size_t i;

    for (i = 0; i < count; i++) {
        while (have < bits) {
            total = (total << 8) | *in++;
            have += 8;
        }
        have -= bits;
        out[i] = (total >> have) & ((1u << bits) - 1);
    }
}

/* 7, 8, рядки 1 - 7: повідомлення цифрами за основою 16 і три цифри контрольної суми */
static void wots_digits(const Set *s, uint32_t *digits, const uint8_t *msg)
{
    const size_t count = 2 * (size_t)s->n;
    uint32_t sum = 0;
    size_t i;

    base_2b(digits, count, msg, 4);
    for (i = 0; i < count; i++) {
        sum += W - 1 - digits[i];
    }
    digits[count] = sum >> 8;
    digits[count + 1] = (sum >> 4) & 15;
    digits[count + 2] = sum & 15;
}

/* 5: ланки від start до end */
static void chain(Hasher *h, uint8_t *x, uint32_t start, uint32_t end, uint8_t *adrs)
{
    uint32_t j;

    for (j = start; j < end; j++) {
        set_hash(adrs, j);
        adrs_hash(h, x, adrs, x, h->s->n);
    }
}

/* 6, рядки 10 - 13: відкритий ключ WOTS+ - геш кінців ланцюжків */
static void wots_compress(Hasher *h, uint8_t *pk, const uint8_t *ends, const uint8_t *adrs)
{
    uint8_t pk_adrs[ADRS_SIZE];

    adrs_same_key(pk_adrs, adrs, WOTS_PK);
    adrs_hash(h, pk, pk_adrs, ends, wots_len(h->s) * h->s->n);
}

/* 6 */
static void wots_pk_gen(Hasher *h, uint8_t *pk, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint8_t ends[MAX_LEN * MAX_N], sk_adrs[ADRS_SIZE];
    uint32_t i;

    adrs_same_key(sk_adrs, adrs, WOTS_PRF);
    for (i = 0; i < wots_len(h->s); i++) {
        set_chain(sk_adrs, i);
        prf(h, ends + i * n, sk_adrs);
        set_chain(adrs, i);
        chain(h, ends + i * n, 0, W - 1, adrs);
    }
    wots_compress(h, pk, ends, adrs);
}

/* 7 */
static void wots_sign(Hasher *h, uint8_t *sig, const uint8_t *msg, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint32_t digits[MAX_LEN], i;
    uint8_t sk_adrs[ADRS_SIZE];

    wots_digits(h->s, digits, msg);
    adrs_same_key(sk_adrs, adrs, WOTS_PRF);
    for (i = 0; i < wots_len(h->s); i++) {
        set_chain(sk_adrs, i);
        prf(h, sig + i * n, sk_adrs);
        set_chain(adrs, i);
        chain(h, sig + i * n, 0, digits[i], adrs);
    }
}

/* 8 */
static void wots_pk_from_sig(Hasher *h, uint8_t *pk, const uint8_t *sig, const uint8_t *msg, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint32_t digits[MAX_LEN], i;
    uint8_t ends[MAX_LEN * MAX_N];

    wots_digits(h->s, digits, msg);
    memcpy(ends, sig, wots_len(h->s) * n);
    for (i = 0; i < wots_len(h->s); i++) {
        set_chain(adrs, i);
        chain(h, ends + i * n, digits[i], W - 1, adrs);
    }
    wots_compress(h, pk, ends, adrs);
}

/* ---- Дерева: спільне для XMSS і FORS ---- */

/* 11, рядки 8 - 18; 17, рядки 8 - 17: від вузла index нульового рівня до кореня шляхом auth. node - вузол і результат */
static void climb(Hasher *h, uint8_t *node, uint32_t index, const uint8_t *auth, uint32_t height, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint8_t pair[2 * MAX_N];
    uint32_t i;

    for (i = 0; i < height; i++) {
        const size_t is_right = index & 1;

        memcpy(pair + is_right * n, node, n);
        memcpy(pair + (1 - is_right) * n, auth + i * n, n);
        index >>= 1;
        set_tree_height(adrs, i + 1);
        set_tree_index(adrs, index);
        adrs_hash(h, node, adrs, pair, 2 * n);
    }
}

/* ---- XMSS (розділ 6) ---- */

/* 9 */
static void xmss_node(Hasher *h, uint8_t *node, uint32_t index, uint32_t height, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint8_t pair[2 * MAX_N];

    if (height == 0) {
        set_type(adrs, WOTS_HASH);
        set_keypair(adrs, index);
        wots_pk_gen(h, node, adrs);
    }
    else {
        xmss_node(h, pair, 2 * index, height - 1, adrs);
        xmss_node(h, pair + n, 2 * index + 1, height - 1, adrs);
        set_type(adrs, TREE);
        set_tree_height(adrs, height);
        set_tree_index(adrs, index);
        adrs_hash(h, node, adrs, pair, 2 * n);
    }
}

/* 10: підпис WOTS+, далі шлях автентифікації */
static void xmss_sign(Hasher *h, uint8_t *sig, const uint8_t *msg, uint32_t index, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint8_t *auth = sig + wots_len(h->s) * n;
    uint32_t j;

    for (j = 0; j < h->s->height; j++) {
        xmss_node(h, auth + j * n, (index >> j) ^ 1, j, adrs);
    }
    set_type(adrs, WOTS_HASH);
    set_keypair(adrs, index);
    wots_sign(h, sig, msg, adrs);
}

/* 11: замінює підписане значення root на корінь дерева */
static void xmss_root_from_sig(Hasher *h, uint8_t *root, uint32_t index, const uint8_t *sig, uint8_t *adrs)
{
    set_type(adrs, WOTS_HASH);
    set_keypair(adrs, index);
    wots_pk_from_sig(h, root, sig, root, adrs);
    set_type(adrs, TREE);
    climb(h, root, index, sig + wots_len(h->s) * h->s->n, h->s->height, adrs);
}

/* ---- Гіпердерево (розділ 7) ---- */

/* 18, рядки 1 - 3: PK.root */
static void ht_root(Hasher *h, uint8_t *root)
{
    uint8_t adrs[ADRS_SIZE];

    adrs_init(adrs, h->s->d - 1, 0);
    xmss_node(h, root, 0, h->s->height, adrs);
}

/* 12: root - підписуване значення, після виклику - корінь найвищого дерева, обчислений за підписом */
static void ht_sign(Hasher *h, uint8_t *sig, uint8_t *root, uint64_t tree, uint32_t leaf)
{
    uint8_t adrs[ADRS_SIZE];
    uint32_t layer;

    for (layer = 0; layer < h->s->d; layer++) {
        adrs_init(adrs, layer, tree);
        xmss_sign(h, sig, root, leaf, adrs);
        xmss_root_from_sig(h, root, leaf, sig, adrs);
        sig += xmss_size(h->s);
        leaf = (uint32_t)tree & ((1u << h->s->height) - 1);
        tree >>= h->s->height;
    }
}

/* 13, без порівняння: замінює підписане значення root на корінь найвищого дерева */
static void ht_root_from_sig(Hasher *h, uint8_t *root, const uint8_t *sig, uint64_t tree, uint32_t leaf)
{
    uint8_t adrs[ADRS_SIZE];
    uint32_t layer;

    for (layer = 0; layer < h->s->d; layer++) {
        adrs_init(adrs, layer, tree);
        xmss_root_from_sig(h, root, leaf, sig, adrs);
        sig += xmss_size(h->s);
        leaf = (uint32_t)tree & ((1u << h->s->height) - 1);
        tree >>= h->s->height;
    }
}

/* ---- FORS (розділ 8) ---- */

/* 14 */
static void fors_sk_gen(Hasher *h, uint8_t *sk, uint32_t index, const uint8_t *adrs)
{
    uint8_t sk_adrs[ADRS_SIZE];

    adrs_same_key(sk_adrs, adrs, FORS_PRF);
    set_tree_index(sk_adrs, index);
    prf(h, sk, sk_adrs);
}

/* 15: index - номер вузла серед вузлів цієї висоти в усіх k деревах */
static void fors_node(Hasher *h, uint8_t *node, uint32_t index, uint32_t height, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint8_t pair[2 * MAX_N];

    if (height == 0) {
        fors_sk_gen(h, node, index, adrs);
        set_tree_height(adrs, 0);
        set_tree_index(adrs, index);
        adrs_hash(h, node, adrs, node, n);
    }
    else {
        fors_node(h, pair, 2 * index, height - 1, adrs);
        fors_node(h, pair + n, 2 * index + 1, height - 1, adrs);
        set_tree_height(adrs, height);
        set_tree_index(adrs, index);
        adrs_hash(h, node, adrs, pair, 2 * n);
    }
}

/* 16: з кожного дерева - секретне значення листка і шлях автентифікації */
static void fors_sign(Hasher *h, uint8_t *sig, const uint32_t *indices, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint32_t i, j;

    for (i = 0; i < h->s->k; i++) {
        const uint32_t index = (i << h->s->a) + indices[i];

        fors_sk_gen(h, sig, index, adrs);
        sig += n;
        for (j = 0; j < h->s->a; j++) {
            fors_node(h, sig, (index >> j) ^ 1, j, adrs);
            sig += n;
        }
    }
}

/* 17 */
static void fors_pk_from_sig(Hasher *h, uint8_t *pk, const uint8_t *sig, const uint32_t *indices, uint8_t *adrs)
{
    const size_t n = h->s->n;
    uint8_t roots[MAX_K * MAX_N], pk_adrs[ADRS_SIZE];
    uint32_t i;

    for (i = 0; i < h->s->k; i++) {
        const uint32_t index = (i << h->s->a) + indices[i];

        set_tree_height(adrs, 0);
        set_tree_index(adrs, index);
        adrs_hash(h, roots + i * n, adrs, sig, n);
        climb(h, roots + i * n, index, sig + n, h->s->a, adrs);
        sig += (1 + (size_t)h->s->a) * n;
    }
    adrs_same_key(pk_adrs, adrs, FORS_ROOTS);
    adrs_hash(h, pk, pk_adrs, roots, h->s->k * n);
}

/* ---- SLH-DSA (розділи 9, 10) ---- */

/* Ключі, якими підписано повідомлення: листок у кожному з k дерев FORS, дерево XMSS і його листок */
typedef struct {
    uint32_t fors[MAX_K];
    uint64_t tree;
    uint32_t leaf;
} Indices;

static uint64_t get_bits(const uint8_t *in, uint32_t bits)
{
    uint64_t x = 0;
    uint32_t i;

    for (i = 0; i < (bits + 7) / 8; i++) {
        x = (x << 8) | in[i];
    }
    return x & (UINT64_MAX >> (64 - bits));
}

/* 19, рядки 5 - 10; 20, рядки 8 - 13 */
static void get_indices(const Set *s, Indices *idx, const uint8_t *r, const uint8_t *pubkey, const ByteArray *prefix,
        const ByteArray *msg)
{
    const uint32_t tree_bits = (s->d - 1) * s->height;
    uint8_t digest[MAX_M], *p = digest;

    h_msg(s, digest, r, pubkey, prefix, msg);
    base_2b(idx->fors, s->k, p, s->a);
    p += (s->k * s->a + 7) / 8;
    idx->tree = get_bits(p, tree_bits);
    p += (tree_bits + 7) / 8;
    idx->leaf = (uint32_t)get_bits(p, s->height);
}

static void fors_adrs(uint8_t *adrs, const Indices *idx)
{
    adrs_init(adrs, 0, idx->tree);
    set_type(adrs, FORS_TREE);
    set_keypair(adrs, idx->leaf);
}

/* 19: підпис M' = prefix || msg */
static int sign_message(SlhdsaParams params, const ByteArray *privkey, const ByteArray *prefix, const ByteArray *msg,
        const ByteArray *rnd, ByteArray **sign)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    const uint8_t *sk_seed, *sk_prf, *pubkey;
    Hasher h;
    Indices idx;
    ByteArray *out = NULL, opt_rand = { NULL, 0 };
    uint8_t rnd_buf[MAX_N], root[MAX_N], adrs[ADRS_SIZE], *sig_fors, *sig_ht;

    memset(&h, 0, sizeof(h));
    DO(self_test_require(SELF_TEST_ID_SLHDSA));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(privkey != NULL && privkey->len == 4 * (size_t)s->n);
    CHECK_PARAM(msg != NULL && sign != NULL);
    CHECK_PARAM(rnd == NULL || rnd->len == s->n);

    opt_rand.buf = rnd_buf;
    opt_rand.len = s->n;
    if (rnd != NULL) {
        memcpy(rnd_buf, rnd->buf, s->n);
    }
    else {
        DO(drbg_random(&opt_rand));
    }

    sk_seed = privkey->buf;
    sk_prf = sk_seed + s->n;
    pubkey = sk_prf + s->n;
    CHECK_NOT_NULL(out = ba_alloc_by_len(sig_size(s)));
    sig_fors = out->buf + s->n;
    sig_ht = sig_fors + fors_size(s);

    DO(prf_msg(s, out->buf, sk_prf, rnd_buf, prefix, msg));
    get_indices(s, &idx, out->buf, pubkey, prefix, msg);
    hasher_init(&h, s, sk_seed, pubkey);
    fors_adrs(adrs, &idx);
    fors_sign(&h, sig_fors, idx.fors, adrs);
    fors_pk_from_sig(&h, root, sig_fors, idx.fors, adrs);
    ht_sign(&h, sig_ht, root, idx.tree, idx.leaf);

    /* Корінь обчислено наново з SK.seed: інший PK.root - зіпсований ключ */
    if (memcmp(root, pubkey + s->n, s->n) != 0) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    *sign = out;
    out = NULL;

cleanup:
    secure_zero(&h, sizeof(h));
    ba_free_private(out);
    return ret;
}

/* 20: перевірка підпису M' = prefix || msg */
static int verify_message(SlhdsaParams params, const ByteArray *pubkey, const ByteArray *prefix, const ByteArray *msg,
        const ByteArray *sign)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    const uint8_t *sig_fors;
    Hasher h;
    Indices idx;
    uint8_t root[MAX_N], adrs[ADRS_SIZE];

    DO(self_test_require(SELF_TEST_ID_SLHDSA));
    CHECK_PARAM(s != NULL);
    CHECK_PARAM(pubkey != NULL && pubkey->len == 2 * (size_t)s->n);
    CHECK_PARAM(msg != NULL && sign != NULL);
    if (sign->len != sig_size(s)) {
        ret = RET_VERIFY_FAILED;
        goto cleanup;
    }

    sig_fors = sign->buf + s->n;
    get_indices(s, &idx, sign->buf, pubkey->buf, prefix, msg);
    hasher_init(&h, s, NULL, pubkey->buf);
    fors_adrs(adrs, &idx);
    fors_pk_from_sig(&h, root, sig_fors, idx.fors, adrs);
    ht_root_from_sig(&h, root, sig_fors + fors_size(s), idx.tree, idx.leaf);
    if (memcmp(root, pubkey->buf + s->n, s->n) != 0) {
        ret = RET_VERIFY_FAILED;
    }

cleanup:
    return ret;
}

int slhdsa_keypair_from_seeds(SlhdsaParams params, const ByteArray *seeds, ByteArray **privkey, ByteArray **pubkey)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    Hasher h;
    ByteArray *sk = NULL, *pk = NULL;
    size_t n;

    memset(&h, 0, sizeof(h));
    DO(self_test_require(SELF_TEST_ID_SLHDSA));
    CHECK_PARAM(s != NULL);
    n = s->n;
    CHECK_PARAM(seeds != NULL && seeds->len == 3 * n);
    CHECK_PARAM(privkey != NULL);

    CHECK_NOT_NULL(sk = ba_alloc_by_len(4 * n));
    memcpy(sk->buf, seeds->buf, 3 * n);
    hasher_init(&h, s, sk->buf, sk->buf + 2 * n);
    ht_root(&h, sk->buf + 3 * n);
    if (pubkey != NULL) {
        CHECK_NOT_NULL(pk = ba_alloc_from_uint8(sk->buf + 2 * n, 2 * n));
        *pubkey = pk;
    }
    *privkey = sk;
    sk = NULL;

cleanup:
    secure_zero(&h, sizeof(h));
    ba_free_private(sk);
    return ret;
}

int slhdsa_generate_keypair(SlhdsaParams params, ByteArray **privkey, ByteArray **pubkey)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    ByteArray *seeds = NULL;

    CHECK_PARAM(s != NULL);
    CHECK_NOT_NULL(seeds = ba_alloc_by_len(3 * (size_t)s->n));
    DO(drbg_random(seeds));
    DO(slhdsa_keypair_from_seeds(params, seeds, privkey, pubkey));

cleanup:
    ba_free_private(seeds);
    return ret;
}

int slhdsa_get_pubkey(SlhdsaParams params, const ByteArray *privkey, ByteArray **pubkey)
{
    int ret = RET_OK;
    const Set *s = get_set(params);
    Hasher h;
    uint8_t root[MAX_N];
    size_t n;

    memset(&h, 0, sizeof(h));
    DO(self_test_require(SELF_TEST_ID_SLHDSA));
    CHECK_PARAM(s != NULL);
    n = s->n;
    CHECK_PARAM(privkey != NULL && privkey->len == 4 * n);
    CHECK_PARAM(pubkey != NULL);

    hasher_init(&h, s, privkey->buf, privkey->buf + 2 * n);
    ht_root(&h, root);
    if (memcmp(root, privkey->buf + 3 * n, n) != 0) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    CHECK_NOT_NULL(*pubkey = ba_alloc_from_uint8(privkey->buf + 2 * n, 2 * n));

cleanup:
    secure_zero(&h, sizeof(h));
    return ret;
}

#define MAX_PREFIX_SIZE  (2 + SLHDSA_MAX_CTX_SIZE + 11)

/* 22 - 25: 0 || len(ctx) || ctx або, для підпису гешу, 1 || len(ctx) || ctx || OID геш-функції */
static int make_prefix(uint8_t *buf, ByteArray *prefix, const ByteArray *ctx, SlhdsaPreHash pre_hash, const ByteArray *hash_value)
{
    /* Розміри гешу за останнім байтом ідентифікатора, 1 .. 12 */
    static const uint8_t sizes[13] = { 0, 32, 48, 64, 28, 28, 32, 28, 32, 48, 64, 32, 64 };
    static const uint8_t oid[10] = { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02 };
    int ret = RET_OK;
    size_t ctx_len = ctx ? ctx->len : 0, len = 0;

    CHECK_PARAM(ctx_len <= SLHDSA_MAX_CTX_SIZE);
    buf[len++] = (hash_value != NULL) ? 1 : 0;
    buf[len++] = (uint8_t)ctx_len;
    if (ctx_len) {
        memcpy(buf + len, ctx->buf, ctx_len);
        len += ctx_len;
    }
    if (hash_value != NULL) {
        if (pre_hash < SLHDSA_PH_SHA256 || pre_hash > SLHDSA_PH_SHAKE256) {
            SET_ERROR(RET_UNSUPPORTED);
        }
        if (hash_value->len != sizes[pre_hash]) {
            SET_ERROR(RET_INVALID_HASH_LEN);
        }
        memcpy(buf + len, oid, sizeof(oid));
        len += sizeof(oid);
        buf[len++] = (uint8_t)pre_hash;
    }
    prefix->buf = buf;
    prefix->len = len;

cleanup:
    return ret;
}

int slhdsa_sign(SlhdsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *ctx, const ByteArray *rnd,
        ByteArray **sign)
{
    int ret = RET_OK;
    uint8_t buf[MAX_PREFIX_SIZE];
    ByteArray prefix;

    DO(make_prefix(buf, &prefix, ctx, SLHDSA_PH_SHA256, NULL));
    DO(sign_message(params, privkey, &prefix, msg, rnd, sign));

cleanup:
    return ret;
}

int slhdsa_verify(SlhdsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *ctx, const ByteArray *sign)
{
    int ret = RET_OK;
    uint8_t buf[MAX_PREFIX_SIZE];
    ByteArray prefix;

    DO(make_prefix(buf, &prefix, ctx, SLHDSA_PH_SHA256, NULL));
    ret = verify_message(params, pubkey, &prefix, msg, sign);

cleanup:
    return ret;
}

int slhdsa_sign_hash(SlhdsaParams params, const ByteArray *privkey, SlhdsaPreHash pre_hash, const ByteArray *hash_value,
        const ByteArray *ctx, const ByteArray *rnd, ByteArray **sign)
{
    int ret = RET_OK;
    uint8_t buf[MAX_PREFIX_SIZE];
    ByteArray prefix;

    CHECK_PARAM(hash_value != NULL);
    DO(make_prefix(buf, &prefix, ctx, pre_hash, hash_value));
    DO(sign_message(params, privkey, &prefix, hash_value, rnd, sign));

cleanup:
    return ret;
}

int slhdsa_verify_hash(SlhdsaParams params, const ByteArray *pubkey, SlhdsaPreHash pre_hash, const ByteArray *hash_value,
        const ByteArray *ctx, const ByteArray *sign)
{
    int ret = RET_OK;
    uint8_t buf[MAX_PREFIX_SIZE];
    ByteArray prefix;

    CHECK_PARAM(hash_value != NULL);
    DO(make_prefix(buf, &prefix, ctx, pre_hash, hash_value));
    ret = verify_message(params, pubkey, &prefix, hash_value, sign);

cleanup:
    return ret;
}

int slhdsa_sign_internal(SlhdsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *rnd, ByteArray **sign)
{
    uint8_t buf[1];
    const ByteArray empty = { buf, 0 };
    return sign_message(params, privkey, &empty, msg, rnd, sign);
}

int slhdsa_verify_internal(SlhdsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *sign)
{
    uint8_t buf[1];
    const ByteArray empty = { buf, 0 };
    return verify_message(params, pubkey, &empty, msg, sign);
}

#include "self-test/slhdsa.inc"
