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

#define FILE_MARKER "uapkic/edwards.c"

#include <string.h>
#include "edwards.h"
#include "hash.h"
#include "sha3.h"
#include "self-test-internal.h"
#include "byte-array-internal.h"
#include "byte-utils-internal.h"
#include "math-gfp-internal.h"
#include "math-int-internal.h"
#include "macros-internal.h"
#include "edwards-internal.h"

#define ED_MAX_BYTES 57

void fe_from_hex(const char *hex, word_t *out)
{
    const size_t n = strlen(hex);
    size_t i;

    memset(out, 0, sizeof(Fe));
    for (i = 0; i < n; i++) {
        const char ch = hex[n - 1 - i];
        const word_t v = (word_t)((ch <= '9') ? ch - '0' : ch - 'a' + 10);
        out[i / (WORD_BIT_LENGTH / 4)] |= v << (4 * (i % (WORD_BIT_LENGTH / 4)));
    }
}

/* Порівняння чисел, заповнених до ED_LEN слів (прочитаних з байтів) */
int fe_cmp(const word_t *a, const word_t *b)
{
    const WordArray wa = { (word_t *)a, ED_LEN }, wb = { (word_t *)b, ED_LEN };
    return int_cmp(&wa, &wb);
}

/* Елементи поля: значущі лише c->len слів */
bool fe_equal(const EdCtx *c, const word_t *a, const word_t *b)
{
    return memcmp(a, b, c->len * sizeof(word_t)) == 0;
}

bool fe_is_zero(const EdCtx *c, const word_t *a)
{
    const WordArray wa = { (word_t *)a, c->len };
    return int_is_zero(&wa);
}

void fe_mul(const EdCtx *c, const word_t *a, const word_t *b, word_t *r)
{
    const WordArray wa = { (word_t *)a, c->len }, wb = { (word_t *)b, c->len };
    WordArray wr = { r, c->len };
    gfp_mod_mul(c->gfp, &wa, &wb, &wr);
}

void fe_add(const EdCtx *c, const word_t *a, const word_t *b, word_t *r)
{
    const WordArray wa = { (word_t *)a, c->len }, wb = { (word_t *)b, c->len };
    WordArray wr = { r, c->len };
    gfp_mod_add(c->gfp, &wa, &wb, &wr);
}

void fe_sub(const EdCtx *c, const word_t *a, const word_t *b, word_t *r)
{
    const WordArray wa = { (word_t *)a, c->len }, wb = { (word_t *)b, c->len };
    WordArray wr = { r, c->len };
    gfp_mod_sub(c->gfp, &wa, &wb, &wr);
}

/* r = 1 / a; false, якщо a = 0 */
bool fe_inv(const EdCtx *c, const word_t *a, word_t *r)
{
    const WordArray wa = { (word_t *)a, c->len };
    WordArray wr = { r, c->len };

    if (fe_is_zero(c, a)) {
        return false;
    }
    gfp_mod_inv(c->gfp, &wa, &wr);
    return true;
}

static void ed_close(EdCtx *c)
{
    gfp_free(c->gfp);
    gfp_free(c->gfq);
    memset(c, 0, sizeof(EdCtx));
}

static int ed_open(EdwardsCurve curve, EdCtx *c)
{
    int ret = RET_OK;

    memset(c, 0, sizeof(EdCtx));
    if (curve == EDWARDS_25519) {
        fe_from_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed", c->p);
        fe_from_hex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed", c->q);
        fe_from_hex("52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3", c->d);
        fe_from_hex("216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a", c->base.x);
        fe_from_hex("6666666666666666666666666666666666666666666666666666666666666658", c->base.y);
        c->a = -1;
        c->len = WA_LEN_FROM_BITS(255);
        c->qlen = WA_LEN_FROM_BITS(256);
        c->blen = 32;
    }
    else if (curve == EDWARDS_448) {
        fe_from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffffff", c->p);
        fe_from_hex("3fffffffffffffffffffffffffffffffffffffffffffffffffffffff7cca23e9c44edb49aed63690216cc2728dc58f552378c292ab5844f3", c->q);
        /* d = -39081 */
        fe_from_hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffff6756", c->d);
        fe_from_hex("4f1970c66bed0ded221d15a622bf36da9e146570470f1767ea6de324a3d3a46412ae1af72ab66511433b80e18b00938e2626a82bc70cc05e", c->base.x);
        fe_from_hex("693f46716eb6bc248876203756c9c7624bea73736ca3984087789c1e05a0c2d73ad3ff1ce67c39c4fdbd132c4ed7c8ad9808795bf230fa14", c->base.y);
        c->a = 1;
        c->len = WA_LEN_FROM_BITS(448);
        c->qlen = WA_LEN_FROM_BITS(512);
        c->blen = 57;
    }
    else {
        SET_ERROR(RET_INVALID_PARAM);
    }
    c->base.z[0] = 1;

    {
        const WordArray wp = { c->p, c->len }, wq = { c->q, c->qlen };
        CHECK_NOT_NULL(c->gfp = gfp_alloc(&wp));
        CHECK_NOT_NULL(c->gfq = gfp_alloc(&wq));
    }

cleanup:
    return ret;
}

/* r = p + q. Формули однакові для додавання і подвоєння (Bernstein, Birkner, Joye, Lange, Peters, 2008) */
static void ed_add(const EdCtx *c, const EdPoint *p, const EdPoint *q, EdPoint *r)
{
    Fe a, b, cc, d, e, f, g, h, t;

    fe_mul(c, p->z, q->z, a);
    fe_mul(c, a, a, b);
    fe_mul(c, p->x, q->x, cc);
    fe_mul(c, p->y, q->y, d);
    fe_mul(c, cc, d, e);
    fe_mul(c, e, c->d, e);
    fe_sub(c, b, e, f);
    fe_add(c, b, e, g);

    /* h = (x1 + y1)(x2 + y2) - x1 x2 - y1 y2 */
    fe_add(c, p->x, p->y, h);
    fe_add(c, q->x, q->y, t);
    fe_mul(c, h, t, h);
    fe_sub(c, h, cc, h);
    fe_sub(c, h, d, h);

    /* t = y1 y2 - a x1 x2 */
    if (c->a == -1) {
        fe_add(c, d, cc, t);
    }
    else {
        fe_sub(c, d, cc, t);
        if (c->a == 2) {
            fe_sub(c, t, cc, t);
        }
    }

    fe_mul(c, a, f, r->x);
    fe_mul(c, r->x, h, r->x);
    fe_mul(c, a, g, r->y);
    fe_mul(c, r->y, t, r->y);
    fe_mul(c, f, g, r->z);
}

/* r = k * p, k має bits бітів. На кожні 4 біти - чотири подвоєння і додавання точки з таблиці; читається вся таблиця,
   щоб ні послідовність дій, ні адреси звернень не залежали від k */
void ed_mul(const EdCtx *c, const word_t *k, size_t bits, const EdPoint *p, EdPoint *r)
{
    EdPoint table[16];
    EdPoint t, q;
    word_t digit, j;
    size_t i;

    /* table[j] = j * p */
    memset(&table[0], 0, sizeof(EdPoint));
    table[0].y[0] = 1;
    table[0].z[0] = 1;
    table[1] = *p;
    for (j = 2; j < 16; j++) {
        ed_add(c, &table[j - 1], p, &table[j]);
    }

    t = table[0];
    q = table[0];
    for (i = (bits + 3) / 4; i-- > 0;) {
        ed_add(c, &t, &t, &t);
        ed_add(c, &t, &t, &t);
        ed_add(c, &t, &t, &t);
        ed_add(c, &t, &t, &t);

        digit = (k[4 * i / WORD_BIT_LENGTH] >> (4 * i % WORD_BIT_LENGTH)) & 15;
        for (j = 0; j < 16; j++) {
            words_select(j == digit, q.x, table[j].x, c->len, q.x);
            words_select(j == digit, q.y, table[j].y, c->len, q.y);
            words_select(j == digit, q.z, table[j].z, c->len, q.z);
        }
        ed_add(c, &t, &q, &t);
    }
    *r = t;

    secure_zero(table, sizeof(table));
    secure_zero(&t, sizeof(t));
    secure_zero(&q, sizeof(q));
}

/* Кодування точки: y, у старшому біті останнього байта - молодший біт x */
static void ed_encode(const EdCtx *c, const EdPoint *p, uint8_t *out)
{
    Fe zi, x, y;

    fe_inv(c, p->z, zi);
    fe_mul(c, p->x, zi, x);
    fe_mul(c, p->y, zi, y);
    memset(out, 0, c->blen);
    memcpy(out, y, (c->blen == 32) ? 32 : 56);
    out[c->blen - 1] |= (uint8_t)((x[0] & 1) << 7);
}

static bool ed_decode(const EdCtx *c, const uint8_t *in, EdPoint *p)
{
    const Fe one = { 1 };
    const uint8_t sign = in[c->blen - 1] >> 7;
    Fe u, v, x2;
    WordArray wx2 = { x2, c->len }, wx = { p->x, c->len };

    memset(p, 0, sizeof(EdPoint));
    memcpy(p->y, in, c->blen);
    ((uint8_t *)p->y)[c->blen - 1] &= 0x7f;
    p->z[0] = 1;
    if (fe_cmp(p->y, c->p) >= 0) {
        return false;
    }

    /* x^2 = (y^2 - 1) / (d y^2 - a) */
    fe_mul(c, p->y, p->y, u);
    fe_mul(c, u, c->d, v);
    fe_sub(c, u, one, u);
    if (c->a == -1) {
        fe_add(c, v, one, v);
    }
    else {
        fe_sub(c, v, one, v);
    }
    if (!fe_inv(c, v, v)) {
        return false;
    }
    fe_mul(c, u, v, x2);
    if (!gfp_mod_sqrt(c->gfp, &wx2, &wx)) {
        return false;
    }

    if (fe_is_zero(c, p->x) && sign) {
        return false;
    }
    if ((p->x[0] & 1) != sign) {
        fe_sub(c, c->p, p->x, p->x);
    }
    return true;
}

/* Геш від кількох частин: SHA-512 (64 байти) для Ed25519, SHAKE256 для Ed448 */
static int ed_hash(const EdCtx *c, const ByteArray *parts, size_t count, uint8_t *out, size_t out_len)
{
    HashCtx *sha = NULL;
    Sha3Ctx *shake = NULL;
    ByteArray *md = NULL;
    ByteArray res = { out, out_len };
    size_t i;
    int ret = RET_OK;

    if (c->blen == 32) {
        CHECK_NOT_NULL(sha = hash_alloc(HASH_ALG_SHA512));
    }
    else {
        CHECK_NOT_NULL(shake = sha3_alloc(SHA3_VARIANT_SHAKE256));
    }
    for (i = 0; i < count; i++) {
        if (parts[i].len != 0) {
            DO(sha ? hash_update(sha, &parts[i]) : sha3_update(shake, &parts[i]));
        }
    }
    if (sha) {
        DO(hash_final(sha, &md));
        memcpy(out, md->buf, out_len);
    }
    else {
        DO(sha3_shake_final(shake, &res));
    }

cleanup:
    hash_free(sha);
    sha3_free(shake);
    ba_free_private(md);
    return ret;
}

/* out = число з h_len байтів (молодший перший) за модулем q */
static void ed_reduce(const EdCtx *c, const uint8_t *h, size_t h_len, word_t *out)
{
    word_t t[2 * ED_LEN];
    const WordArray wt = { t, 2 * c->qlen };
    WordArray wo = { out, c->qlen };

    memset(t, 0, sizeof(t));
    memcpy(t, h, h_len);
    gfp_mod(c->gfq, &wt, &wo);
    secure_zero(t, sizeof(t));
}

/* Особистий ключ -> множник s і друга половина гешу (RFC 8032, 5.1.5, 5.2.5) */
static int ed_expand(const EdCtx *c, const ByteArray *priv, word_t *s, uint8_t *prefix)
{
    uint8_t h[2 * ED_MAX_BYTES];
    int ret = RET_OK;

    DO(ed_hash(c, priv, 1, h, 2 * c->blen));
    if (c->blen == 32) {
        h[0] &= 0xf8;
        h[31] &= 0x7f;
        h[31] |= 0x40;
    }
    else {
        h[0] &= 0xfc;
        h[55] |= 0x80;
        h[56] = 0;
    }
    memset(s, 0, sizeof(Fe));
    memcpy(s, h, c->blen);
    memcpy(prefix, h + c->blen, c->blen);

cleanup:
    secure_zero(h, sizeof(h));
    return ret;
}

/* Префікс dom2 / dom4; для Ed25519 без контексту і без prehash його немає */
static size_t ed_dom(const EdCtx *c, const ByteArray *context, bool prehash, uint8_t *dom)
{
    const char *name = (c->blen == 32) ? "SigEd25519 no Ed25519 collisions" : "SigEd448";
    const size_t n = strlen(name);
    const size_t clen = context ? context->len : 0;

    if (c->blen == 32 && !prehash && clen == 0) {
        return 0;
    }
    memcpy(dom, name, n);
    dom[n] = prehash ? 1 : 0;
    dom[n + 1] = (uint8_t)clen;
    if (clen != 0) {
        memcpy(dom + n + 2, context->buf, clen);
    }
    return n + 2 + clen;
}

/* Повідомлення або, з prehash, геш від нього (64 байти) */
static int ed_message(const EdCtx *c, bool prehash, const ByteArray *msg, uint8_t *ph, ByteArray *out)
{
    int ret = RET_OK;

    *out = *msg;
    if (prehash) {
        DO(ed_hash(c, msg, 1, ph, 64));
        out->buf = ph;
        out->len = 64;
    }

cleanup:
    return ret;
}

int eddsa_get_pubkey(EdwardsCurve curve, const ByteArray *priv, ByteArray **pub)
{
    EdCtx c;
    EdPoint a;
    Fe s;
    uint8_t prefix[ED_MAX_BYTES], enc[ED_MAX_BYTES] = { 0 };
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_EDDSA));
    CHECK_PARAM(priv != NULL);
    CHECK_PARAM(pub != NULL);
    DO(ed_open(curve, &c));
    CHECK_PARAM(priv->len == c.blen);

    DO(ed_expand(&c, priv, s, prefix));
    ed_mul(&c, s, 8 * c.blen, &c.base, &a);
    ed_encode(&c, &a, enc);
    CHECK_NOT_NULL(*pub = ba_alloc_from_uint8(enc, c.blen));

cleanup:
    ed_close(&c);
    secure_zero(s, sizeof(s));
    secure_zero(prefix, sizeof(prefix));
    return ret;
}

int eddsa_sign(EdwardsCurve curve, const ByteArray *priv, const ByteArray *context, bool prehash,
        const ByteArray *msg, ByteArray **sig)
{
    EdCtx c;
    EdPoint pt;
    Fe s, r, k, t;
    uint8_t prefix[ED_MAX_BYTES], dom[40 + 255], ph[64], h[2 * ED_MAX_BYTES];
    uint8_t enc_a[ED_MAX_BYTES] = { 0 }, out[2 * ED_MAX_BYTES] = { 0 };
    ByteArray parts[4];
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_EDDSA));
    CHECK_PARAM(priv != NULL);
    CHECK_PARAM(msg != NULL);
    CHECK_PARAM(sig != NULL);
    CHECK_PARAM(context == NULL || context->len <= 255);
    DO(ed_open(curve, &c));
    CHECK_PARAM(priv->len == c.blen);

    DO(ed_expand(&c, priv, s, prefix));
    ed_mul(&c, s, 8 * c.blen, &c.base, &pt);
    ed_encode(&c, &pt, enc_a);

    /* r = H(dom || prefix || M), R = r * B */
    parts[0].buf = dom;
    parts[0].len = ed_dom(&c, context, prehash, dom);
    parts[1].buf = prefix;
    parts[1].len = c.blen;
    DO(ed_message(&c, prehash, msg, ph, &parts[2]));
    DO(ed_hash(&c, parts, 3, h, 2 * c.blen));
    ed_reduce(&c, h, 2 * c.blen, r);
    ed_mul(&c, r, 8 * c.blen, &c.base, &pt);
    ed_encode(&c, &pt, out);

    /* k = H(dom || R || A || M), S = r + k * s mod q */
    parts[3] = parts[2];
    parts[1].buf = out;
    parts[2].buf = enc_a;
    parts[2].len = c.blen;
    DO(ed_hash(&c, parts, 4, h, 2 * c.blen));
    ed_reduce(&c, h, 2 * c.blen, k);
    ed_reduce(&c, (const uint8_t *)s, c.blen, t);
    {
        const WordArray wk = { k, c.qlen }, wt = { t, c.qlen }, wr = { r, c.qlen };
        WordArray ws = { s, c.qlen };

        gfp_mod_mul(c.gfq, &wk, &wt, &ws);
        gfp_mod_add(c.gfq, &ws, &wr, &ws);
    }
    memcpy(out + c.blen, s, c.blen);
    CHECK_NOT_NULL(*sig = ba_alloc_from_uint8(out, 2 * c.blen));

cleanup:
    ed_close(&c);
    secure_zero(s, sizeof(s));
    secure_zero(r, sizeof(r));
    secure_zero(t, sizeof(t));
    secure_zero(prefix, sizeof(prefix));
    secure_zero(h, sizeof(h));
    return ret;
}

int eddsa_verify(EdwardsCurve curve, const ByteArray *pub, const ByteArray *context, bool prehash,
        const ByteArray *msg, const ByteArray *sig)
{
    EdCtx c;
    EdPoint a, r, sb, ka;
    Fe s, k, left, right;
    uint8_t dom[40 + 255], ph[64], h[2 * ED_MAX_BYTES];
    ByteArray parts[4];
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_EDDSA));
    CHECK_PARAM(pub != NULL);
    CHECK_PARAM(msg != NULL);
    CHECK_PARAM(sig != NULL);
    CHECK_PARAM(context == NULL || context->len <= 255);
    DO(ed_open(curve, &c));
    if (pub->len != c.blen || !ed_decode(&c, pub->buf, &a)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }
    if (sig->len != 2 * c.blen || !ed_decode(&c, sig->buf, &r)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    memset(s, 0, sizeof(s));
    memcpy(s, sig->buf + c.blen, c.blen);
    if (fe_cmp(s, c.q) >= 0) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

    /* k = H(dom || R || A || M) */
    parts[0].buf = dom;
    parts[0].len = ed_dom(&c, context, prehash, dom);
    parts[1].buf = sig->buf;
    parts[1].len = c.blen;
    parts[2] = *pub;
    DO(ed_message(&c, prehash, msg, ph, &parts[3]));
    DO(ed_hash(&c, parts, 4, h, 2 * c.blen));
    ed_reduce(&c, h, 2 * c.blen, k);

    /* S * B = R + k * A: порівняння проєктивних точок */
    ed_mul(&c, s, 8 * c.blen, &c.base, &sb);
    ed_mul(&c, k, 8 * c.blen, &a, &ka);
    ed_add(&c, &r, &ka, &ka);
    fe_mul(&c, sb.x, ka.z, left);
    fe_mul(&c, ka.x, sb.z, right);
    if (!fe_equal(&c, left, right)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }
    fe_mul(&c, sb.y, ka.z, left);
    fe_mul(&c, ka.y, sb.z, right);
    if (!fe_equal(&c, left, right)) {
        SET_ERROR(RET_VERIFY_FAILED);
    }

cleanup:
    ed_close(&c);
    return ret;
}

/* Обмін значень a і b, якщо swap = 1 */
static void fe_swap(word_t swap, word_t *a, word_t *b)
{
    const word_t mask = (word_t)0 - swap;
    size_t i;

    for (i = 0; i < ED_LEN; i++) {
        const word_t t = (a[i] ^ b[i]) & mask;

        a[i] ^= t;
        b[i] ^= t;
    }
}

/* Драбина Монтгомері (RFC 7748, 5) на кривій v^2 = u^3 + A u^2 + u, a24 = (A - 2) / 4 */
int xdh(EdwardsCurve curve, const ByteArray *priv, const ByteArray *pub, ByteArray **out)
{
    EdCtx c;
    Fe k, x1, x2 = { 1 }, z2 = { 0 }, x3, z3 = { 1 }, a24 = { 0 };
    Fe a, aa, b, bb, e, cc, d, da, cb;
    size_t n, bits, i;
    word_t bit, swap = 0;
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_EDDSA));
    CHECK_PARAM(priv != NULL);
    CHECK_PARAM(out != NULL);
    DO(ed_open(curve, &c));
    n = (curve == EDWARDS_25519) ? 32 : 56;
    bits = (curve == EDWARDS_25519) ? 255 : 448;
    a24[0] = (curve == EDWARDS_25519) ? 121665 : 39081;
    CHECK_PARAM(priv->len == n);
    CHECK_PARAM(pub == NULL || pub->len == n);

    memset(k, 0, sizeof(k));
    memcpy(k, priv->buf, n);
    memset(x1, 0, sizeof(x1));
    if (pub == NULL) {
        x1[0] = (curve == EDWARDS_25519) ? 9 : 5;
    }
    else {
        memcpy(x1, pub->buf, n);
    }
    if (curve == EDWARDS_25519) {
        ((uint8_t *)k)[0] &= 0xf8;
        ((uint8_t *)k)[31] &= 0x7f;
        ((uint8_t *)k)[31] |= 0x40;
        ((uint8_t *)x1)[31] &= 0x7f;
    }
    else {
        ((uint8_t *)k)[0] &= 0xfc;
        ((uint8_t *)k)[55] |= 0x80;
    }
    if (fe_cmp(x1, c.p) >= 0) {
        const WordArray wp = { c.p, ED_LEN };
        WordArray wx = { x1, ED_LEN };
        int_sub(&wx, &wp, &wx);
    }
    memcpy(x3, x1, sizeof(Fe));

    for (i = bits; i-- > 0;) {
        bit = (k[i / WORD_BIT_LENGTH] >> (i % WORD_BIT_LENGTH)) & 1;
        fe_swap(swap ^ bit, x2, x3);
        fe_swap(swap ^ bit, z2, z3);
        swap = bit;

        fe_add(&c, x2, z2, a);
        fe_mul(&c, a, a, aa);
        fe_sub(&c, x2, z2, b);
        fe_mul(&c, b, b, bb);
        fe_sub(&c, aa, bb, e);
        fe_add(&c, x3, z3, cc);
        fe_sub(&c, x3, z3, d);
        fe_mul(&c, d, a, da);
        fe_mul(&c, cc, b, cb);
        fe_add(&c, da, cb, x3);
        fe_mul(&c, x3, x3, x3);
        fe_sub(&c, da, cb, z3);
        fe_mul(&c, z3, z3, z3);
        fe_mul(&c, z3, x1, z3);
        fe_mul(&c, aa, bb, x2);
        fe_mul(&c, a24, e, z2);
        fe_add(&c, z2, aa, z2);
        fe_mul(&c, z2, e, z2);
    }
    fe_swap(swap, x2, x3);
    fe_swap(swap, z2, z3);

    if (!fe_inv(&c, z2, z2)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }
    fe_mul(&c, x2, z2, x2);
    if (fe_is_zero(&c, x2)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }
    CHECK_NOT_NULL(*out = ba_alloc_from_uint8((const uint8_t *)x2, n));

cleanup:
    ed_close(&c);
    secure_zero(k, sizeof(k));
    secure_zero(x2, sizeof(x2));
    secure_zero(z2, sizeof(z2));
    secure_zero(x3, sizeof(x3));
    secure_zero(z3, sizeof(z3));
    secure_zero(a, sizeof(a));
    secure_zero(aa, sizeof(aa));
    secure_zero(b, sizeof(b));
    secure_zero(bb, sizeof(bb));
    secure_zero(e, sizeof(e));
    secure_zero(cc, sizeof(cc));
    secure_zero(d, sizeof(d));
    secure_zero(da, sizeof(da));
    secure_zero(cb, sizeof(cb));
    return ret;
}

#include "self-test/edwards.inc"
