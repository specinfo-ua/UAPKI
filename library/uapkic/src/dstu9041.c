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

#define FILE_MARKER "uapkic/dstu9041.c"

#include <string.h>
#include "dstu9041.h"
#include "dstu7564.h"
#include "dstu7624.h"
#include "drbg.h"
#include "self-test-internal.h"
#include "byte-array-internal.h"
#include "math-int-internal.h"
#include "byte-utils-internal.h"
#include "macros-internal.h"
#include "edwards-internal.h"

/* Рекомендовані криві (додаток Б): p = 2^bits - c, параметр d, порядок n і базова точка (x, y) */
typedef struct {
    int bits;
    unsigned c, d;
    const char *n, *x, *y;
} Curve;

static const Curve curves[20] = {
    { 256, 435, 24,
      "4000000000000000000000000000000029e26087789bc2815bdff97093543ccf",
      "91f5d0e7e2d417e3108b13b075cdc7756045f8424479fcfe8f23d27250a0883f",
      "742f27a268641c9d7ddf69892be3df3d8f9cc52260b89a4953c8379c7c0a212b" },
    { 256, 587, 672,
      "3fffffffffffffffffffffffffffffffb99844ff43b7a9435320a8d19d9c043f",
      "2845cbb60a38c03d484ba09942e63d8f3d7407f17409f7f5e07e90a934d1ea17",
      "324b41de7f36bd8ae59f911eba978e5954d25ed40c1a2f944bd2d7f25d25792a" },
    { 256, 923, 107,
      "400000000000000000000000000000001e1d14b6ed53005c107434a962152593",
      "62e70eab243c5cb882e35e8bb99268736430b4e7e479d97a6d978874ebe5b1b7",
      "9ce446260cb1dab3a777a255036ff042f616aa43d60150cb818989491ec015fa" },
    { 256, 1299, 68,
      "4000000000000000000000000000000026ad0ce5a034e9970a0131edd7919957",
      "dabb64dc63418a9366db2ce2a3bf1a9f032a2aa3c714b98f26423a106b6b7729",
      "1261ed0b35aa220c974ec82bd3748e1e97a5f7ca982e6cf6f67b0167b8bfa1c6" },
    { 256, 1539, 368,
      "40000000000000000000000000000000412e994309d80e83afa4642085233f05",
      "d9d411c794bc01f7a07dec0ecd314f8de16720623df9ba1ae4e08339e067e746",
      "cc4a085c63f3f5a59306af8b234f1dfa9a177a62922967d7250b99f797f4faf9" },
    { 384, 2147, 532,
      "4000000000000000000000000000000000000000000000000af905b73674ac7d4af38c53331dc208a517dcb3f340eecf",
      "f5fc151b6264cb53a4b879aa9a1f4a5156bbf063b56aaa912617c0e4ceff15d2df497d9aef12374a22d22c3b402b2c71",
      "a9027207e88074f4afa3d44d4590dd04bafbf6ae3d321091f500c783f4707940b7f5ebdd93325c5391843f9a78526bb1" },
    { 384, 3819, 168,
      "400000000000000000000000000000000000000000000000231c4f8d91a6b595eaa0789f9ccff3c7fa9f05f6c028eacf",
      "45df45f8020ca03a0de417410bda8bfb795a653450104321344efb9a1c5086b25a970ec79ed51dca9d362aff9a86f528",
      "89fd5124bbcfc2fbfa908a0a2f8d46e9a443ea0d34a8101cc28ea068c32eea2a49466ecedd25e2dabecbde0b016c8acd" },
    { 384, 4283, 67,
      "400000000000000000000000000000000000000000000000169bd1b903298994262820e2a3e73b4aa252fb924d3974a1",
      "25da67a2bca7b317923bd7537e3f781e433eb28f0224070701bbdf3df0d63d26ba5409747d7ab030e2bb6fe78593c0c8",
      "20520fb9fcabb124725d8ff3ad5b2004dc296b245a1d57c689962b2a9d0eabcfd94cc4157e7cd0809055711eb35deb5a" },
    { 384, 7275, 772,
      "40000000000000000000000000000000000000000000000050bfe5aee2f9642045cba3b5673ec7020317a99b7a2a7f97",
      "f108bbc769e3358598060f9c1c5eb79c6492860f58967ac7d7e50b23b21767b3d8a360c346b2aa22a801e0dd652cad2a",
      "8242f49fa453b08e85b033a3399c0eecfb57522496a9dfe1fc8423c009951649dd1ff90f9b49aa9c6e28ad374a67b632" },
    { 384, 7467, 276,
      "4000000000000000000000000000000000000000000000007269fd2518a6ac30a3fa9f3931a347fa8bac4843ecf19b5f",
      "e44a4a622daa298b94a167989e99adff06180d11eaa618386d7b173c82c4c1e9822c47b7c7f5b26663c8bf3074c4762c",
      "535e607abf5739c3e5a946f9ad44c899c33bf00b04cae695080d622b28da64ca0b55ab041bf971382d956739a3aae176" },
    { 512, 875, 269,
      "400000000000000000000000000000000000000000000000000000000000000028a3ce52209e2bd4952882d5574165192c46c0d0311fea6bf9fece70ee63b59f",
      "5230a1ee747050a072bd7319741586ea520388b6b53094571c821a2fc9a9e83d56665346b5db04c43e75261dbda512728faafac48ae9260a5a184e2933e3a400",
      "053a0d50cc63c9219762f451978aef214dbcfcc3a5cb5ef27124991a86b42b3a1a832724a0e6b930fdd1da2e27a540d6b675e4422c444f529c508f0bae7d0a85" },
    { 512, 1827, 377,
      "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc46e59ce4cbbb6248cfe7bb582e1f490fd5f9f74433ae745efe6351254bcda5",
      "a9297ac52d51ef4745e5e558f6217b302052a39544dfe6dc04fe427850225e232bc379e11f6c51fdb0c9d0c2511bc3e945e25b9829b00c4dd92843328606adfb",
      "a51291e6175265f4c5755445cf271e51e9248c728d01cc388c3938e477f3a94c69f21873f7cb97c64ae7d33a1056b41bb0e95436f88a03555c72911f313331ef" },
    { 512, 3459, 175,
      "40000000000000000000000000000000000000000000000000000000000000002dd8135044f2810d554443f2e2bd624d526c8798402ab63951bfa991e6087f7b",
      "a8b673c87778ee5d31b9a404334ab9b5a572c8eb536c2c91443f112f8961b1e1bbe4e7ac851e8aa509f0b9ad2d9c203a816b67e0796ad7ff29726d262ea957b8",
      "81177507f05f730d44d26b9d14b0ffac6558f6834314f0414a9d6a9e48608c5f08507d8273af1326abd50a49b901462f3be8005b63fc8ff851b853ff48b31b7b" },
    { 512, 4475, 969,
      "4000000000000000000000000000000000000000000000000000000000000000153ed5cab52ecfb1e3832493dd7a1c06617a6790626b88dfac45d806a147b99b",
      "54123c034d18682f739a011463ee02332b35825602c853a8ede6dd1657894a47c2d6e1d2ef39dc434504051db60a690faffa10b9053e37268d3af352f18b423a",
      "ab0076944360c99551ae3ab73e24473ad55987dfd6378dd3a6d89a4b2c88576f837341d4141e791b512483b6aeed65e09f68a64ce5b3b78af16924634c2bcf13" },
    { 512, 6579, 85,
      "400000000000000000000000000000000000000000000000000000000000000017f1ef80af949ecb3ac390d869e51acd0e05576a5b2f6a96416b8365c69b687b",
      "ff87729ef99568229871ac58e64867874334f44b071650877091558128573484a502da64bdbcc347084b79a4f4a895d73d47fe32d0512e0796f1788c0a3084ce",
      "0b950d70e217e95b5ad76310129d34f735ae5cdb08dc80befd144c83b9e1159726bcffde8e806c46852123673fd81541fb0cedf946e055cfaa4fbda6aaf2bc51" },
    { 768, 9659, 604,
      "400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000443a2ec4a0ee2aa34439ff2239b2e0a486e21a23ccbf0266b649f83b9c234f6a0ff7785dace4c8f581d4d96c68345e43",
      "7a4301399505745d99dc7f4fc4e931300e4dc193df1e7ba1b579abde4d2e32bebfb593b148406544d16d5585df369a7af65c2d6258f48fc8c5d0e42d51ebe8b250b3b1dab47fc3698fcaaa86c62ccfe83e887850d0995a58d41471ab9285bed8",
      "8e507cb7494e04a4624223110a0fdbd63cdc40376e4786ff960b8d39b25e949c96ea40bbc4a59cb9dd902ccffee583baa7d0fce6e0d9f75742b08a13e29068e39dce12816e52fa1411d89c76476012c979d93a863268d0d096cc98ee9a894d23" },
    { 768, 10923, 1590,
      "4000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002d53dc8d2f1fc7cb83e33d94852d3ee414186d796a86d35a580e5dbaccc74e280bb2c0e44353d97ce1bfd24110542dcd",
      "fdffc92ce4be1b293e4a7b2704709b63b285f97ff072a28118a7a927b695f91871c3ea91b0503fcdd0c566cc4f05dbb38589569c711a2e17db7e70fe34aa92b8e03da1e977dfc73d6743d8a487cee06b9f960116980b66630ca3af257df435bc",
      "e9b840caad47c510b54efff4785577f18308f04d91ca92838072c162e18824ba395e2902993040db7c2584db1adde382a2dfaec5ff23dd7814ab592452fc387bc032182a0dca6bc7c6c089016173824516daf4d6ad3ced3794140a11e4b2d106" },
    { 768, 12963, 759,
      "40000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000019307fdf78eea1d089460a6bd798e03a0e6acefb1335695599829531a05ea69449290be0671be46140e0f45945dcb667",
      "cab4b564e23da773cbab0253493d7a3b86b3bb0e37ac4016c01fbde375dc3385047e5151f4f4f033c9b32600f1f7e6c3c1b6aa6e00f4e0919063cee8658d9bfd8c199a63aafde6e71c53782600e72ee4f6c92c75fd6af4fedf385ccb8f5ac0af",
      "c5a9126b7300c113878313ae14f28fa3f0ede0976353f8eaf1951abc09c708dfb73586a6b04cac4a243e6b3a213f1e131adf53335a05b4ef879ea145f24028c52896b383114723e0268864cd18a2ff72b6819f1e355e4baf46c4e961fc205b41" },
    { 768, 15963, 1123,
      "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9e89fc12b0fa8cf0c1b7f9863b4f6be4401ce25414828c3ed6b47fde5ad47d69adb14b80f47bef0640deb581217c9c0f",
      "0a9798a3c1ef33a7eee16acbf1b82f6f44240da21e7ceac3bd619c666fa51eb25b5b4260e095ec74204fec48fe786f7ac074776d596f56fa049905b51741e9c6688951ef053661c4a4418bf874f04cb0e55cfb958731ec1019c72829776a33de",
      "41812102c2aed66f1a5e26fa0efc9cbeb5b1b506d7eedd42509975cce5309741b38321a96bd9e83c2922335ab72e25dd085fa6fc3769f583d228bf9763083826ee8d3b6c222eef6a26edd625935c85db76c111105f9673a0260d2eb28779d7a5" },
    { 768, 22467, 117,
      "4000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005616fd85445e620b96ce7b9971b100de2945cf2fc4359cf343b1cd6c8c58c87b26689c5528d69695a2b88620afbf775f",
      "0ee0b664bacf7fd2f1a6403c3d496bfaa51dcd180bb32862fa937c8dfb449997de6d2edcee3490421a159a3b7031d85b2a4958541eae286a61f0cf5963d98fce7e2aff75576e803d9d1222695e233fc467f30d95b3028b4dfb33a41856ce330b",
      "48001fa5fcc83a5b1012ded30675ce30f3e1d4037f15ed8849d948badcb52412dff3a4e436b67cd9cd0a3f58c515770c9c618bb42da89ea9d3ff885d4802495f28b4b412b0c286314a8d22ef1974526a3dbe4f09e920a64bb195b4430788a246" },
};

#define MAX_SIZE 96

typedef struct {
    EdCtx ed;           /* у координатах (y, x): 2*u^2 + v^2 = 1 + d*u^2*v^2 */
    size_t size;        /* байтів у числі */
    size_t hash_size;   /* байтів гешу в M' */
    size_t block;       /* блок і ключ "Калини", байтів */
    bool padded;        /* Калина-KW-p: блок не ділить довжину числа */
} Ctx;

static void ctx_close(Ctx *c)
{
    gfp_free(c->ed.gfp);
    memset(c, 0, sizeof(Ctx));
}

static int ctx_open(Dstu9041Params params, Ctx *c)
{
    const Curve *cv;
    size_t i;
    int ret = RET_OK;

    memset(c, 0, sizeof(Ctx));
    CHECK_PARAM(params >= DSTU9041_E256_1 && params <= DSTU9041_E768_5);
    cv = &curves[(int)params - 1];

    c->size = (size_t)cv->bits / 8;
    c->hash_size = (cv->bits == 256) ? 4 : (cv->bits == 768) ? 16 : 8;
    c->block = (cv->bits <= 384) ? 32 : 64;
    c->padded = (c->size % c->block) != 0;

    c->ed.len = WA_LEN_FROM_BITS(cv->bits);
    c->ed.a = 2;
    for (i = 0; i < c->ed.len; i++) {
        c->ed.p[i] = ~(word_t)0;
    }
    c->ed.p[0] -= cv->c - 1;
    c->ed.d[0] = cv->d;
    fe_from_hex(cv->n, c->ed.q);
    fe_from_hex(cv->y, c->ed.base.x);
    fe_from_hex(cv->x, c->ed.base.y);
    c->ed.base.z[0] = 1;
    {
        const WordArray wp = { c->ed.p, c->ed.len };
        CHECK_NOT_NULL(c->ed.gfp = gfp_alloc(&wp));
    }

cleanup:
    return ret;
}

static void fe_from_be(const uint8_t *in, size_t n, word_t *out)
{
    size_t i;

    memset(out, 0, sizeof(Fe));
    for (i = 0; i < n; i++) {
        ((uint8_t *)out)[i] = in[n - 1 - i];
    }
}

static void fe_to_be(const word_t *a, size_t n, uint8_t *out)
{
    size_t i;

    for (i = 0; i < n; i++) {
        out[i] = ((const uint8_t *)a)[n - 1 - i];
    }
}

/* 1 < k < n - 1 */
static bool scalar_ok(const Ctx *c, const word_t *k)
{
    const Fe one = { 1 };
    const WordArray wq = { (word_t *)c->ed.q, ED_LEN }, wone = { (word_t *)one, ED_LEN };
    Fe n1;
    WordArray wn1 = { n1, ED_LEN };

    int_sub(&wq, &wone, &wn1);
    return fe_cmp(k, one) > 0 && fe_cmp(k, n1) < 0;
}

/* (xr, yr) = k * (x, y); yr може бути NULL */
static void point_mul(const Ctx *c, const word_t *k, const word_t *x, const word_t *y, word_t *xr, word_t *yr)
{
    EdPoint p, r;
    Fe zi;

    memset(&p, 0, sizeof(p));
    memcpy(p.x, y, sizeof(Fe));
    memcpy(p.y, x, sizeof(Fe));
    p.z[0] = 1;
    ed_mul(&c->ed, k, 8 * c->size, &p, &r);
    fe_inv(&c->ed, r.z, zi);
    memset(xr, 0, sizeof(Fe));
    fe_mul(&c->ed, r.y, zi, xr);
    if (yr) {
        memset(yr, 0, sizeof(Fe));
        fe_mul(&c->ed, r.x, zi, yr);
    }
    secure_zero(&r, sizeof(r));
    secure_zero(zi, sizeof(zi));
}

/* Відкритий ключ: координати менші за p, точка на кривій і не нейтральна (1, 0) */
static bool load_pubkey(const Ctx *c, const ByteArray *q, word_t *x, word_t *y)
{
    const Fe one = { 1 };
    Fe x2, y2, l, r;

    if (q->len != 2 * c->size) {
        return false;
    }
    fe_from_be(q->buf, c->size, x);
    fe_from_be(q->buf + c->size, c->size, y);
    if (fe_cmp(x, c->ed.p) >= 0 || fe_cmp(y, c->ed.p) >= 0) {
        return false;
    }
    /* x^2 + 2 y^2 = 1 + d x^2 y^2 */
    fe_mul(&c->ed, x, x, x2);
    fe_mul(&c->ed, y, y, y2);
    fe_add(&c->ed, x2, y2, l);
    fe_add(&c->ed, l, y2, l);
    fe_mul(&c->ed, x2, y2, r);
    fe_mul(&c->ed, r, c->ed.d, r);
    fe_add(&c->ed, r, one, r);
    return fe_equal(&c->ed, l, r) && !fe_equal(&c->ed, x, one);
}

/* Відкритий ключ правильний (10.1): точка кривої порядку n */
static bool pubkey_ok(const Ctx *c, const ByteArray *q, word_t *x, word_t *y)
{
    const Fe one = { 1 };
    Fe xn;

    if (!load_pubkey(c, q, x, y)) {
        return false;
    }
    /* n * Q - нейтральна точка: лише вона має x = 1 */
    point_mul(c, c->ed.q, x, y, xn, NULL);
    return fe_equal(&c->ed, xn, one);
}

size_t dstu9041_key_size(Dstu9041Params params)
{
    return (params >= DSTU9041_E256_1 && params <= DSTU9041_E768_5) ? (size_t)curves[(int)params - 1].bits / 8 : 0;
}

/* Від довжини числа - ознака iH, геш і 16 бітів довжини повідомлення */
size_t dstu9041_max_msg_size(Dstu9041Params params)
{
    const size_t size = dstu9041_key_size(params);
    return (size == 0) ? 0 : size - 3 - ((size == 32) ? 4 : (size == 96) ? 16 : 8);
}

int dstu9041_generate_privkey(Dstu9041Params params, ByteArray **e)
{
    Ctx c;
    Fe k;
    ByteArray *random = NULL;
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_DSTU9041));
    CHECK_PARAM(e != NULL);
    DO(ctx_open(params, &c));

    /* Випадкові l(n) бітів, доки 1 < e < n - 1 (6.4) */
    CHECK_NOT_NULL(random = ba_alloc_by_len(c.size));
    do {
        DO(drbg_random(random));
        random->buf[0] &= 0x7f;
        fe_from_be(random->buf, c.size, k);
    } while (!scalar_ok(&c, k));
    *e = random;
    random = NULL;

cleanup:
    ctx_close(&c);
    ba_free_private(random);
    secure_zero(k, sizeof(k));
    return ret;
}

int dstu9041_get_pubkey(Dstu9041Params params, const ByteArray *e, ByteArray **q)
{
    Ctx c;
    Fe k, x, y;
    uint8_t out[2 * MAX_SIZE];
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_DSTU9041));
    CHECK_PARAM(e != NULL);
    CHECK_PARAM(q != NULL);
    DO(ctx_open(params, &c));
    CHECK_PARAM(e->len == c.size);
    fe_from_be(e->buf, c.size, k);
    if (!scalar_ok(&c, k)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }

    point_mul(&c, k, c.ed.base.y, c.ed.base.x, x, y);
    fe_to_be(x, c.size, out);
    fe_to_be(y, c.size, out + c.size);
    CHECK_NOT_NULL(*q = ba_alloc_from_uint8(out, 2 * c.size));

cleanup:
    ctx_close(&c);
    secure_zero(k, sizeof(k));
    return ret;
}

int dstu9041_check_pubkey(Dstu9041Params params, const ByteArray *q)
{
    Ctx c;
    Fe x, y;
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_DSTU9041));
    CHECK_PARAM(q != NULL);
    DO(ctx_open(params, &c));
    if (!pubkey_ok(&c, q, x, y)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }

cleanup:
    ctx_close(&c);
    return ret;
}

/* Геш у M' = iH || H(lM || M~) || lM || M~: ДСТУ 7564 довжиною hash_size від lM || M~ */
static int message_hash(const Ctx *c, const uint8_t *m, uint8_t *out)
{
    const ByteArray data = { (uint8_t *)m + 1 + c->hash_size, c->size - 1 - c->hash_size };
    Dstu7564Ctx *ctx = NULL;
    ByteArray *h = NULL;
    int ret = RET_OK;

    CHECK_NOT_NULL(ctx = dstu7564_alloc());
    DO(dstu7564_init(ctx, c->hash_size));
    DO(dstu7564_update(ctx, &data));
    DO(dstu7564_final(ctx, &h));
    if (h->len != c->hash_size) {
        SET_ERROR(RET_INVALID_PARAM);
    }
    memcpy(out, h->buf, c->hash_size);

cleanup:
    dstu7564_free(ctx);
    ba_free_private(h);
    return ret;
}

/* Довжина загорнутого M': Калина-KW додає блок; KW-p (ДСТУ 7624, 15.4) перед тим - довжину (пів блока) і доповнення */
static size_t wrapped_size(const Ctx *c)
{
    return (c->padded ? ((c->size + c->block / 2) / c->block + 1) * c->block : c->size) + c->block;
}

/* Загортання (wrap) або розгортання M' ключем - молодшими байтами x-координати точки T */
static int key_wrap(const Ctx *c, const word_t *xt, bool wrap, const ByteArray *in, ByteArray **out)
{
    uint8_t xt_be[MAX_SIZE];
    ByteArray key = { xt_be + c->size - c->block, c->block };
    Dstu7624Ctx *ctx = NULL;
    int ret = RET_OK;

    fe_to_be(xt, c->size, xt_be);
    CHECK_NOT_NULL(ctx = dstu7624_alloc(DSTU7624_SBOX_1));
    DO(dstu7624_init_kw(ctx, &key, c->block));
    DO(wrap ? dstu7624_encrypt(ctx, in, out) : dstu7624_decrypt(ctx, in, out));

cleanup:
    dstu7624_free(ctx);
    secure_zero(xt_be, sizeof(xt_be));
    return ret;
}

int dstu9041_encrypt_eps(Dstu9041Params params, const ByteArray *q, const ByteArray *msg, const ByteArray *eps,
        ByteArray **ct)
{
    Ctx c;
    Fe k, x, y, xt, xr;
    uint8_t m[MAX_SIZE];
    ByteArray wrap_in = { m, 0 };
    ByteArray *t = NULL;
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_DSTU9041));
    CHECK_PARAM(q != NULL);
    CHECK_PARAM(msg != NULL);
    CHECK_PARAM(eps != NULL);
    CHECK_PARAM(ct != NULL);
    DO(ctx_open(params, &c));
    /* 0 < l(M) <= lmax(p) (розділ 11, крок 2) */
    CHECK_PARAM(msg->len != 0 && msg->len <= dstu9041_max_msg_size(params));
    CHECK_PARAM(eps->len == c.size);
    if (!pubkey_ok(&c, q, x, y)) {
        SET_ERROR(RET_INVALID_PUBLIC_KEY);
    }
    fe_from_be(eps->buf, c.size, k);
    CHECK_PARAM(scalar_ok(&c, k));

    /* M' */
    memset(m, 0, sizeof(m));
    m[0] = 0x01;
    m[1 + c.hash_size] = (uint8_t)((8 * msg->len) >> 8);
    m[2 + c.hash_size] = (uint8_t)(8 * msg->len);
    if (msg->len != 0) {
        memcpy(m + c.size - msg->len, msg->buf, msg->len);
    }
    DO(message_hash(&c, m, m + 1));
    wrap_in.len = c.size;

    /* T = eps * Q дає ключ, R = eps * P - першу частину шифротексту */
    point_mul(&c, k, x, y, xt, NULL);
    point_mul(&c, k, c.ed.base.y, c.ed.base.x, xr, NULL);
    DO(key_wrap(&c, xt, true, &wrap_in, &t));
    CHECK_NOT_NULL(*ct = ba_alloc_by_len(c.size + t->len));
    fe_to_be(xr, c.size, (*ct)->buf);
    memcpy((*ct)->buf + c.size, t->buf, t->len);

cleanup:
    ctx_close(&c);
    ba_free(t);
    secure_zero(k, sizeof(k));
    secure_zero(xt, sizeof(xt));
    secure_zero(m, sizeof(m));
    return ret;
}

int dstu9041_encrypt(Dstu9041Params params, const ByteArray *q, const ByteArray *msg, ByteArray **ct)
{
    ByteArray *eps = NULL;
    int ret = RET_OK;

    DO(dstu9041_generate_privkey(params, &eps));
    DO(dstu9041_encrypt_eps(params, q, msg, eps, ct));

cleanup:
    ba_free_private(eps);
    return ret;
}

int dstu9041_decrypt(Dstu9041Params params, const ByteArray *e, const ByteArray *ct, ByteArray **msg)
{
    const Fe one = { 1 }, two = { 2 };
    Ctx c;
    Fe k, r, u, v, y, xt;
    WordArray wu = { u, 0 }, wy = { y, 0 };
    uint8_t h[16];
    ByteArray t = { NULL, 0 };
    ByteArray *m = NULL;
    size_t bits, len, i;
    int ret = RET_OK;

    memset(&c, 0, sizeof(c));
    DO(self_test_require(SELF_TEST_ID_DSTU9041));
    CHECK_PARAM(e != NULL);
    CHECK_PARAM(ct != NULL);
    CHECK_PARAM(msg != NULL);
    DO(ctx_open(params, &c));
    CHECK_PARAM(e->len == c.size);
    fe_from_be(e->buf, c.size, k);
    if (!scalar_ok(&c, k)) {
        SET_ERROR(RET_INVALID_PRIVATE_KEY);
    }
    if (ct->len != c.size + wrapped_size(&c)) {
        SET_ERROR(RET_INVALID_MAC);
    }

    /* r - x-координата точки кривої, не 0 і не 1: y^2 = (1 - r^2) / (2 - d r^2) має корінь (розділ 12) */
    fe_from_be(ct->buf, c.size, r);
    if (fe_cmp(r, c.ed.p) >= 0 || fe_is_zero(&c.ed, r) || fe_equal(&c.ed, r, one)) {
        SET_ERROR(RET_INVALID_MAC);
    }
    fe_mul(&c.ed, r, r, v);
    fe_sub(&c.ed, one, v, u);
    fe_mul(&c.ed, v, c.ed.d, v);
    fe_sub(&c.ed, two, v, v);
    if (!fe_inv(&c.ed, v, v)) {
        SET_ERROR(RET_INVALID_MAC);
    }
    fe_mul(&c.ed, u, v, u);
    memset(y, 0, sizeof(y));
    wu.len = wy.len = c.ed.len;
    if (!gfp_mod_sqrt(c.ed.gfp, &wu, &wy)) {
        SET_ERROR(RET_INVALID_MAC);
    }

    /* T = e * R, ключ - з x-координати T */
    point_mul(&c, k, r, y, xt, NULL);
    t.buf = ct->buf + c.size;
    t.len = ct->len - c.size;
    if (key_wrap(&c, xt, false, &t, &m) != RET_OK) {
        SET_ERROR(RET_INVALID_MAC);
    }
    if (m->len != c.size) {
        SET_ERROR(RET_INVALID_MAC);
    }

    /* iH, довжина, геш і нулі над повідомленням */
    bits = ((size_t)m->buf[1 + c.hash_size] << 8) | m->buf[2 + c.hash_size];
    len = bits / 8;
    if (m->buf[0] != 0x01 || (bits % 8) != 0 || len > dstu9041_max_msg_size(params)) {
        SET_ERROR(RET_INVALID_MAC);
    }
    DO(message_hash(&c, m->buf, h));
    if (!secure_equal(h, m->buf + 1, c.hash_size)) {
        SET_ERROR(RET_INVALID_MAC);
    }
    for (i = 3 + c.hash_size; i < c.size - len; i++) {
        if (m->buf[i] != 0) {
            SET_ERROR(RET_INVALID_MAC);
        }
    }
    CHECK_NOT_NULL(*msg = (len != 0) ? ba_alloc_from_uint8(m->buf + c.size - len, len) : ba_alloc());

cleanup:
    ctx_close(&c);
    ba_free_private(m);
    secure_zero(k, sizeof(k));
    secure_zero(xt, sizeof(xt));
    secure_zero(h, sizeof(h));
    return ret;
}

#include "self-test/dstu9041.inc"
