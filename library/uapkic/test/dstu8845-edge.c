/*
 * DSTU 8845:2019 at the boundaries that follow from its text: both lengths of the key and the
 * length of the initialisation vector (5.1, 7.2), the key stream as one sequence of 64-bit words
 * however the data is cut (7.4), decryption, starting again, what has to be refused.  The examples
 * of annex D are here word for word, those of DSTU 9212:2023 octet for octet; the other values come from dstu8845-ref.py, which is written
 * from the text of the standard and does not use the library.
 *
 * The standard defines the key, the vector and the key stream in 64-bit words.  The library takes
 * and gives octets with the least significant word first and the least significant octet of a word
 * first; in this order it reproduces the examples of DSTU 9212 given in octets.
 *
 *     dstu8845-edge dstu8845-edge.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "dstu8845.h"

static int passed = 0, failed = 0;

static void check(const char *what, size_t number, bool ok)
{
    if (ok) {
        passed++;
    } else {
        failed++;
        printf("FAIL %s: %u\n", what, (unsigned)number);
    }
}

/* count words, the first of them the most significant, as octets: the octet 0 is the lowest octet of the lowest word */
static ByteArray *octets_of(const uint64_t *words, size_t count)
{
    ByteArray *out = ba_alloc_by_len(8 * count);
    uint8_t *buf = ba_get_buf(out);
    size_t i, j;
    for (i = 0; i < count; i++) {
        for (j = 0; j < 8; j++) {
            buf[8 * (count - 1 - i) + j] = (uint8_t)(words[i] >> (8 * j));
        }
    }
    return out;
}

/* encrypts data (count octets) in place, in pieces: sizes[] one after another and again from the first */
static bool crypt(Dstu8845Ctx *ctx, uint8_t *data, size_t count, const size_t *sizes, size_t n)
{
    size_t at = 0, i = 0;
    bool ok = true;
    while (at < count) {
        size_t piece = sizes[i++ % n];
        ByteArray *part;
        if (piece > count - at) {
            piece = count - at;
        }
        part = ba_alloc_from_uint8(data + at, piece);
        ok = ok && dstu8845_crypt(ctx, part) == RET_OK;
        memcpy(data + at, ba_get_buf_const(part), piece);
        ba_free(part);
        at += piece;
    }
    return ok;
}

/* the key stream from its beginning, in pieces, against the expected one */
static bool stream(Dstu8845Ctx *ctx, const ByteArray *key, const ByteArray *iv, const size_t *sizes, size_t n,
        const uint8_t *expected, size_t count)
{
    uint8_t *data = calloc(1, count + 1);
    bool ok = dstu8845_init(ctx, key, iv) == RET_OK && crypt(ctx, data, count, sizes, n) && memcmp(data, expected, count) == 0;
    free(data);
    return ok;
}

/* annex D: K and IV from the most significant word, Z0..Z7 */
#define A 0xaaaaaaaaaaaaaaaaULL
static const struct { size_t key_words; uint64_t key[8], iv[4], z[8]; } examples[] = {
    { 4, { 0x8000000000000000ULL, 0, 0, 0 }, { 0, 0, 0, 0 },
        { 0xe442d15345dc66caULL, 0xf47d700ecc66408aULL, 0xb4cb284b5477e641ULL, 0xa2afc9092e4124b0ULL,
          0x728e5fa26b11a7d9ULL, 0xe6a7b9288c68f972ULL, 0x70eb3606de8ba44cULL, 0xaced7956bd3e3de7ULL } },
    { 4, { A, A, A, A }, { 0, 0, 0, 0 },
        { 0xa7510b38c7a95d1dULL, 0xcd5ea28a15b8654fULL, 0xc5e2e2771d0373b2ULL, 0x98ae829686d5fceeULL,
          0x45bddf65c523dbb8ULL, 0x32a93fcdd950001fULL, 0x752a7fb588af8c51ULL, 0x9de92736664212d4ULL } },
    { 4, { 0x8000000000000000ULL, 0, 0, 0 }, { 4, 3, 2, 1 },
        { 0xfe44a2508b5a2acdULL, 0xaf355b4ed21d2742ULL, 0xdcd7fdd6a57a9e71ULL, 0x5d267bd2739fb5ebULL,
          0xb22eee96b2832072ULL, 0xc7de6a4cdaa9a847ULL, 0x72d5da93812680f2ULL, 0x4a0acb7e93da2ce0ULL } },
    { 4, { A, A, A, A }, { 4, 3, 2, 1 },
        { 0xe6d0efd9cea5abcdULL, 0x1e78ba1a9b0e401eULL, 0xbcfbea2c02ba0781ULL, 0x1bd375588ae08794ULL,
          0x5493cf21e114c209ULL, 0x66cd5d7cc7d0e69aULL, 0xa5cdb9f3380d07faULL, 0x2940d61a4d4e9ce4ULL } },
    { 8, { 0x8000000000000000ULL, 0, 0, 0, 0, 0, 0, 0 }, { 0, 0, 0, 0 },
        { 0xf5b9ab51100f8317ULL, 0x898ef2086a4af395ULL, 0x59571fecb5158d0bULL, 0xb7c45b6744c71fbbULL,
          0xff2efcf05d8d8db9ULL, 0x7a585871e5c419c0ULL, 0x6b5c4691b9125e71ULL, 0xa55be7d2b358ec6eULL } },
    { 8, { A, A, A, A, A, A, A, A }, { 0, 0, 0, 0 },
        { 0xd2a6103c50bd4e04ULL, 0xdc6a21af5eb13b73ULL, 0xdf4ca6cb07797265ULL, 0xf453c253d8d01876ULL,
          0x039a64dc7a01800cULL, 0x688ce327dccb7e84ULL, 0x41e0250b5e526403ULL, 0x9936e478aa200f22ULL } },
    { 8, { 0x8000000000000000ULL, 0, 0, 0, 0, 0, 0, 0 }, { 4, 3, 2, 1 },
        { 0xcca12eae8133aaaaULL, 0x528d85507ce8501dULL, 0xda83c7fe3e1823f1ULL, 0x21416ebf63b71a42ULL,
          0x26d76d2bf1a625ebULL, 0xeec66ee0cd0b1efcULL, 0x02dd68f338a345a8ULL, 0x47538790a5411adbULL } },
    { 8, { A, A, A, A, A, A, A, A }, { 4, 3, 2, 1 },
        { 0x965648e775c717d5ULL, 0xa63c2a7376e92df3ULL, 0x0b0eb0bbd47ca267ULL, 0xea593d979ae5bd39ULL,
          0xd773b5e5193cafe1ULL, 0xb0a26671d259422bULL, 0x85b2aa326b280156ULL, 0x511ace6451435f0cULL } },
};

static void annex_d(void)
{
    static const size_t whole[] = { 64 };
    Dstu8845Ctx *ctx = dstu8845_alloc();
    size_t count = sizeof(examples) / sizeof(examples[0]), pass, j;

    /* one context for all: 1..8 and back, so each length of the key also comes after the other one */
    for (pass = 0; pass < 2 * count; pass++) {
        size_t i = pass < count ? pass : 2 * count - 1 - pass;
        ByteArray *key = octets_of(examples[i].key, examples[i].key_words), *iv = octets_of(examples[i].iv, 4);
        uint8_t z[64];
        for (j = 0; j < 64; j++) {
            z[j] = (uint8_t)(examples[i].z[j / 8] >> (8 * (j % 8)));
        }
        check("annex D, Z0..Z7 of the example", i + 1, stream(ctx, key, iv, whole, 1, z, 64));
        ba_free(key);
        ba_free(iv);
    }
    dstu8845_free(ctx);
}

/*
 * The examples of DSTU 9212:2023 where DSTU 8845 is the generator (G.2, E.2, Zh.2) print the key, the vector and 128
 * octets of the stream as octets.  The key and the vector are printed from the most significant octet, as DSTU 8961,
 * annex B, says of its own: "Key (Key31, Key30, ..., Key0)"; the library takes the octet 0 first.
 */
static const struct { size_t key_len; uint8_t key[64], iv[32], z[128]; } octet_examples[] = {
    { 32, {
        0x9c, 0xfd, 0xd2, 0x04, 0x67, 0x08, 0x78, 0xb1, 0xde, 0x23, 0xca, 0x1c, 0x2c, 0x5d, 0xd7, 0x83,
        0x09, 0x73, 0x66, 0xfc, 0x8f, 0x7d, 0x16, 0x2e, 0xb3, 0x90, 0xb4, 0x3a, 0x7d, 0x51, 0xaa, 0x5a }, {
        0xc1, 0xf1, 0x09, 0x1f, 0x0e, 0xde, 0x20, 0x1c, 0xeb, 0x87, 0xdc, 0xb3, 0xe6, 0x0a, 0x7b, 0xbf,
        0xac, 0x82, 0xea, 0x8c, 0x74, 0x2d, 0xd1, 0x1b, 0xf9, 0x92, 0xf9, 0x18, 0x3e, 0x8b, 0x7b, 0xd2 }, {
        0x62, 0x69, 0x35, 0x94, 0xed, 0xba, 0xd0, 0x13, 0x84, 0x71, 0xc9, 0x52, 0x96, 0xc7, 0x1e, 0x08,
        0xfd, 0x87, 0x56, 0x1f, 0x30, 0x61, 0x2c, 0xa8, 0xca, 0xb4, 0x45, 0x55, 0x50, 0x4f, 0x1d, 0x1e,
        0x46, 0xbe, 0x2f, 0x27, 0x0d, 0x26, 0xab, 0x74, 0x09, 0xad, 0x22, 0x19, 0x65, 0x37, 0xee, 0x11,
        0x1a, 0x62, 0x75, 0x4d, 0x71, 0xcb, 0xdb, 0xbe, 0x0c, 0xfa, 0xa8, 0x64, 0x91, 0x96, 0x6b, 0x0f,
        0x2f, 0x7d, 0xbf, 0x46, 0x2c, 0xf3, 0x68, 0x92, 0xc5, 0xb7, 0x92, 0x0f, 0x5b, 0x11, 0x19, 0x19,
        0x18, 0x36, 0xd3, 0x60, 0x7f, 0x72, 0x06, 0x36, 0x07, 0x3b, 0x79, 0x0c, 0x81, 0x6d, 0xfd, 0xe4,
        0x83, 0x7a, 0x64, 0xb7, 0xcc, 0x31, 0x8d, 0xdc, 0x48, 0xf6, 0x27, 0x25, 0x1d, 0x2f, 0x33, 0x34,
        0x63, 0xac, 0x54, 0xd6, 0x37, 0x10, 0x80, 0x36, 0xc7, 0xbb, 0xbf, 0x45, 0x22, 0xe1, 0x71, 0x46 } },
    { 64, {
        0x43, 0xeb, 0x69, 0x9b, 0xa6, 0x44, 0x3d, 0x42, 0x0b, 0xf8, 0x6e, 0x07, 0xc0, 0xe4, 0xb5, 0x72,
        0x4c, 0x47, 0x5a, 0x48, 0x56, 0x30, 0xa1, 0x81, 0x96, 0x59, 0xc6, 0x3a, 0x25, 0x48, 0x94, 0x5d,
        0x24, 0x8b, 0x1d, 0xef, 0xcb, 0xf5, 0x26, 0x39, 0x09, 0xb7, 0xdb, 0xce, 0x17, 0xeb, 0x3d, 0x11,
        0xa4, 0x0f, 0xf7, 0x07, 0xd7, 0x35, 0x69, 0xa4, 0x61, 0xb3, 0xb4, 0x6d, 0xb7, 0xa0, 0x38, 0x8b }, {
        0x21, 0xf7, 0xd9, 0x52, 0x91, 0x44, 0x61, 0x1b, 0x26, 0x00, 0x31, 0x20, 0x53, 0xb7, 0xe1, 0x7c,
        0xc9, 0x48, 0xb9, 0xc1, 0x32, 0xb9, 0x27, 0x94, 0xf4, 0x6d, 0xeb, 0x57, 0x76, 0xa2, 0x3e, 0xe3 }, {
        0x66, 0x25, 0x52, 0xb8, 0xf9, 0xf2, 0xcb, 0x31, 0xe8, 0x0c, 0xa0, 0xd0, 0x73, 0x42, 0xaa, 0xe1,
        0x1e, 0xba, 0xac, 0xe7, 0x66, 0xa4, 0x4f, 0x64, 0xa6, 0x86, 0x66, 0xc0, 0xb5, 0x32, 0x4f, 0x3c,
        0x35, 0x97, 0x00, 0xf6, 0x5c, 0xf1, 0x18, 0xc1, 0xef, 0x84, 0xa7, 0x24, 0x40, 0x04, 0x73, 0x3f,
        0xea, 0xa7, 0x85, 0x41, 0x58, 0xbc, 0x35, 0x2b, 0x82, 0x9e, 0x56, 0x3c, 0xea, 0x7d, 0x4b, 0x27,
        0x47, 0x33, 0x82, 0x26, 0x25, 0x23, 0x8e, 0xea, 0x17, 0x57, 0xa1, 0x48, 0x48, 0x4b, 0x74, 0x34,
        0xf4, 0x1c, 0x19, 0x0d, 0x16, 0x9d, 0x93, 0x1c, 0x91, 0x3b, 0x0a, 0x66, 0x46, 0x20, 0xa4, 0xb3,
        0x29, 0xff, 0x86, 0x69, 0xb5, 0x1a, 0x94, 0x47, 0x7b, 0xca, 0x81, 0xfc, 0x60, 0x3e, 0x94, 0x6b,
        0x37, 0x88, 0xd9, 0x89, 0x08, 0x62, 0x8f, 0xb0, 0xca, 0xf0, 0x6d, 0x6b, 0x96, 0x64, 0x5f, 0x4c } },
    { 64, {
        0x16, 0xac, 0x82, 0xad, 0x2d, 0x86, 0x1b, 0x42, 0x82, 0xc0, 0x7c, 0x3b, 0x1b, 0xe5, 0x0b, 0x62,
        0xc5, 0x3c, 0x94, 0x3a, 0xc8, 0xfe, 0x33, 0x2f, 0x9e, 0x64, 0xcc, 0xd1, 0x6f, 0x8d, 0x66, 0x8a,
        0x18, 0x2f, 0x86, 0x78, 0x31, 0xd3, 0x22, 0xc0, 0x00, 0xf0, 0x8d, 0xb8, 0x5b, 0x9d, 0x14, 0xa9,
        0x1b, 0x4f, 0xbc, 0xcc, 0xb9, 0x09, 0xaf, 0x10, 0x79, 0x46, 0x13, 0xce, 0xad, 0x02, 0x24, 0xfb }, {
        0x0f, 0x35, 0x33, 0xab, 0xfa, 0x43, 0xb7, 0xf5, 0x80, 0xca, 0xb4, 0xc9, 0xb9, 0x27, 0x20, 0xd4,
        0x07, 0x1c, 0xcc, 0xd5, 0x25, 0x35, 0x7e, 0x48, 0x80, 0x28, 0x7f, 0x89, 0x35, 0xc7, 0xcd, 0xd7 }, {
        0x54, 0x9f, 0x23, 0x5b, 0xe6, 0xe7, 0xd2, 0x4a, 0xd6, 0xf1, 0xa3, 0x6f, 0x95, 0x6b, 0xd4, 0x3a,
        0x2b, 0x5d, 0x71, 0x05, 0xe8, 0x8e, 0xea, 0xad, 0xc8, 0x55, 0xa0, 0x9b, 0x8c, 0xc8, 0x54, 0xfd,
        0x75, 0x41, 0x6c, 0x93, 0xda, 0x26, 0xc8, 0xe6, 0x62, 0xdf, 0xcc, 0x5b, 0x95, 0x10, 0x36, 0x64,
        0xe5, 0xf6, 0x60, 0x10, 0x2a, 0x76, 0xfa, 0xf1, 0x99, 0x41, 0x9a, 0x90, 0x60, 0x02, 0xd4, 0x1d,
        0xe1, 0x47, 0x5d, 0x66, 0x90, 0x1d, 0x2b, 0x12, 0x3d, 0x11, 0xbc, 0x38, 0x78, 0x72, 0x6e, 0xe4,
        0xc4, 0x94, 0xf7, 0xff, 0x09, 0x93, 0xff, 0x4c, 0xb9, 0xea, 0xca, 0x09, 0xc1, 0x14, 0xd7, 0x37,
        0xdc, 0x88, 0x81, 0xad, 0x9a, 0x1b, 0xf8, 0x13, 0x76, 0x29, 0x8c, 0x74, 0x31, 0xfa, 0xdf, 0xf4,
        0xd7, 0x35, 0x5b, 0x66, 0x52, 0x34, 0x97, 0x03, 0x03, 0x73, 0x92, 0x4c, 0x9e, 0x59, 0x64, 0x36 } }
};

static void dstu9212_octets(void)
{
    static const size_t whole[] = { 128 };
    Dstu8845Ctx *ctx = dstu8845_alloc();
    size_t i, j;

    for (i = 0; i < sizeof(octet_examples) / sizeof(octet_examples[0]); i++) {
        const size_t n = octet_examples[i].key_len;
        ByteArray *key = ba_alloc_by_len(n), *iv = ba_alloc_by_len(32);
        for (j = 0; j < n; j++) {
            ba_get_buf(key)[j] = octet_examples[i].key[n - 1 - j];
        }
        for (j = 0; j < 32; j++) {
            ba_get_buf(iv)[j] = octet_examples[i].iv[31 - j];
        }
        check("DSTU 9212, the stream in octets, the example", i + 1, stream(ctx, key, iv, whole, 1, octet_examples[i].z, 128));
        ba_free(key);
        ba_free(iv);
    }
    dstu8845_free(ctx);
}

/* a line of dstu8845-edge.txt that starts at the octet 0 */
static void pieces(const ByteArray *key, const ByteArray *iv, const uint8_t *z, size_t count)
{
    static const size_t same[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 63, 64, 65, 127, 128, 129,
        255, 256, 257 };
    static const size_t mixed[] = { 1, 7, 0, 8, 3, 16, 5, 128, 120, 9, 64, 1 };
    Dstu8845Ctx *ctx = dstu8845_alloc(), *other = dstu8845_alloc();
    ByteArray *iv2 = ba_copy_with_alloc(iv, 0, 0);
    uint8_t *text = malloc(count), *data = malloc(count), *data2 = malloc(count);
    size_t i, sizes[2], bits = 8 * ba_get_len(key);
    bool ok = true;

    check("one call, bits of the key", bits, stream(ctx, key, iv, &count, 1, z, count));
    for (i = 0; i < sizeof(same) / sizeof(same[0]); i++) {
        check("pieces of the same length, octets", same[i], stream(ctx, key, iv, &same[i], 1, z, count));
    }
    check("pieces of 1, 7, 0, 8, 3, 16, 5, 128, 120, 9, 64, 1 octets, bits of the key", bits,
        stream(ctx, key, iv, mixed, sizeof(mixed) / sizeof(mixed[0]), z, count));
    for (sizes[0] = 0; sizes[0] <= count; sizes[0]++) {
        sizes[1] = count;
        ok = stream(ctx, key, iv, sizes, 2, z, count) && ok;
    }
    check("two pieces, cut at every place, bits of the key", bits, ok);

    /* encryption is the text plus the key stream (5.1), decryption is the same operation */
    for (i = 0; i < count; i++) {
        text[i] = (uint8_t)(3 * i + 1);
        data[i] = text[i] ^ z[i];
    }
    memcpy(data2, text, count);
    check("encryption, bits of the key", bits, dstu8845_init(ctx, key, iv) == RET_OK && crypt(ctx, data2, count, &count, 1)
        && memcmp(data2, data, count) == 0);
    check("decryption, bits of the key", bits, dstu8845_init(ctx, key, iv) == RET_OK
        && crypt(ctx, data2, count, mixed, sizeof(mixed) / sizeof(mixed[0])) && memcmp(data2, text, count) == 0);

    /* a new vector with the same key: the stream of that vector from its beginning, whatever was produced before */
    ba_get_buf(iv2)[0] ^= 1;
    ok = dstu8845_init(ctx, key, iv) == RET_OK && crypt(ctx, data, 77, &count, 1);
    memset(data, 0, count);
    memset(data2, 0, count);
    check("a new vector, bits of the key", bits, ok
        && dstu8845_set_iv(ctx, iv2) == RET_OK && crypt(ctx, data, count, &count, 1)
        && dstu8845_init(other, key, iv2) == RET_OK && crypt(other, data2, count, &count, 1)
        && memcmp(data, data2, count) == 0 && memcmp(data, z, count) != 0);
    memset(data, 0, count);
    check("the same vector again, bits of the key", bits, dstu8845_set_iv(ctx, iv) == RET_OK && crypt(ctx, data, count, &count, 1)
        && memcmp(data, z, count) == 0);

    free(text);
    free(data);
    free(data2);
    ba_free(iv2);
    dstu8845_free(ctx);
    dstu8845_free(other);
}

/* 5.1, 7.2: the key of 256 or 512 bits, the vector of 256 bits, nothing else */
static void refusals(void)
{
    static const size_t lengths[] = { 0, 1, 16, 24, 31, 32, 33, 48, 63, 64, 65, 128 };
    Dstu8845Ctx *ctx = dstu8845_alloc();
    ByteArray *key = NULL, *iv = NULL, *data = ba_alloc_by_len(16);
    uint8_t octets[128] = { 1 }, zero[16] = { 0 };
    size_t k, v;

    /* before the key is given there is no key stream */
    memset(ba_get_buf(data), 0, 16);
    check("no key stream before the key is given, octets", 16, dstu8845_crypt(ctx, data) != RET_OK
        && memcmp(ba_get_buf_const(data), zero, 16) == 0);
    iv = ba_alloc_from_uint8(octets, 32);
    check("no vector before the key is given, octets", 32, dstu8845_set_iv(ctx, iv) != RET_OK);
    ba_free(iv);

    for (k = 0; k < sizeof(lengths) / sizeof(lengths[0]); k++) {
        for (v = 0; v < sizeof(lengths) / sizeof(lengths[0]); v++) {
            bool allowed = (lengths[k] == 32 || lengths[k] == 64) && lengths[v] == 32;
            int ret;
            key = ba_alloc_from_uint8(octets, lengths[k]);
            iv = ba_alloc_from_uint8(octets, lengths[v]);
            ret = dstu8845_init(ctx, key, iv);
            check(allowed ? "the key and the vector are accepted, octets of the key" : "the key or the vector is refused, octets of the key",
                lengths[k], allowed ? ret == RET_OK : ret != RET_OK);
            ba_free(key);
            ba_free(iv);
        }
    }
    key = ba_alloc_from_uint8(octets, 32);
    dstu8845_init(ctx, key, key);
    for (v = 0; v < sizeof(lengths) / sizeof(lengths[0]); v++) {
        iv = ba_alloc_from_uint8(octets, lengths[v]);
        check(lengths[v] == 32 ? "a new vector is accepted, octets" : "a new vector is refused, octets", lengths[v],
            (dstu8845_set_iv(ctx, iv) == RET_OK) == (lengths[v] == 32));
        ba_free(iv);
    }
    ba_free(key);
    key = NULL;
    for (k = 0; k < sizeof(lengths) / sizeof(lengths[0]); k++) {
        bool allowed = lengths[k] == 32 || lengths[k] == 64;
        int ret = dstu8845_generate_key(lengths[k], &key);
        check(allowed ? "a key is generated, octets" : "no key of this length is generated, octets", lengths[k],
            allowed ? ret == RET_OK && ba_get_len(key) == lengths[k] : ret != RET_OK && key == NULL);
        ba_free(key);
        key = NULL;
    }
    ba_free(data);
    dstu8845_free(ctx);
}

int main(int argc, char **argv)
{
    FILE *in;
    static char key_hex[136], iv_hex[72], z_hex[2100];
    size_t first;

    if (argc < 2 || (in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: dstu8845-edge dstu8845-edge.txt\n");
        return 2;
    }

    annex_d();
    dstu9212_octets();
    while (fscanf(in, "%135s %71s %zu %2099s", key_hex, iv_hex, &first, z_hex) == 4) {
        ByteArray *key = ba_alloc_from_hex(key_hex), *iv = ba_alloc_from_hex(iv_hex), *z = ba_alloc_from_hex(z_hex);
        if (first == 0) {
            pieces(key, iv, ba_get_buf_const(z), ba_get_len(z));
        } else {
            /* far from the beginning: all of the key stream in one call and in pieces of 4093 octets */
            static const size_t odd[] = { 4093 };
            Dstu8845Ctx *ctx = dstu8845_alloc();
            size_t count = first + ba_get_len(z);
            uint8_t *data = calloc(1, count);
            check("the key stream in one call, from the octet", first, dstu8845_init(ctx, key, iv) == RET_OK && crypt(ctx, data, count, &count, 1)
                && memcmp(data + first, ba_get_buf_const(z), ba_get_len(z)) == 0);
            memset(data, 0, count);
            check("the key stream in pieces of 4093 octets, from the octet", first, dstu8845_init(ctx, key, iv) == RET_OK
                && crypt(ctx, data, count, odd, 1) && memcmp(data + first, ba_get_buf_const(z), ba_get_len(z)) == 0);
            free(data);
            dstu8845_free(ctx);
        }
        ba_free(key);
        ba_free(iv);
        ba_free(z);
    }
    refusals();

    printf("%d passed, %d failed\n", passed, failed);
    fclose(in);
    return failed == 0 ? 0 : 1;
}
