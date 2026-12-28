/*
 * GOST 28147 in all the modes, the hash of RFC 5831 (GOST 34.311), its HMAC and the national key wrap: known
 * examples (gost-examples.txt) and the vectors of an independent implementation (gost.txt, see gost-ref.py),
 * every one in both directions; data given in two parts; damaged wrapped keys; wrong parameters.
 *
 *     gost-kat gost-examples.txt gost.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"

static int passed = 0, failed = 0;

static void check(const char *mode, int number, const char *what, bool ok)
{
    if (ok) {
        passed++;
    } else {
        failed++;
        printf("FAIL %s, line %d: %s\n", mode, number, what);
    }
}

/* one line of a file; sbox is empty when the table is given by its number */
typedef struct {
    const char *mode;
    int sbox_id;
    ByteArray *sbox, *key, *iv, *data, *result;
} Vector;

static bool is(const Vector *v, const char *mode)
{
    return strcmp(v->mode, mode) == 0;
}

static bool same(const ByteArray *got, const ByteArray *expected)
{
    return got != NULL && ba_cmp(got, expected) == 0;
}

static ByteArray *piece(const ByteArray *data, size_t from, size_t len)
{
    return len == 0 ? ba_alloc() : ba_alloc_from_uint8(ba_get_buf_const(data) + from, len);
}

static Gost28147Ctx *cipher(const Vector *v)
{
    return ba_get_len(v->sbox) > 0 ? gost28147_alloc_user_sbox(v->sbox) : gost28147_alloc((Gost28147SboxId)v->sbox_id);
}

/* ecb, ctr, cfb, mac: the data in two parts, the first of len1 octets */
static int run(const Vector *v, bool forward, const ByteArray *data, size_t len1, ByteArray **result)
{
    size_t len = ba_get_len(data);
    ByteArray *part[2] = { piece(data, 0, len1), piece(data, len1, len - len1) };
    Gost28147Ctx *ctx = cipher(v);
    ByteArray *all = ba_alloc(), *out = NULL;
    int i, ret;

    ret = is(v, "ecb") ? gost28147_init_ecb(ctx, v->key) : is(v, "ctr") ? gost28147_init_ctr(ctx, v->key, v->iv)
        : is(v, "cfb") ? gost28147_init_cfb(ctx, v->key, v->iv) : gost28147_init_mac(ctx, v->key);
    for (i = 0; i < 2 && ret == RET_OK; i++) {
        if (ba_get_len(part[i]) == 0) {
            continue;
        }
        if (is(v, "mac")) {
            ret = gost28147_update_mac(ctx, part[i]);
            continue;
        }
        ret = forward ? gost28147_encrypt(ctx, part[i], &out) : gost28147_decrypt(ctx, part[i], &out);
        if (ret == RET_OK) {
            ret = ba_append(out, 0, 0, all);
        }
        ba_free(out);
        out = NULL;
    }
    if (ret == RET_OK && is(v, "mac")) {
        ba_free(all);
        all = NULL;
        ret = gost28147_final_mac(ctx, &all);
    }
    ba_free(part[0]); ba_free(part[1]);
    gost28147_free(ctx);
    *result = all;
    return ret;
}

static void check_cipher(const Vector *v, int number)
{
    size_t len = ba_get_len(v->data), at, step = is(v, "ecb") ? 8 : 1;
    ByteArray *out = NULL;
    bool parts = true;

    check(v->mode, number, "forward", run(v, true, v->data, len, &out) == RET_OK && same(out, v->result));
    ba_free(out); out = NULL;
    if (!is(v, "mac")) {
        check(v->mode, number, "backward", run(v, false, v->result, len, &out) == RET_OK && same(out, v->data));
        ba_free(out); out = NULL;
    }
    for (at = step; at < len; at += step) {
        parts = parts && run(v, true, v->data, at, &out) == RET_OK && same(out, v->result);
        ba_free(out); out = NULL;
        if (!is(v, "mac")) {
            parts = parts && run(v, false, v->result, at, &out) == RET_OK && same(out, v->data);
            ba_free(out); out = NULL;
        }
    }
    check(v->mode, number, "two parts", parts);
}

static int digest(const Vector *v, const ByteArray *data, size_t len1, ByteArray **result)
{
    Gost34311Ctx *ctx = gost34311_alloc((Gost28147SboxId)v->sbox_id, ba_get_len(v->iv) > 0 ? v->iv : NULL);
    ByteArray *part[2] = { piece(data, 0, len1), piece(data, len1, ba_get_len(data) - len1) };
    int ret = gost34311_update(ctx, part[0]);

    if (ret == RET_OK) ret = gost34311_update(ctx, part[1]);
    if (ret == RET_OK) ret = gost34311_final(ctx, result);
    ba_free(part[0]); ba_free(part[1]);
    gost34311_free(ctx);
    return ret;
}

static void check_hash(const Vector *v, int number)
{
    size_t len = ba_get_len(v->data), at;
    ByteArray *out = NULL;
    bool parts = true;

    check("hash", number, "digest", digest(v, v->data, len, &out) == RET_OK && same(out, v->result));
    ba_free(out); out = NULL;
    if (v->sbox_id == 1 && ba_get_len(v->iv) == 0) {
        check("hash", number, "digest by the common function", hash(HASH_ALG_GOST34311, v->data, &out) == RET_OK && same(out, v->result));
        ba_free(out); out = NULL;
    }
    for (at = 1; at < len && len <= 200; at++) {
        parts = parts && digest(v, v->data, at, &out) == RET_OK && same(out, v->result);
        ba_free(out); out = NULL;
    }
    check("hash", number, "two parts", parts);
}

static void check_hmac(const Vector *v, int number)
{
    HmacCtx *ctx = hmac_alloc(HASH_ALG_GOST34311);
    ByteArray *out = NULL;

    check("hmac", number, "mac", hmac_init(ctx, v->key) == RET_OK && hmac_update(ctx, v->data) == RET_OK
        && hmac_final(ctx, &out) == RET_OK && same(out, v->result));
    ba_free(out);
    hmac_free(ctx);
}

/* the iv of a wrapped key is random, so the vector is unwrapped and a new wrapping of the same key is unwrapped too */
static int unwrap(const Vector *v, const ByteArray *wrapped, ByteArray **key)
{
    return is(v, "wrap7624") ? key_unwrap_dstu7624(v->key, wrapped, key)
        : key_unwrap_gost28147(ba_get_len(v->sbox) > 0 ? v->sbox : NULL, v->key, wrapped, key);
}

static int wrap(const Vector *v, const ByteArray *key, ByteArray **wrapped)
{
    return is(v, "wrap7624") ? key_wrap_dstu7624(v->key, key, wrapped)
        : key_wrap_gost28147(ba_get_len(v->sbox) > 0 ? v->sbox : NULL, v->key, key, wrapped);
}

static void check_wrap(const Vector *v, int number)
{
    ByteArray *key = NULL, *wrapped = NULL;

    check(v->mode, number, "unwrap", unwrap(v, v->result, &key) == RET_OK && same(key, v->data));
    ba_free(key); key = NULL;
    check(v->mode, number, "wrap and unwrap", wrap(v, v->data, &wrapped) == RET_OK && ba_get_len(wrapped) == ba_get_len(v->result)
        && ba_cmp(wrapped, v->result) != 0 && unwrap(v, wrapped, &key) == RET_OK && same(key, v->data));
    ba_free(key); ba_free(wrapped);
}

/* all-X: SHA-256 of the results for the first n octets of the data, n from 0 up to the whole length */
static void check_every_length(Vector *v, int number)
{
    ByteArray *all = ba_alloc(), *whole = v->data, *out = NULL;
    size_t n;
    bool ok = true;

    for (n = 0; n <= ba_get_len(whole); n++) {
        v->data = piece(whole, 0, n);
        ok = ok && (is(v, "hash") ? digest(v, v->data, n / 2, &out) : run(v, true, v->data, n / 2, &out)) == RET_OK;
        ok = ok && (ba_get_len(out) == 0 || ba_append(out, 0, 0, all) == RET_OK);
        ba_free(out); out = NULL;
        ba_free(v->data);
    }
    v->data = whole;
    check(v->mode, number, "every length", ok && hash(HASH_ALG_SHA256, all, &out) == RET_OK && same(out, v->result));
    ba_free(out); ba_free(all);
}

static void check_chain(Vector *v, int number)
{
    ByteArray *x = ba_copy_with_alloc(v->data, 0, 0), *next = NULL;
    Gost28147Ctx *ctx = cipher(v);
    bool ok = true;
    int i;

    if (is(v, "mct-hash")) {
        for (i = 0; i < 1000; i++) {
            ok = ok && digest(v, x, ba_get_len(x), &next) == RET_OK;
            ba_free(x); x = next; next = NULL;
        }
    } else {
        ok = gost28147_init_ecb(ctx, v->key) == RET_OK;
        for (i = 0; i < 10000; i++) {
            ok = ok && gost28147_encrypt(ctx, x, &next) == RET_OK;
            ba_free(x); x = next; next = NULL;
        }
    }
    check(v->mode, number, "one after another", ok && same(x, v->result));
    ba_free(x);
    gost28147_free(ctx);
}

static ByteArray *octets(const char *hex)
{
    return strcmp(hex, "-") == 0 ? ba_alloc() : ba_alloc_from_hex(hex);
}

static void check_file(const char *name)
{
    static char line[20000];
    FILE *in = fopen(name, "r");
    int number = 0;

    if (in == NULL) {
        printf("cannot open %s\n", name);
        exit(2);
    }
    while (fgets(line, sizeof(line), in) != NULL) {
        Vector v;
        char *field[8];
        int i;

        number++;
        if (line[0] == '#') {
            continue;
        }
        for (i = 0; i < 8; i++) {
            field[i] = strtok(i == 0 ? line : NULL, " \r\n");
            if (field[i] == NULL) {
                printf("%s: line %d is broken\n", name, number);
                exit(2);
            }
        }
        v.mode = field[0];
        v.sbox_id = atoi(field[1]);
        v.sbox = strlen(field[1]) > 2 ? octets(field[1]) : ba_alloc();
        v.key = octets(field[2]);
        v.iv = octets(field[3]);
        v.data = octets(field[4]);
        v.result = octets(field[5]);

        if (strcmp(field[7], "bad") == 0) {
            ByteArray *key = NULL;
            check(v.mode, number, field[6], unwrap(&v, v.result, &key) != RET_OK && key == NULL);
        } else if (strncmp(v.mode, "mct", 3) == 0) {
            check_chain(&v, number);
        } else if (strncmp(v.mode, "all-", 4) == 0) {
            v.mode += 4;
            check_every_length(&v, number);
        } else if (is(&v, "hash")) {
            check_hash(&v, number);
        } else if (is(&v, "hmac")) {
            check_hmac(&v, number);
        } else if (is(&v, "wrap") || is(&v, "wrap7624")) {
            check_wrap(&v, number);
        } else {
            check_cipher(&v, number);
        }
        ba_free(v.sbox); ba_free(v.key); ba_free(v.iv); ba_free(v.data); ba_free(v.result);
    }
    fclose(in);
}

static void check_parameters(void)
{
    static const uint8_t zero[256] = { 0 };
    Gost28147Ctx *ctx = gost28147_alloc(GOST28147_SBOX_DEFAULT), *user;
    ByteArray *of[201], *out = NULL;
    bool key = true, iv = true, data = true, sbox = true, wrapping = true;
    size_t i;

    for (i = 0; i <= 200; i++) {
        of[i] = ba_alloc_from_uint8(zero, i);
    }

    check("-", 0, "no key", gost28147_encrypt(ctx, of[8], &out) != RET_OK && gost28147_decrypt(ctx, of[8], &out) != RET_OK
        && gost28147_update_mac(ctx, of[8]) != RET_OK && gost28147_final_mac(ctx, &out) != RET_OK && out == NULL);

    for (i = 0; i <= 80; i++) {
        key = key && (gost28147_init_ecb(ctx, of[i]) == RET_OK) == (i == 32) && (gost28147_init_mac(ctx, of[i]) == RET_OK) == (i == 32)
            && (gost28147_init_ctr(ctx, of[i], of[8]) == RET_OK) == (i == 32) && (gost28147_init_cfb(ctx, of[i], of[8]) == RET_OK) == (i == 32);
        iv = iv && (gost28147_init_ctr(ctx, of[32], of[i]) == RET_OK) == (i == 8) && (gost28147_init_cfb(ctx, of[32], of[i]) == RET_OK) == (i == 8);
        data = data && gost28147_init_ecb(ctx, of[32]) == RET_OK && (gost28147_encrypt(ctx, of[i], &out) == RET_OK) == (i % 8 == 0);
        ba_free(out); out = NULL;
        data = data && (gost28147_decrypt(ctx, of[i], &out) == RET_OK) == (i % 8 == 0);
        ba_free(out); out = NULL;
        wrapping = wrapping && (key_wrap_gost28147(NULL, of[32], of[i], &out) == RET_OK) == (i == 32);
        ba_free(out); out = NULL;
        wrapping = wrapping && (key_wrap_gost28147(NULL, of[i], of[32], &out) == RET_OK) == (i == 32);
        ba_free(out); out = NULL;
        wrapping = wrapping && (key_wrap_dstu7624(of[32], of[i], &out) == RET_OK) == (i == 32);
        ba_free(out); out = NULL;
        wrapping = wrapping && (key_wrap_dstu7624(of[i], of[32], &out) == RET_OK) == (i == 32 || i == 64);
        ba_free(out); out = NULL;
    }
    check("-", 0, "lengths of the key", key);
    check("-", 0, "lengths of the iv", iv);
    check("ecb", 0, "lengths of the data", data);
    check("wrap", 0, "lengths of the keys", wrapping);

    for (i = 0; i <= 200; i++) {
        user = gost28147_alloc_user_sbox(of[i]);
        sbox = sbox && (user != NULL) == (i == 128);
        gost28147_free(user);
    }
    ba_get_buf(of[128])[77] = 0x10;
    check("-", 0, "s-boxes", sbox && gost28147_alloc_user_sbox(of[128]) == NULL && gost28147_alloc_user_sbox(NULL) == NULL
        && gost28147_alloc((Gost28147SboxId)19) == NULL && gost34311_alloc((Gost28147SboxId)19, NULL) == NULL);
    check("hash", 0, "length of the starting vector", gost34311_alloc(GOST28147_SBOX_ID_1, of[31]) == NULL && gost34311_alloc(GOST28147_SBOX_ID_1, of[33]) == NULL);

    check("ecb", 0, "no mac", gost28147_init_ecb(ctx, of[32]) == RET_OK && gost28147_update_mac(ctx, of[8]) != RET_OK
        && gost28147_final_mac(ctx, &out) != RET_OK && out == NULL);
    check("mac", 0, "no encryption", gost28147_init_mac(ctx, of[32]) == RET_OK && gost28147_encrypt(ctx, of[8], &out) != RET_OK
        && gost28147_decrypt(ctx, of[8], &out) != RET_OK && out == NULL);

    for (i = 0; i <= 200; i++) {
        ba_free(of[i]);
    }
    gost28147_free(ctx);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        printf("usage: gost-kat gost-examples.txt gost.txt\n");
        return 2;
    }
    check_file(argv[1]);
    check_file(argv[2]);
    check_parameters();
    printf("%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
