/*
 * DSTU 7624:2014 (Kalyna), all the modes: the examples of the standard (dstu7624-examples.txt) and
 * the vectors of an independent implementation (dstu7624.txt, see dstu7624-ref.py), every one in both
 * directions; damaged input; data given in two parts; wrong parameters.
 *
 *     dstu7624-kat dstu7624-examples.txt dstu7624.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "dstu7624.h"
#include "hash.h"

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

/* one line of a file; p and p2 are its parameters, len(iv) is the block where the mode has an iv */
typedef struct {
    const char *mode;
    size_t p, p2;
    ByteArray *key, *iv, *auth, *data, *result, *mac;
} Vector;

static bool is(const Vector *v, const char *mode)
{
    return strcmp(v->mode, mode) == 0;
}

static bool has_mac(const Vector *v)
{
    return is(v, "cmac") || is(v, "gmac");
}

static bool has_both(const Vector *v)
{
    return is(v, "gcm") || is(v, "ccm");
}

static int init(Dstu7624Ctx *ctx, const Vector *v)
{
    if (is(v, "ecb")) return dstu7624_init_ecb(ctx, v->key, v->p);
    if (is(v, "cbc")) return dstu7624_init_cbc(ctx, v->key, v->iv);
    if (is(v, "ctr")) return dstu7624_init_ctr(ctx, v->key, v->iv);
    if (is(v, "ofb")) return dstu7624_init_ofb(ctx, v->key, v->iv);
    if (is(v, "cfb")) return dstu7624_init_cfb(ctx, v->key, v->iv, v->p);
    if (is(v, "xts")) return dstu7624_init_xts(ctx, v->key, v->iv);
    if (is(v, "kw")) return dstu7624_init_kw(ctx, v->key, v->p);
    if (is(v, "cmac")) return dstu7624_init_cmac(ctx, v->key, v->p, v->p2);
    if (is(v, "gmac")) return dstu7624_init_gmac(ctx, v->key, v->p, v->p2);
    if (is(v, "gcm")) return dstu7624_init_gcm(ctx, v->key, v->iv, v->p);
    if (is(v, "ccm")) return dstu7624_init_ccm(ctx, v->key, v->iv, v->p, v->p2);
    return RET_UNSUPPORTED;
}

/* the forward direction: ciphertext and (or) mac */
static int forward(Dstu7624Ctx *ctx, const Vector *v, ByteArray **result, ByteArray **mac)
{
    int ret = init(ctx, v);

    if (ret != RET_OK) {
        return ret;
    }
    if (has_mac(v)) {
        ret = dstu7624_update_mac(ctx, v->data);
        return ret != RET_OK ? ret : dstu7624_final_mac(ctx, mac);
    }
    if (has_both(v)) {
        return dstu7624_encrypt_mac(ctx, v->auth, v->data, mac, result);
    }
    return dstu7624_encrypt(ctx, v->data, result);
}

static int backward(Dstu7624Ctx *ctx, const Vector *v, const ByteArray *result, const ByteArray *mac, ByteArray **data)
{
    int ret = init(ctx, v);

    if (ret != RET_OK) {
        return ret;
    }
    return has_both(v) ? dstu7624_decrypt_mac(ctx, v->auth, result, mac, data) : dstu7624_decrypt(ctx, result, data);
}

static bool same(const ByteArray *got, const ByteArray *expected)
{
    return ba_get_len(expected) == 0 ? got == NULL : got != NULL && ba_cmp(got, expected) == 0;
}

static void check_good(Dstu7624Ctx *ctx, const Vector *v, int number)
{
    ByteArray *result = NULL, *mac = NULL, *data = NULL;

    check(v->mode, number, "forward", forward(ctx, v, &result, &mac) == RET_OK);
    check(v->mode, number, "result", same(result, v->result));
    check(v->mode, number, "mac", same(mac, v->mac));
    if (!has_mac(v)) {
        check(v->mode, number, "backward", backward(ctx, v, v->result, v->mac, &data) == RET_OK && same(data, v->data));
    }
    ba_free(result); ba_free(mac); ba_free(data);
}

static void check_bad(Dstu7624Ctx *ctx, const Vector *v, int number)
{
    ByteArray *data = NULL;

    check(v->mode, number, "damaged input is refused", backward(ctx, v, v->data, v->mac, &data) != RET_OK && data == NULL);
    ba_free(data);
}

/* the same result when the data come in two parts, cut at every place the mode allows */
static void check_parts(Dstu7624Ctx *ctx, const Vector *v, int number)
{
    size_t len = ba_get_len(v->data), at, step = is(v, "cfb") ? v->p : is(v, "ecb") ? v->p : is(v, "cbc") ? ba_get_len(v->iv) : 1;
    bool ok = true;

    for (at = step; at < len; at += step) {
        ByteArray *part[2] = { ba_copy_with_alloc(v->data, 0, at), ba_copy_with_alloc(v->data, at, 0) };
        ByteArray *out[2] = { NULL, NULL }, *mac = NULL;

        ok = ok && init(ctx, v) == RET_OK;
        if (has_mac(v)) {
            ok = ok && dstu7624_update_mac(ctx, part[0]) == RET_OK && dstu7624_update_mac(ctx, part[1]) == RET_OK
                && dstu7624_final_mac(ctx, &mac) == RET_OK && same(mac, v->mac);
        } else {
            ok = ok && dstu7624_encrypt(ctx, part[0], &out[0]) == RET_OK && dstu7624_encrypt(ctx, part[1], &out[1]) == RET_OK
                && ba_append(out[1], 0, 0, out[0]) == RET_OK && same(out[0], v->result);
        }
        ba_free(part[0]); ba_free(part[1]); ba_free(out[0]); ba_free(out[1]); ba_free(mac);
    }
    check(v->mode, number, "two parts", ok);
}

/* all-X: SHA-256 of what the mode gives for the first n octets of the data, n up to the whole length */
static void check_every_length(Dstu7624Ctx *ctx, Vector *v, int number)
{
    ByteArray *whole = v->data, *none = v->auth, *all = ba_alloc(), *digest = NULL;
    size_t block = ba_get_len(v->iv) > 0 ? ba_get_len(v->iv) : v->p;
    size_t n = is(v, "xts") || is(v, "kw") ? block : 1;
    bool ok = true;

    for (; n <= ba_get_len(whole); n++) {
        ByteArray *result = NULL, *mac = NULL, *data = NULL;

        v->data = ba_copy_with_alloc(whole, 0, n);
        v->auth = has_both(v) ? v->data : none;
        ok = ok && forward(ctx, v, &result, &mac) == RET_OK;
        ok = ok && (has_mac(v) || (backward(ctx, v, result, mac, &data) == RET_OK && same(data, v->data)));
        ok = ok && (result == NULL || ba_append(result, 0, 0, all) == RET_OK) && (mac == NULL || ba_append(mac, 0, 0, all) == RET_OK);
        ba_free(v->data); ba_free(result); ba_free(mac); ba_free(data);
    }
    v->data = whole;
    v->auth = none;
    check(v->mode, number, "every length", ok && hash(HASH_ALG_SHA256, all, &digest) == RET_OK && same(digest, v->result));
    ba_free(all); ba_free(digest);
}

static void check_chain(Dstu7624Ctx *ctx, const Vector *v, int number)
{
    ByteArray *x = ba_copy_with_alloc(v->data, 0, 0);
    bool ok = dstu7624_init_ecb(ctx, v->key, v->p) == RET_OK;
    int i;

    for (i = 0; i < 10000 && ok; i++) {
        ByteArray *next = NULL;
        ok = dstu7624_encrypt(ctx, x, &next) == RET_OK;
        ba_free(x);
        x = next;
    }
    check(v->mode, number, "10000 encryptions", ok && same(x, v->result));
    for (i = 0; i < 10000 && ok; i++) {
        ByteArray *next = NULL;
        ok = dstu7624_decrypt(ctx, x, &next) == RET_OK;
        ba_free(x);
        x = next;
    }
    check(v->mode, number, "10000 decryptions", ok && same(x, v->data));
    ba_free(x);
}

static ByteArray *octets(const char *hex)
{
    return strcmp(hex, "-") == 0 ? ba_alloc() : ba_alloc_from_hex(hex);
}

static void check_file(const char *name, Dstu7624Ctx *ctx)
{
    static char line[16384];
    FILE *in = fopen(name, "r");
    Dstu7624Ctx *user_ctx = NULL;
    int number = 0;

    if (in == NULL) {
        printf("cannot open %s\n", name);
        exit(2);
    }
    while (fgets(line, sizeof(line), in) != NULL) {
        Vector v;
        char *field[9], *colon;
        int i;

        number++;
        for (i = 0; i < 9; i++) {
            field[i] = strtok(i == 0 ? line : NULL, " \r\n");
            if (field[i] == NULL) {
                printf("%s: line %d is broken\n", name, number);
                exit(2);
            }
        }
        v.mode = field[0];
        v.p = (size_t)atoi(field[1]);
        v.p2 = (colon = strchr(field[1], ':')) != NULL ? (size_t)atoi(colon + 1) : 0;
        v.key = octets(field[2]);
        v.iv = octets(field[3]);
        v.auth = octets(field[4]);
        v.data = octets(field[5]);
        v.result = octets(field[6]);
        v.mac = octets(field[7]);

        if (is(&v, "sbox")) {
            user_ctx = dstu7624_alloc_user_sbox(v.data);
        } else if (is(&v, "mct-ecb")) {
            check_chain(ctx, &v, number);
        } else if (is(&v, "cmac-padded")) {
            /* examples of the standard with a length not in octets: the library takes octets only */
        } else if (strncmp(v.mode, "sbox-", 5) == 0) {
            v.mode += 5;
            check_good(user_ctx, &v, number);
        } else if (strncmp(v.mode, "all-", 4) == 0) {
            v.mode += 4;
            check_every_length(ctx, &v, number);
        } else if (strcmp(field[8], "bad") == 0) {
            check_bad(ctx, &v, number);
        } else {
            check_good(ctx, &v, number);
            if (!has_both(&v) && !is(&v, "xts") && !is(&v, "kw")) {
                check_parts(ctx, &v, number);
            }
        }
        ba_free(v.key); ba_free(v.iv); ba_free(v.auth); ba_free(v.data); ba_free(v.result); ba_free(v.mac);
    }
    dstu7624_free(user_ctx);
    fclose(in);
}

/* what the standard does not allow: lengths of the key, the block, the iv, the mac, the data */
static void check_parameters(Dstu7624Ctx *ctx)
{
    static const uint8_t zero[80] = { 0 };
    static const char *modes[] = { "ecb", "cbc", "ctr", "ofb", "cfb", "xts", "kw", "cmac", "gmac", "gcm", "ccm" };
    ByteArray *of[81], *out = NULL, *mac = NULL;
    size_t i, k, b;

    for (i = 0; i <= 80; i++) {
        of[i] = ba_alloc_from_uint8(zero, i);
    }

    /* table 6.1: 128/128, 128/256, 256/256, 256/512, 512/512 and nothing else */
    for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        bool ok = true;
        for (k = 0; k <= 80; k++) {
            for (b = 0; b <= 80; b++) {
                bool allowed = (b == 16 || b == 32 || b == 64) && (k == b || k == 2 * b) && k <= 64;
                Vector v = { modes[i], b, 16, of[k], of[b], of[0], of[0], NULL, NULL };

                if (is(&v, "cfb") || has_both(&v)) {
                    v.p = 16;
                }
                if (is(&v, "ccm")) {
                    v.p2 = 32;
                }
                if ((init(ctx, &v) == RET_OK) != allowed) {
                    printf("     %s: block %u, key %u\n", modes[i], (unsigned)b, (unsigned)k);
                    ok = false;
                }
            }
        }
        check(modes[i], 0, "sizes of the key and the block", ok);
    }

    /* length of the mac: 9.1, 12.1, 13.1; q of CFB: 8.1 */
    for (b = 16; b <= 64; b *= 2) {
        bool cfb = true, cmac = true, gmac = true, gcm = true, ccm = true;
        for (i = 0; i <= 80; i++) {
            bool of_list = i == 8 || i == 16 || i == 32 || i == 48 || i == 64;
            cfb = cfb && (dstu7624_init_cfb(ctx, of[b], of[b], i) == RET_OK) == (i <= b && (i == 1 || (of_list && i != 48)));
            cmac = cmac && (dstu7624_init_cmac(ctx, of[b], b, i) == RET_OK) == (i <= b && of_list);
            gmac = gmac && (dstu7624_init_gmac(ctx, of[b], b, i) == RET_OK) == (i <= b && i >= 8);
            gcm = gcm && (dstu7624_init_gcm(ctx, of[b], of[b], i) == RET_OK) == (i <= b && i >= 8);
            ccm = ccm && (dstu7624_init_ccm(ctx, of[b], of[b], i, 32) == RET_OK) == (i <= b && of_list);
        }
        check("cfb", 0, "values of q", cfb);
        check("cmac", 0, "values of q", cmac);
        check("gmac", 0, "values of q", gmac);
        check("gcm", 0, "values of q", gcm);
        check("ccm", 0, "values of q", ccm);
    }

    /* lengths of the data: 10.1, 14.1, 15.1 */
    for (b = 16; b <= 32; b *= 2) {
        bool ecb = true, cbc = true, xts = true, kw = true;
        for (i = 1; i <= 80; i++) {
            ecb = ecb && dstu7624_init_ecb(ctx, of[b], b) == RET_OK && (dstu7624_encrypt(ctx, of[i], &out) == RET_OK) == (i % b == 0);
            ba_free(out); out = NULL;
            ecb = ecb && (dstu7624_decrypt(ctx, of[i], &out) == RET_OK) == (i % b == 0);
            ba_free(out); out = NULL;
            cbc = cbc && dstu7624_init_cbc(ctx, of[b], of[b]) == RET_OK && (dstu7624_encrypt(ctx, of[i], &out) == RET_OK) == (i % b == 0);
            ba_free(out); out = NULL;
            cbc = cbc && dstu7624_init_cbc(ctx, of[b], of[b]) == RET_OK && (dstu7624_decrypt(ctx, of[i], &out) == RET_OK) == (i % b == 0);
            ba_free(out); out = NULL;
            xts = xts && dstu7624_init_xts(ctx, of[b], of[b]) == RET_OK && (dstu7624_encrypt(ctx, of[i], &out) == RET_OK) == (i >= b);
            ba_free(out); out = NULL;
            xts = xts && (dstu7624_decrypt(ctx, of[i], &out) == RET_OK) == (i >= b);
            ba_free(out); out = NULL;
            kw = kw && dstu7624_init_kw(ctx, of[b], b) == RET_OK && (dstu7624_encrypt(ctx, of[i], &out) == RET_OK) == (i >= b);
            ba_free(out); out = NULL;
            kw = kw && dstu7624_decrypt(ctx, of[i], &out) != RET_OK && out == NULL;
        }
        check("ecb", 0, "lengths of the data", ecb);
        check("cbc", 0, "lengths of the data", cbc);
        check("xts", 0, "lengths of the data", xts);
        check("kw", 0, "lengths of the data", kw);
    }

    /* the length field of CCM (table 13.1): 255 octets fit in one octet, 256 do not */
    {
        ByteArray *longest = ba_alloc_by_len(255), *longer = ba_alloc_by_len(256);

        memset(ba_get_buf(longest), 0, 255);
        memset(ba_get_buf(longer), 0, 256);
        check("ccm", 0, "255 octets", dstu7624_init_ccm(ctx, of[16], of[16], 16, 8) == RET_OK
            && dstu7624_encrypt_mac(ctx, longest, longest, &mac, &out) == RET_OK);
        ba_free(out); ba_free(mac); out = mac = NULL;
        check("ccm", 0, "256 octets of data", dstu7624_encrypt_mac(ctx, longest, longer, &mac, &out) != RET_OK && out == NULL && mac == NULL);
        check("ccm", 0, "256 octets of authenticated-only data", dstu7624_encrypt_mac(ctx, longer, longest, &mac, &out) != RET_OK
            && out == NULL && mac == NULL);
        ba_free(longest); ba_free(longer);
    }

    /* a function of another mode */
    check("ecb", 0, "no mac", dstu7624_init_ecb(ctx, of[16], 16) == RET_OK && dstu7624_update_mac(ctx, of[16]) != RET_OK
        && dstu7624_final_mac(ctx, &mac) != RET_OK && dstu7624_encrypt_mac(ctx, of[16], of[16], &mac, &out) != RET_OK
        && dstu7624_decrypt_mac(ctx, of[16], of[16], of[16], &out) != RET_OK && mac == NULL && out == NULL);
    check("cmac", 0, "no encryption", dstu7624_init_cmac(ctx, of[16], 16, 16) == RET_OK && dstu7624_encrypt(ctx, of[16], &out) != RET_OK
        && dstu7624_decrypt(ctx, of[16], &out) != RET_OK && out == NULL);
    check("gcm", 0, "no encryption without mac", dstu7624_init_gcm(ctx, of[16], of[16], 16) == RET_OK
        && dstu7624_encrypt(ctx, of[16], &out) != RET_OK && dstu7624_decrypt(ctx, of[16], &out) != RET_OK && out == NULL);

    /* a context without a key; substitutions that are not such */
    {
        Dstu7624Ctx *empty = dstu7624_alloc(DSTU7624_SBOX_1);
        ByteArray *sbox = ba_alloc_by_len(1024);

        check("-", 0, "no key", dstu7624_encrypt(empty, of[16], &out) != RET_OK && dstu7624_decrypt(empty, of[16], &out) != RET_OK
            && dstu7624_update_mac(empty, of[16]) != RET_OK && dstu7624_final_mac(empty, &mac) != RET_OK
            && dstu7624_encrypt_mac(empty, of[16], of[16], &mac, &out) != RET_OK && out == NULL && mac == NULL);
        dstu7624_free(empty);
        memset(ba_get_buf(sbox), 0, 1024);
        check("-", 0, "bad substitutions", dstu7624_alloc_user_sbox(sbox) == NULL && dstu7624_alloc_user_sbox(of[80]) == NULL
            && dstu7624_alloc_user_sbox(NULL) == NULL);
        ba_free(sbox);
    }

    for (i = 0; i <= 80; i++) {
        ba_free(of[i]);
    }
}

int main(int argc, char **argv)
{
    /* one context for everything: a mode must leave nothing behind for the next one */
    Dstu7624Ctx *ctx = dstu7624_alloc(DSTU7624_SBOX_1);

    if (argc < 3) {
        printf("usage: dstu7624-kat dstu7624-examples.txt dstu7624.txt\n");
        return 2;
    }
    check_file(argv[1], ctx);
    check_file(argv[2], ctx);
    check_parameters(ctx);
    dstu7624_free(ctx);
    printf("%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
