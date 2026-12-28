/*
 * DSTU 8961:2019 against the examples of the standard (annexes B, V, G): the keys of the key
 * and the initialization vector of the generator, encryption and key encapsulation with the
 * given b, decryption and decapsulation; then what the standard has no examples for: other
 * lengths of the message, b of the library, damaged input.  The vectors are prepared by
 * dstu8961-vectors.py.
 *
 *     dstu8961-kat dstu8961.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "dstu8961.h"

static int passed = 0, failed = 0;

static void check(const char *mode, const char *what, bool ok)
{
    if (ok) {
        passed++;
    } else {
        failed++;
        printf("FAIL mode %s: %s\n", mode, what);
    }
}

static bool same(const char *mode, const char *what, const ByteArray *got, const ByteArray *expected)
{
    size_t i, n = 0, first = 0, len = ba_get_len(expected);
    const uint8_t *g = ba_get_buf_const(got), *e = ba_get_buf_const(expected);

    if (got == NULL || ba_get_len(got) != len) {
        printf("     mode %s: %s has %u octets, expected %u\n", mode, what, (unsigned)ba_get_len(got), (unsigned)len);
        return false;
    }
    for (i = 0; i < len; i++) {
        if (g[i] != e[i] && n++ == 0) {
            first = i;
        }
    }
    if (n > 0) {
        printf("     mode %s: %s differs in %u of %u octets, the first is %u\n", mode, what, (unsigned)n, (unsigned)len, (unsigned)first);
    }
    return n == 0;
}

static void print_digest(const char *what, const ByteArray *data)
{
    ByteArray *digest = NULL;
    char *hex = NULL;
    if (hash(HASH_ALG_DSTU7564_256, data, &digest) == RET_OK && ba_to_hex_with_alloc(digest, &hex) == RET_OK) {
        printf("     %s %s\n", what, hex);
    }
    free(hex);
    ba_free(digest);
}

static void flip(ByteArray *ba, size_t at)
{
    ((uint8_t *)ba_get_buf_const(ba))[at] ^= 1;
}

int main(int argc, char **argv)
{
    FILE *in;
    char *line = NULL;
    size_t capacity = 0;

    if (argc < 2 || (in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: dstu8961-kat dstu8961.txt [digests]\n");
        return 2;
    }

    while (getline(&line, &capacity, in) > 0) {
        char *cursor = line;
        const char *mode = strsep(&cursor, " ");
        Dstu8961Params params = (Dstu8961Params)atoi(mode);
        ByteArray *seed = ba_alloc_from_hex(strsep(&cursor, " ")), *pk = ba_alloc_from_hex(strsep(&cursor, " "));
        ByteArray *sk = ba_alloc_from_hex(strsep(&cursor, " ")), *m = ba_alloc_from_hex(strsep(&cursor, " "));
        ByteArray *b = ba_alloc_from_hex(strsep(&cursor, " ")), *e = ba_alloc_from_hex(strsep(&cursor, " "));
        ByteArray *kb = ba_alloc_from_hex(strsep(&cursor, " ")), *cc = ba_alloc_from_hex(strsep(&cursor, " "));
        ByteArray *skey = ba_alloc_from_hex(strsep(&cursor, " \n"));
        ByteArray *my_sk = NULL, *my_pk = NULL, *again = NULL, *ct = NULL, *text = NULL, *kem = NULL, *key = NULL, *key2 = NULL;
        size_t lens[4], i, at[3];

        check(mode, "sizes", ba_get_len(seed) == dstu8961_seed_size(params) && ba_get_len(pk) == dstu8961_pubkey_size(params)
            && ba_get_len(sk) == dstu8961_privkey_size(params) && ba_get_len(e) == dstu8961_ciphertext_size(params)
            && ba_get_len(cc) == dstu8961_kem_size(params) && ba_get_len(b) == dstu8961_rnd_size(params));
        check(mode, "key generation", dstu8961_keypair_from_seed(params, seed, &my_sk, &my_pk) == RET_OK);
        check(mode, "pk", same(mode, "pk", my_pk, pk));
        check(mode, "sk", same(mode, "sk", my_sk, sk));
        check(mode, "pk of sk", dstu8961_get_pubkey(params, sk, &again) == RET_OK && same(mode, "pk of sk", again, pk));

        check(mode, "encryption", dstu8961_encrypt(params, NULL, pk, m, b, &ct) == RET_OK);
        check(mode, "E", same(mode, "E", ct, e));
        check(mode, "decryption", dstu8961_decrypt(params, NULL, sk, e, &text) == RET_OK && same(mode, "m", text, m));
        ba_free(text); text = NULL;

        check(mode, "encapsulation", dstu8961_encapsulate(params, NULL, pk, kb, ba_get_len(skey), &kem, &key) == RET_OK);
        check(mode, "Cc", same(mode, "Cc", kem, cc));
        check(mode, "SKey", same(mode, "SKey", key, skey));
        check(mode, "decapsulation", dstu8961_decapsulate(params, NULL, sk, cc, ba_get_len(skey), &key2) == RET_OK
            && same(mode, "SKey of Cc", key2, skey));
        if (argc > 2) {
            print_digest("pk", pk); print_digest("Cc", cc);
        }

        /* damaged input: the first, a middle and the last octet */
        at[0] = 0; at[1] = ba_get_len(e) / 2; at[2] = ba_get_len(e) - 1;
        for (i = 0; i < 3; i++) {
            flip(e, at[i]);
            check(mode, "damaged E", dstu8961_decrypt(params, NULL, sk, e, &text) == RET_VERIFY_FAILED && text == NULL);
            flip(e, at[i]);
        }
        at[1] = ba_get_len(cc) / 2; at[2] = ba_get_len(cc) - 1;
        for (i = 0; i < 3; i++) {
            ba_free(key2); key2 = NULL;
            flip(cc, at[i]);
            check(mode, "damaged Cc", dstu8961_decapsulate(params, NULL, sk, cc, ba_get_len(skey), &key2) == RET_VERIFY_FAILED && key2 == NULL);
            flip(cc, at[i]);
        }
        flip(sk, 0);
        check(mode, "another private key", dstu8961_decrypt(params, NULL, sk, e, &text) == RET_VERIFY_FAILED && text == NULL);
        flip(sk, 0);

        /* b of the library, messages of no, one, the longest but one and the longest length */
        lens[0] = 0; lens[1] = 1; lens[2] = dstu8961_max_msg_size(params) - 1; lens[3] = dstu8961_max_msg_size(params);
        for (i = 0; i < 4; i++) {
            ByteArray *msg = ba_alloc_by_len(lens[i]), *c2 = NULL, *back = NULL;
            ba_set(msg, (uint8_t)(0xA5 + i));
            check(mode, "encryption with b of the library", dstu8961_encrypt(params, NULL, pk, msg, NULL, &c2) == RET_OK
                && dstu8961_decrypt(params, NULL, sk, c2, &back) == RET_OK && ba_get_len(back) == lens[i]
                && (lens[i] == 0 || ba_cmp(back, msg) == 0));
            ba_free(msg); ba_free(c2); ba_free(back);
        }
        {
            ByteArray *long_msg = ba_alloc_by_len(dstu8961_max_msg_size(params) + 1), *c2 = NULL, *k1 = NULL, *k2 = NULL;
            check(mode, "too long a message", dstu8961_encrypt(params, NULL, pk, long_msg, NULL, &c2) == RET_INVALID_PARAM);
            ba_free(c2); c2 = NULL;
            check(mode, "encapsulation with b of the library",
                dstu8961_encapsulate(params, NULL, pk, NULL, dstu8961_rnd_size(params), &c2, &k1) == RET_OK
                && dstu8961_decapsulate(params, NULL, sk, c2, dstu8961_rnd_size(params), &k2) == RET_OK && ba_cmp(k1, k2) == 0
                && ba_cmp(c2, cc) != 0);
            ba_free(long_msg); ba_free(c2); ba_free(k1); ba_free(k2);
        }

        ba_free(seed); ba_free(pk); ba_free(sk); ba_free(m); ba_free(b); ba_free(e); ba_free(kb); ba_free(cc); ba_free(skey);
        ba_free(my_sk); ba_free(my_pk); ba_free(again); ba_free(ct); ba_free(text); ba_free(kem); ba_free(key); ba_free(key2);
    }
    printf("%d passed, %d failed\n", passed, failed);
    fclose(in);
    free(line);
    return failed == 0 ? 0 : 1;
}
