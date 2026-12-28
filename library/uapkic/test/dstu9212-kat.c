/*
 * DSTU 9212:2023 against the examples of the standard (annexes G, D, E, Zh): the keys of the
 * three random strings, the deterministic signature of the message 61 61 61 00, verification.
 * The vectors are prepared by dstu9212-vectors.py.
 *
 *     dstu9212-kat dstu9212.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "dstu9212.h"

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

/* how far two octet strings differ: a few octets point at the vector, nearly all - at the code */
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

int main(int argc, char **argv)
{
    FILE *in;
    char *line = NULL;
    size_t capacity = 0;
    static const uint8_t message[4] = { 0x61, 0x61, 0x61, 0x00 };

    if (argc < 2 || (in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: dstu9212-kat dstu9212.txt [digests]\n");
        return 2;
    }

    while (getline(&line, &capacity, in) > 0) {
        char *cursor = line;
        const char *mode = strsep(&cursor, " ");
        Dstu9212Params params = (Dstu9212Params)atoi(mode);
        ByteArray *seed = ba_alloc_from_hex(strsep(&cursor, " ")), *pk = ba_alloc_from_hex(strsep(&cursor, " "));
        ByteArray *sk = ba_alloc_from_hex(strsep(&cursor, " ")), *ds = ba_alloc_from_hex(strsep(&cursor, " \n"));
        ByteArray *msg = ba_alloc_from_uint8(message, sizeof(message)), *none = ba_alloc();
        ByteArray *my_sk = NULL, *my_pk = NULL, *again = NULL, *my_ds = NULL, *random_ds = NULL;

        check(mode, "sizes", ba_get_len(seed) == dstu9212_seed_size(params) && ba_get_len(pk) == dstu9212_pubkey_size(params)
            && ba_get_len(sk) == dstu9212_privkey_size(params) && ba_get_len(ds) == dstu9212_signature_size(params));
        check(mode, "key generation", dstu9212_keypair_from_seed(params, seed, &my_sk, &my_pk) == RET_OK);
        check(mode, "pk", same(mode, "pk", my_pk, pk));
        check(mode, "sk", same(mode, "sk", my_sk, sk));
        check(mode, "pk of sk", dstu9212_get_pubkey(params, sk, &again) == RET_OK && same(mode, "pk of sk", again, pk));
        check(mode, "signing", dstu9212_sign(params, sk, msg, none, &my_ds) == RET_OK);
        check(mode, "ds", same(mode, "ds", my_ds, ds));
        check(mode, "verification of ds of the standard", dstu9212_verify(params, pk, msg, ds) == RET_OK);
    {
        /* the same signature through the message representative */
        ByteArray *mu = NULL, *mu_ds = NULL;

        check(mode, "mu", dstu9212_compute_mu(params, pk, msg, &mu) == RET_OK
                && ba_get_len(mu) == dstu9212_mu_size(params));
        check(mode, "signing of mu gives ds of the standard", dstu9212_sign_mu(params, sk, mu, none, &mu_ds) == RET_OK
                && ba_cmp(mu_ds, ds) == 0);
        check(mode, "verification of ds of the standard by mu", dstu9212_verify_mu(params, pk, mu, ds) == RET_OK);
        ba_free(mu);
        ba_free(mu_ds);
    }
        check(mode, "randomized signing", dstu9212_sign(params, sk, msg, NULL, &random_ds) == RET_OK
            && ba_cmp(random_ds, ds) != 0 && dstu9212_verify(params, pk, msg, random_ds) == RET_OK);
        if (argc > 2) {
            print_digest("pk", pk); print_digest("sk", sk); print_digest("ds", ds);
        }
        if (ds != NULL && ba_get_len(ds) > 0) {
            uint8_t *raw = (uint8_t *)ba_get_buf_const(ds);
            size_t at[3], i;
            at[0] = 0; at[1] = ba_get_len(ds) / 2; at[2] = ba_get_len(ds) - 1;
            for (i = 0; i < 3; i++) {
                raw[at[i]] ^= 1;
                check(mode, "damaged ds", dstu9212_verify(params, pk, msg, ds) == RET_VERIFY_FAILED);
                raw[at[i]] ^= 1;
            }
            ((uint8_t *)ba_get_buf_const(msg))[0] ^= 1;
            check(mode, "another message", dstu9212_verify(params, pk, msg, ds) == RET_VERIFY_FAILED);
        }
        ba_free(seed); ba_free(pk); ba_free(sk); ba_free(ds); ba_free(msg); ba_free(none);
        ba_free(my_sk); ba_free(my_pk); ba_free(again); ba_free(my_ds); ba_free(random_ds);
    }
    printf("%d passed, %d failed\n", passed, failed);
    fclose(in);
    free(line);
    return failed == 0 ? 0 : 1;
}
