/*
 * SLH-DSA against the test vectors of NIST (ACVP, FIPS 205): key generation, signature
 * generation (deterministic and with the given randomness; pure, pre-hash, internal) and
 * signature verification.  The vectors are prepared by acvp-slhdsa.py.
 *
 *     slhdsa-kat slhdsa.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "slhdsa.h"

static ByteArray *field(char **cursor)
{
    char *word = strsep(cursor, " \n");
    if (word == NULL || strcmp(word, "-") == 0) {
        return ba_alloc();
    }
    return ba_alloc_from_hex(word);
}

static SlhdsaParams params_of(const char *name)
{
    static const char *names[] = { "SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
        "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f" };
    int i;

    for (i = 0; i < 12; i++) {
        if (strcmp(name, names[i]) == 0) {
            return (SlhdsaParams)(SLHDSA_SHA2_128S + i);
        }
    }
    fprintf(stderr, "unknown parameter set %s\n", name);
    exit(2);
}

/* The digest of the message by the pre-hash function the vector names */
static SlhdsaPreHash pre_hash(const char *name, const ByteArray *msg, ByteArray **digest)
{
    static const struct { const char *name; SlhdsaPreHash ph; HashAlg alg; } known[] = {
        { "SHA2-224", SLHDSA_PH_SHA224, HASH_ALG_SHA224 }, { "SHA2-256", SLHDSA_PH_SHA256, HASH_ALG_SHA256 },
        { "SHA2-384", SLHDSA_PH_SHA384, HASH_ALG_SHA384 }, { "SHA2-512", SLHDSA_PH_SHA512, HASH_ALG_SHA512 },
        { "SHA2-512/224", SLHDSA_PH_SHA512_224, HASH_ALG_SHA512_224 }, { "SHA2-512/256", SLHDSA_PH_SHA512_256, HASH_ALG_SHA512_256 },
        { "SHA3-224", SLHDSA_PH_SHA3_224, HASH_ALG_SHA3_224 }, { "SHA3-256", SLHDSA_PH_SHA3_256, HASH_ALG_SHA3_256 },
        { "SHA3-384", SLHDSA_PH_SHA3_384, HASH_ALG_SHA3_384 }, { "SHA3-512", SLHDSA_PH_SHA3_512, HASH_ALG_SHA3_512 },
        { "SHAKE-128", SLHDSA_PH_SHAKE128, HASH_ALG_SHAKE128 }, { "SHAKE-256", SLHDSA_PH_SHAKE256, HASH_ALG_SHAKE256 }
    };
    size_t i;

    for (i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        if (strcmp(name, known[i].name) == 0 && hash(known[i].alg, msg, digest) == RET_OK) {
            return known[i].ph;
        }
    }
    fprintf(stderr, "unknown hash %s\n", name);
    exit(2);
}

int main(int argc, char **argv)
{
    FILE *in;
    char *line = NULL;
    size_t capacity = 0;
    int passed = 0, failed = 0;

    if (argc != 2 || (in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: slhdsa-kat slhdsa.txt\n");
        return 2;
    }

    while (getline(&line, &capacity, in) > 0) {
        char *cursor = line;
        const char *kind = strsep(&cursor, " ");
        const char *name = strsep(&cursor, " ");
        SlhdsaParams params = params_of(name);
        const char *id = strsep(&cursor, " ");
        bool ok;

        if (strcmp(kind, "KG") == 0) {
            ByteArray *seeds = field(&cursor), *pk = field(&cursor), *sk = field(&cursor), *my_sk = NULL, *my_pk = NULL, *again = NULL,
                *broken = ba_copy_with_alloc(sk, 0, 0), *made = NULL;
            uint8_t last = 0;

            ba_get_byte(broken, ba_get_len(broken) - 1, &last);
            ba_set_byte(broken, ba_get_len(broken) - 1, last ^ 1);
            ok = slhdsa_keypair_from_seeds(params, seeds, &my_sk, &my_pk) == RET_OK
                && ba_cmp(pk, my_pk) == 0 && ba_cmp(sk, my_sk) == 0
                && slhdsa_get_pubkey(params, sk, &again) == RET_OK && ba_cmp(pk, again) == 0
                && ba_get_len(sk) == slhdsa_privkey_size(params) && ba_get_len(pk) == slhdsa_pubkey_size(params);
            ba_free(again);
            again = NULL;
            /* PK.root that does not belong to the key is refused */
            ok = ok && slhdsa_get_pubkey(params, broken, &again) == RET_INVALID_PRIVATE_KEY && again == NULL
                && slhdsa_sign(params, broken, pk, NULL, NULL, &made) == RET_INVALID_PRIVATE_KEY && made == NULL;
            ba_free(seeds); ba_free(pk); ba_free(sk); ba_free(my_sk); ba_free(my_pk); ba_free(again); ba_free(broken); ba_free(made);
        } else {
            const char *mode = strsep(&cursor, " ");
            const char *hash_name = strsep(&cursor, " ");
            ByteArray *key = field(&cursor), *msg = field(&cursor), *ctx = field(&cursor), *digest = NULL;
            bool sign = strcmp(kind, "SG") == 0;
            ByteArray *rnd = sign ? field(&cursor) : NULL, *expected = field(&cursor), *made = NULL;
            int result, wanted = RET_OK;

            if (!sign) {
                wanted = (atoi(strsep(&cursor, " \n")) == 1) ? RET_OK : RET_VERIFY_FAILED;
            }
            if (strcmp(mode, "prehash") == 0) {
                SlhdsaPreHash ph = pre_hash(hash_name, msg, &digest);
                result = sign ? slhdsa_sign_hash(params, key, ph, digest, ctx, rnd, &made)
                              : slhdsa_verify_hash(params, key, ph, digest, ctx, expected);
            } else if (strcmp(mode, "pure") == 0) {
                result = sign ? slhdsa_sign(params, key, msg, ctx, rnd, &made) : slhdsa_verify(params, key, msg, ctx, expected);
            } else {
                result = sign ? slhdsa_sign_internal(params, key, msg, rnd, &made) : slhdsa_verify_internal(params, key, msg, expected);
            }
            ok = sign ? (result == RET_OK && ba_cmp(made, expected) == 0 && ba_get_len(made) == slhdsa_signature_size(params))
                      : (result == wanted);
            ba_free(key); ba_free(msg); ba_free(ctx); ba_free(digest); ba_free(rnd); ba_free(expected); ba_free(made);
        }

        if (ok) {
            passed++;
        } else {
            failed++;
            printf("FAIL %s %s tcId %s\n", kind, name, id);
        }
    }
    printf("%d passed, %d failed\n", passed, failed);
    fclose(in);
    free(line);
    return failed == 0 ? 0 : 1;
}
