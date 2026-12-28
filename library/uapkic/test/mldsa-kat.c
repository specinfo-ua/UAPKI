/*
 * ML-DSA against the test vectors of NIST (ACVP, FIPS 204): key generation, signature
 * generation (deterministic and with the given rnd; pure, pre-hash, internal, external mu)
 * and signature verification.  The vectors are prepared by acvp-mldsa.py.
 *
 *     mldsa-kat mldsa.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "mldsa.h"

static ByteArray *field(char **cursor)
{
    char *word = strsep(cursor, " \n");
    if (word == NULL || strcmp(word, "-") == 0) {
        return ba_alloc();
    }
    return ba_alloc_from_hex(word);
}

static MldsaParams params_of(const char *name)
{
    return strcmp(name, "44") == 0 ? MLDSA_44 : strcmp(name, "65") == 0 ? MLDSA_65 : MLDSA_87;
}

/* The digest of the message by the pre-hash function the vector names; 0 - unknown name */
static MldsaPreHash pre_hash(const char *name, const ByteArray *msg, ByteArray **digest)
{
    static const struct { const char *name; MldsaPreHash ph; HashAlg alg; } known[] = {
        { "SHA2-224", MLDSA_PH_SHA224, HASH_ALG_SHA224 }, { "SHA2-256", MLDSA_PH_SHA256, HASH_ALG_SHA256 },
        { "SHA2-384", MLDSA_PH_SHA384, HASH_ALG_SHA384 }, { "SHA2-512", MLDSA_PH_SHA512, HASH_ALG_SHA512 },
        { "SHA2-512/224", MLDSA_PH_SHA512_224, HASH_ALG_SHA512_224 }, { "SHA2-512/256", MLDSA_PH_SHA512_256, HASH_ALG_SHA512_256 },
        { "SHA3-224", MLDSA_PH_SHA3_224, HASH_ALG_SHA3_224 }, { "SHA3-256", MLDSA_PH_SHA3_256, HASH_ALG_SHA3_256 },
        { "SHA3-384", MLDSA_PH_SHA3_384, HASH_ALG_SHA3_384 }, { "SHA3-512", MLDSA_PH_SHA3_512, HASH_ALG_SHA3_512 },
        { "SHAKE-128", MLDSA_PH_SHAKE128, HASH_ALG_SHAKE128 }, { "SHAKE-256", MLDSA_PH_SHAKE256, HASH_ALG_SHAKE256 }
    };
    size_t i;

    for (i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        if (strcmp(name, known[i].name) == 0) {
            return hash(known[i].alg, msg, digest) == RET_OK ? known[i].ph : 0;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    FILE *in;
    char *line = NULL;
    size_t capacity = 0;
    int passed = 0, failed = 0;

    if (argc != 2 || (in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: mldsa-kat mldsa.txt\n");
        return 2;
    }

    while (getline(&line, &capacity, in) > 0) {
        char *cursor = line;
        const char *kind = strsep(&cursor, " ");
        MldsaParams params = params_of(strsep(&cursor, " "));
        const char *id = strsep(&cursor, " ");
        bool ok = false;

        if (strcmp(kind, "KG") == 0) {
            ByteArray *seed = field(&cursor), *pk = field(&cursor), *sk = field(&cursor), *my_sk = NULL, *my_pk = NULL, *again = NULL;
            ok = mldsa_keypair_from_seed(params, seed, &my_sk, &my_pk) == RET_OK
                && ba_cmp(pk, my_pk) == 0 && ba_cmp(sk, my_sk) == 0
                && mldsa_get_pubkey(params, sk, &again) == RET_OK && ba_cmp(pk, again) == 0;
            ba_free(seed); ba_free(pk); ba_free(sk); ba_free(my_sk); ba_free(my_pk); ba_free(again);
        } else {
            const char *mode = strsep(&cursor, " ");
            const char *hash_name = strsep(&cursor, " ");
            ByteArray *key = field(&cursor), *msg = field(&cursor), *ctx = field(&cursor), *digest = NULL;
            bool sign = strcmp(kind, "SG") == 0;
            ByteArray *rnd = sign ? field(&cursor) : NULL, *expected = field(&cursor), *made = NULL;
            int result = -1, wanted = RET_OK;

            if (!sign) {
                wanted = (atoi(strsep(&cursor, " \n")) == 1) ? RET_OK : RET_VERIFY_FAILED;
            }
            if (strcmp(mode, "prehash") == 0) {
                MldsaPreHash ph = pre_hash(hash_name, msg, &digest);
                result = sign ? mldsa_sign_hash(params, key, ph, digest, ctx, rnd, &made)
                              : mldsa_verify_hash(params, key, ph, digest, ctx, expected);
            } else if (strcmp(mode, "pure") == 0) {
                result = sign ? mldsa_sign(params, key, msg, ctx, rnd, &made) : mldsa_verify(params, key, msg, ctx, expected);
            } else if (strcmp(mode, "internal") == 0) {
                result = sign ? mldsa_sign_internal(params, key, msg, rnd, &made) : mldsa_verify_internal(params, key, msg, expected);
            } else {
                result = sign ? mldsa_sign_mu(params, key, msg, rnd, &made) : mldsa_verify_mu(params, key, msg, expected);
            }
            ok = sign ? (result == RET_OK && ba_cmp(made, expected) == 0) : (result == wanted);
            ba_free(key); ba_free(msg); ba_free(ctx); ba_free(digest); ba_free(rnd); ba_free(expected); ba_free(made);
        }

        if (ok) {
            passed++;
        } else {
            failed++;
            printf("FAIL %s %d tcId %s\n", kind, (int)params, id);
        }
    }
    printf("%d passed, %d failed\n", passed, failed);
    fclose(in);
    free(line);
    return failed == 0 ? 0 : 1;
}
