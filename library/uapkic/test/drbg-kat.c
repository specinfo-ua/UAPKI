/*
 * HMAC_DRBG (SP 800-90A) on the vectors of NIST, see acvp-drbg.py.
 *
 * The entropy of a vector is given in advance, and the library must not have a function for that. So the source
 * drbg.c itself is compiled here, unchanged, with another entropy_get; the rest comes from the library.
 *
 *     cc -DUAPKIC_STATIC -I../include -I../src drbg-kat.c <uapkic> -o drbg-kat
 *     drbg-kat drbg.txt
 */

#include <stdio.h>
#include "entropy-internal.h"
#include "self-test-internal.h"

static int entropy_of_vector(ByteArray **out);
static int no_self_test(SelfTestId id);

#define entropy_get entropy_of_vector
#define self_test_require no_self_test
#include "drbg.c"

static ByteArray *next_entropy = NULL;

static int entropy_of_vector(ByteArray **out)
{
    if (next_entropy == NULL) {
        return RET_INVALID_PARAM;           /* the generator asks for entropy when the vector does not */
    }
    *out = next_entropy;
    next_entropy = NULL;
    return RET_OK;
}

static int no_self_test(SelfTestId id)
{
    (void)id;
    return RET_OK;
}

static int run_step(char *step, ByteArray *out)
{
    char *additional;
    ByteArray *input = NULL;
    int ret;

    if (step[0] == 'g') {
        return drbg_random(out);
    }
    additional = strrchr(step, ':');
    *additional++ = 0;
    next_entropy = ba_alloc_from_hex(step + 2);
    if (strcmp(additional, "-") != 0) {
        input = ba_alloc_from_hex(additional);
    }
    ret = drbg_reseed(input);
    ba_free(input);
    return ret;
}

int main(int argc, char **argv)
{
    static char line[65536];
    FILE *in = argc > 1 ? fopen(argv[1], "r") : NULL;
    int passed = 0, failed = 0;

    if (in == NULL) {
        printf("usage: drbg-kat drbg.txt\n");
        return 2;
    }
    while (fgets(line, sizeof(line), in) != NULL) {
        char *number = strtok(line, " \r\n"), *seed = strtok(NULL, " \r\n"), *steps = strtok(NULL, " \r\n"), *result = strtok(NULL, " \r\n"), *step;
        ByteArray *expected = ba_alloc_from_hex(result), *out = ba_alloc_by_len(ba_get_len(expected));
        int ret;

        next_entropy = ba_alloc_from_hex(seed);
        ret = drbg_init();
        for (step = strtok(steps, ","); step != NULL && ret == RET_OK; step = strtok(NULL, ",")) {
            ret = run_step(step, out);
        }
        if (ret == RET_OK && next_entropy == NULL && ba_cmp(out, expected) == 0) {
            passed++;
        } else {
            failed++;
            printf("FAIL %s\n", number);
        }
        ba_free(expected); ba_free(out);
        drbg_deinit();
    }
    fclose(in);
    printf("%d passed, %d failed\n", passed, failed);
    return failed == 0 && passed > 0 ? 0 : 1;
}
