/*
 * Комбіноване самотестування: після ініціалізації без самотестування пройдені лише самотести
 * джерела ентропії та ГПВП з алгоритмами, на яких він побудований; самотест алгоритму
 * виконується перед його першим використанням; явний виклик виконує всі.
 *
 *     self-test-check
 */

#include <stdio.h>
#include <string.h>
#include <time.h>
#include "uapkic.h"

static int passed = 0, failed = 0;

static void check(const char *what, bool ok)
{
    if (ok) {
        passed++;
    } else {
        failed++;
        printf("FAIL: %s\n", what);
    }
}

static int state_of(const char *wanted)
{
    size_t i;
    const char *name = NULL;
    for (i = 0; i < uapkic_self_test_count(); i++) {
        int state = uapkic_self_test_state(i, &name);
        if (strcmp(name, wanted) == 0) {
            return state;
        }
    }
    return -1;
}

static size_t count_of(int wanted)
{
    size_t i, n = 0;
    for (i = 0; i < uapkic_self_test_count(); i++) {
        n += (uapkic_self_test_state(i, NULL) == wanted);
    }
    return n;
}

static void print_states(const char *title)
{
    size_t i;
    const char *name = NULL;
    printf("%s:", title);
    for (i = 0; i < uapkic_self_test_count(); i++) {
        if (uapkic_self_test_state(i, &name) == UAPKIC_SELF_TEST_PASSED) {
            printf(" %s", name);
        }
    }
    printf("\n");
}

static double seconds(clock_t from)
{
    return (double)(clock() - from) / CLOCKS_PER_SEC;
}

int main(void)
{
    ByteArray *data = ba_alloc_from_str("abc"), *digest = NULL, *seed = NULL, *sk = NULL, *pk = NULL;
    uint32_t status = 0xFFFFFFFF;
    clock_t start;

    check("nothing is tested before the initialization", count_of(UAPKIC_SELF_TEST_NOT_RUN) == uapkic_self_test_count());

    start = clock();
    check("initialization without the self-test", uapkic_init(NULL, NULL) == RET_OK);
    printf("initialization without the self-test: %.3f s\n", seconds(start));
    print_states("passed after the initialization");
    check("ENTROPY, DRBG, SHA2, HMAC are tested by the initialization",
        state_of("ENTROPY") == UAPKIC_SELF_TEST_PASSED && state_of("DRBG") == UAPKIC_SELF_TEST_PASSED
        && state_of("SHA2") == UAPKIC_SELF_TEST_PASSED && state_of("HMAC") == UAPKIC_SELF_TEST_PASSED);
    check("the others are not", state_of("DSTU7564") == UAPKIC_SELF_TEST_NOT_RUN && state_of("RSA") == UAPKIC_SELF_TEST_NOT_RUN
        && state_of("MLDSA") == UAPKIC_SELF_TEST_NOT_RUN && state_of("AES") == UAPKIC_SELF_TEST_NOT_RUN);

    check("the first use of DSTU 7564", hash(HASH_ALG_DSTU7564_256, data, &digest) == RET_OK);
    check("DSTU7564 is tested by its first use", state_of("DSTU7564") == UAPKIC_SELF_TEST_PASSED);
    check("SM3 is still not tested", state_of("SM3") == UAPKIC_SELF_TEST_NOT_RUN);

    check("the first use of ML-DSA", mldsa_generate_seed(&seed) == RET_OK && mldsa_keypair_from_seed(MLDSA_44, seed, &sk, &pk) == RET_OK);
    check("MLDSA is tested by its first use", state_of("MLDSA") == UAPKIC_SELF_TEST_PASSED);
    print_states("passed after the first uses");

    start = clock();
    status = uapkic_self_test();
    printf("the whole self-test: %.3f s, status 0x%08X\n", seconds(start), (unsigned)status);
    check("the whole self-test", status == 0 && count_of(UAPKIC_SELF_TEST_PASSED) == uapkic_self_test_count());

    start = clock();
    status = uapkic_self_test();
    printf("the whole self-test again: %.3f s\n", seconds(start));
    check("the whole self-test again", status == 0);

    uapkic_deinit();
    check("nothing is tested after the deinitialization", count_of(UAPKIC_SELF_TEST_NOT_RUN) == uapkic_self_test_count());
    start = clock();
    check("initialization with the self-test", uapkic_init(NULL, &status) == RET_OK && status == 0
        && count_of(UAPKIC_SELF_TEST_PASSED) == uapkic_self_test_count());
    printf("initialization with the self-test: %.3f s\n", seconds(start));

    ba_free(data); ba_free(digest); ba_free(seed); ba_free(sk); ba_free(pk);
    printf("%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
