/*
 * ML-KEM against the test vectors of NIST (ACVP, FIPS 203): key generation, encapsulation,
 * decapsulation (valid and modified ciphertexts) and the checks of keys.  The vectors are
 * prepared by acvp-mlkem.py.
 *
 *     mlkem-kat mlkem.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "mlkem.h"

static ByteArray *field(char **cursor)
{
    return ba_alloc_from_hex(strsep(cursor, " \n"));
}

int main(int argc, char **argv)
{
    FILE *in;
    char *line = NULL;
    size_t capacity = 0;
    int passed = 0, failed = 0;

    if (argc != 2 || (in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: mlkem-kat mlkem.txt\n");
        return 2;
    }

    while (getline(&line, &capacity, in) > 0) {
        char *cursor = line;
        const char *kind = strsep(&cursor, " ");
        const char *set = strsep(&cursor, " ");
        MlkemParams params = strcmp(set, "512") == 0 ? MLKEM_512 : strcmp(set, "768") == 0 ? MLKEM_768 : MLKEM_1024;
        const char *id = strsep(&cursor, " ");
        ByteArray *a = field(&cursor), *b = NULL, *c = NULL, *d = NULL, *x = NULL, *y = NULL;
        bool ok = false;

        if (strcmp(kind, "KG") == 0) {
            b = field(&cursor); c = field(&cursor);
            ok = mlkem_keypair_from_seed(params, a, &x, &y) == RET_OK && ba_cmp(b, y) == 0 && ba_cmp(c, x) == 0;
            if (ok) {
                ba_free(y); y = NULL;
                ok = mlkem_get_pubkey(params, c, &y) == RET_OK && ba_cmp(b, y) == 0;
            }
        } else if (strcmp(kind, "EN") == 0) {
            b = field(&cursor); c = field(&cursor); d = field(&cursor);
            ok = mlkem_encapsulate(params, a, b, &x, &y) == RET_OK && ba_cmp(c, x) == 0 && ba_cmp(d, y) == 0;
        } else if (strcmp(kind, "DE") == 0) {
            b = field(&cursor); c = field(&cursor);
            ok = mlkem_decapsulate(params, a, b, &x) == RET_OK && ba_cmp(c, x) == 0;
        } else {
            int wanted = atoi(strsep(&cursor, " \n"));
            int result = strcmp(kind, "EK") == 0 ? mlkem_check_pubkey(params, a) : mlkem_check_privkey(params, a);
            ok = (result == RET_OK) == (wanted == 1);
        }
        ba_free(a); ba_free(b); ba_free(c); ba_free(d); ba_free(x); ba_free(y);

        if (ok) {
            passed++;
        } else {
            failed++;
            printf("FAIL %s %s tcId %s\n", kind, set, id);
        }
    }
    printf("%d passed, %d failed\n", passed, failed);
    fclose(in);
    free(line);
    return failed == 0 ? 0 : 1;
}
