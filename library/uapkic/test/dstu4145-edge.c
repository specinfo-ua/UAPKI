/*
 * DSTU 4145-2002: boundary cases of the standard (see EDGE-CASES-4145.md for the clause behind each).
 * The cases and the expected results are computed by dstu4145-ref.py, which is written from the text
 * of the standard and does not use the library.  Signatures made here are printed for it to verify.
 *
 *     python3 dstu4145-ref.py vectors > dstu4145-edge.txt
 *     dstu4145-edge dstu4145-edge.txt | python3 dstu4145-ref.py check
 *
 * Lines of the file (numbers are hexadecimal, most significant digit first):
 *     curve m k[,k,k] A B n Px Py           the field polynomial, the curve, the base point
 *     onb   name A B n Px Py                the same in the optimal normal basis; the name starts with m
 *     pub   m d Qx Qy | ERR ERR  why        the public key of d, or d is refused
 *     key   m Qx Qy OK | ERR  why           the public key is accepted or refused
 *     ver   m Qx Qy LH H r s OK | ERR  why  the signature is valid or not
 *     cmp   m Qx Qy Qc  why                 the compressed point
 *     dec   m Qc Qx Qy | ERR ERR  why       the decompressed point, or Qc is refused
 *     sig   m d LH H                        sign; printed as "sig m d LH H r s"
 *     eqv   m d LH H1 H2 OK | ERR  why      a signature of H1 is or is not a signature of H2
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "ec.h"
#include "dstu4145.h"

#define CURVES 16
#define WORDS 12

static int passed = 0, failed = 0;
static struct { char name[16]; EcCtx *ctx; size_t field, order; } curves[CURVES];
static int curve_count = 0;

static void check(const char *line, bool ok)
{
    if (ok) {
        passed++;
    } else {
        failed++;
        printf("FAIL %.100s\n", line);
    }
}

/* a number written most significant digit first, as len octets least significant first (the library's order);
 * longer than len when the number does not fit */
static ByteArray *number(const char *hex, size_t len)
{
    uint8_t buf[160];
    size_t digits = strlen(hex), i, n = (digits + 1) / 2;

    memset(buf, 0, sizeof(buf));
    for (i = 0; i < digits; i++) {
        char c = hex[digits - 1 - i];
        buf[i / 2] |= (uint8_t)((c <= '9' ? c - '0' : c - 'A' + 10) << (4 * (i % 2)));
    }
    while (n > 1 && buf[n - 1] == 0) {
        n--;
    }
    return ba_alloc_from_uint8(buf, n > len ? n : len);
}

static void print_number(const ByteArray *a)
{
    const uint8_t *buf = ba_get_buf_const(a);
    size_t i;

    printf(" ");
    for (i = ba_get_len(a); i > 0; i--) {
        printf("%02X", buf[i - 1]);
    }
}

/* ec_init_verify and ec_init_sign take the numbers most significant octet first */
static int init_verify(EcCtx *ctx, ByteArray *qx, ByteArray *qy)
{
    ba_swap(qx);
    ba_swap(qy);
    return ec_init_verify(ctx, qx, qy);
}

static int init_sign(EcCtx *ctx, ByteArray *d)
{
    ba_swap(d);
    return ec_init_sign(ctx, d);
}

static bool same(const ByteArray *a, const ByteArray *b)
{
    return a != NULL && b != NULL && ba_get_len(a) == ba_get_len(b)
        && memcmp(ba_get_buf_const(a), ba_get_buf_const(b), ba_get_len(a)) == 0;
}

static void add_curve(char **w, bool onb)
{
    int f[5] = { atoi(w[1]), 0, 0, 0, 0 }, terms = onb ? 0 : sscanf(w[2], "%d,%d,%d", &f[1], &f[2], &f[3]);
    size_t field = ((size_t)f[0] + 7) / 8, order;
    ByteArray *b, *n, *px, *py;

    w += onb ? 2 : 3;                       /* A B n Px Py */
    order = (strlen(w[2]) + 1) / 2;
    b = number(w[1], field);
    n = number(w[2], order);
    px = number(w[3], field);
    py = number(w[4], field);
    strncpy(curves[curve_count].name, w[onb ? -1 : -2], sizeof(curves[0].name) - 1);
    curves[curve_count].field = field;
    curves[curve_count].order = order;
    curves[curve_count].ctx = onb ? ec_alloc_binary_onb((size_t)f[0], (size_t)atoi(w[0]), b, n, px, py)
                                  : ec_alloc_binary_pb(f, terms == 3 ? 5 : 3, (size_t)atoi(w[0]), b, n, px, py);
    check("the curve is accepted", curves[curve_count].ctx != NULL);
    curve_count++;
    ba_free(b); ba_free(n); ba_free(px); ba_free(py);
}

int main(int argc, char **argv)
{
    static char line[4096], copy[4096];
    FILE *file;

    if (argc != 2 || (file = fopen(argv[1], "r")) == NULL) {
        printf("usage: dstu4145-edge dstu4145-edge.txt\n");
        return 2;
    }
    if (uapkic_init(NULL, NULL) != RET_OK) {
        printf("uapkic_init failed\n");
        return 2;
    }

    while (fgets(line, sizeof(line), file) != NULL) {
        char *w[WORDS] = { NULL };
        ByteArray *a = NULL, *b = NULL, *c = NULL, *d = NULL, *x = NULL, *y = NULL;
        EcCtx *ctx = NULL;
        size_t field = 0, order = 0;
        int i, n = 0, ret;
        char *p;

        line[strcspn(line, "\r\n")] = 0;
        strcpy(copy, line);
        for (p = strtok(copy, " "); p != NULL && n < WORDS; p = strtok(NULL, " ")) {
            w[n++] = p;
        }
        if (n == 0) {
            continue;
        }
        if (strcmp(w[0], "curve") == 0 || strcmp(w[0], "onb") == 0) {
            add_curve(w, w[0][0] == 'o');
            continue;
        }
        for (i = 0; i < curve_count; i++) {
            if (strcmp(curves[i].name, w[1]) == 0) {
                ctx = ec_copy_params_with_alloc(curves[i].ctx);
                field = curves[i].field;
                order = curves[i].order;
            }
        }
        if (ctx == NULL) {
            check(line, false);
            continue;
        }

        if (strcmp(w[0], "pub") == 0) {
            a = number(w[2], order);
            ret = dstu4145_get_pubkey(ctx, a, &x, &y);
            if (strcmp(w[3], "ERR") == 0) {
                check(line, ret != RET_OK);
            } else {
                b = number(w[3], field);
                c = number(w[4], field);
                check(line, ret == RET_OK && same(x, b) && same(y, c));
            }
        }
        else if (strcmp(w[0], "key") == 0) {
            a = number(w[2], field);
            b = number(w[3], field);
            ret = init_verify(ctx, a, b);
            check(line, (ret == RET_OK) == (strcmp(w[4], "OK") == 0));
        }
        else if (strcmp(w[0], "ver") == 0) {
            bool valid = strcmp(w[8], "OK") == 0;

            a = number(w[2], field);
            b = number(w[3], field);
            d = number(w[5], (size_t)atoi(w[4]) / 8);
            x = number(w[6], order);
            y = number(w[7], order);
            ret = init_verify(ctx, a, b);
            if (ret == RET_OK) {
                ret = dstu4145_verify(ctx, d, x, y);
            }
            /* an invalid signature is RET_VERIFY_FAILED and nothing else */
            check(line, valid ? ret == RET_OK : ret == RET_VERIFY_FAILED);
        }
        else if (strcmp(w[0], "cmp") == 0) {
            a = number(w[2], field);
            b = number(w[3], field);
            c = number(w[4], field);
            ret = dstu4145_compress_pubkey(ctx, a, b, &x);
            check(line, ret == RET_OK && same(x, c));
        }
        else if (strcmp(w[0], "dec") == 0) {
            a = number(w[2], field);
            ret = dstu4145_decompress_pubkey(ctx, a, &x, &y);
            if (strcmp(w[3], "ERR") == 0) {
                check(line, ret != RET_OK);
            } else {
                b = number(w[3], field);
                c = number(w[4], field);
                check(line, ret == RET_OK && same(x, b) && same(y, c));
            }
        }
        else if (strcmp(w[0], "sig") == 0) {
            a = number(w[2], order);
            d = number(w[4], (size_t)atoi(w[3]) / 8);
            ret = init_sign(ctx, a);
            if (ret == RET_OK) {
                ret = dstu4145_sign(ctx, d, &x, &y);
            }
            check(line, ret == RET_OK);
            if (ret == RET_OK) {
                printf("%s", line);
                print_number(x);
                print_number(y);
                printf("\n");
            }
        }
        else if (strcmp(w[0], "eqv") == 0) {
            a = number(w[2], order);
            b = number(w[4], (size_t)atoi(w[3]) / 8);
            c = number(w[5], (size_t)atoi(w[3]) / 8);
            ret = dstu4145_get_pubkey(ctx, a, &x, &y);
            if (ret == RET_OK) {
                ret = init_sign(ctx, a);
            }
            ba_free(a);
            a = NULL;
            if (ret == RET_OK) {
                ret = dstu4145_sign(ctx, b, &a, &d);
            }
            if (ret == RET_OK) {
                ret = init_verify(ctx, x, y);
            }
            if (ret == RET_OK) {
                ret = dstu4145_verify(ctx, c, a, d);
            }
            check(line, strcmp(w[6], "OK") == 0 ? ret == RET_OK : ret == RET_VERIFY_FAILED);
        }
        else {
            check(line, false);
        }
        ba_free(a); ba_free(b); ba_free(c); ba_free(d); ba_free(x); ba_free(y);
        ec_free(ctx);
    }
    fclose(file);

    printf("%d passed, %d failed\n", passed, failed);
    return failed != 0;
}
