/*
 * DSTU 9212:2023, boundary cases: what follows from the text of the standard where its examples
 * are silent.  The keys and the starting material are the examples of the standard
 * (dstu9212.txt); changed and specially made signatures, and what ds_verify of 8.1 returns for
 * them step by step, are prepared by dstu9212-edge-vectors.py from the text (dstu9212-edge.txt).
 * The clause of every case is in EDGE-CASES-8961-9212.md.
 *
 *     dstu9212-edge dstu9212.txt dstu9212-edge.txt [notes]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "dstu9212.h"

static int passed = 0, failed = 0;
static bool notes = false;

static void check(const char *mode, const char *what, bool ok)
{
    if (ok) {
        passed++;
    } else {
        failed++;
        printf("FAIL mode %s: %s\n", mode, what);
    }
}

/* annex A; SEED_OCTETS, HASH_OCTETS and LOG2_2NJU of table 6.2 */
typedef struct {
    size_t n, k, l, d, omega, seed, hash, eta_bits;
} Set;

static const Set sets[4] = {
    { 256, 5, 4, 14,  96, 32,  32, 4 },
    { 256, 9, 8, 14, 184, 32,  64, 3 },
    { 512, 7, 5, 13, 286, 48,  96, 4 },
    { 512, 9, 8, 13, 368, 64, 128, 3 }
};

/* table 6.2, with LOG2_Q = 23 and LOG2_Z = 20; the hints take omega + k octets, omega + 4k for n = 512 (7.2.6.3) */
static size_t octets(size_t bits) { return (bits + 7) / 8; }
static size_t pk_len(const Set *s) { return s->seed + octets(s->k * s->n * (23 - s->d)); }
static size_t sk_len(const Set *s) { return 2 * s->seed + s->hash + octets(s->n * ((s->l + s->k) * s->eta_bits + s->k * s->d)); }
static size_t ds_len(const Set *s) { return s->seed + octets(20 * s->n * s->l) + s->omega + s->k * (s->n == 256 ? 1 : 4); }

/* the example of a mode */
typedef struct {
    ByteArray *seed, *pk, *sk, *ds;
} Example;

static Example examples[5];
static const uint8_t message[4] = { 0x61, 0x61, 0x61, 0x00 };

static ByteArray *from_hex(const char *hex)
{
    return (hex == NULL || hex[0] == '-' || hex[0] == '\0') ? ba_alloc() : ba_alloc_from_hex(hex);
}

static uint8_t *raw(ByteArray *ba)
{
    return (uint8_t *)ba_get_buf_const(ba);
}

static bool same(const ByteArray *a, const ByteArray *b)
{
    return a != NULL && b != NULL && ba_get_len(a) == ba_get_len(b) && ba_cmp(a, b) == 0;
}

static ByteArray *filled(size_t len, uint8_t value)
{
    ByteArray *ba = (len > 0) ? ba_alloc_by_len(len) : ba_alloc();
    if (len > 0) {
        ba_set(ba, value);
    }
    return ba;
}

/* a copy one octet longer (the octet is zero) or shorter */
static ByteArray *resized(const ByteArray *ba, int delta)
{
    size_t len = ba_get_len(ba) + (size_t)delta;
    ByteArray *out = filled(len, 0);
    memcpy(raw(out), ba_get_buf_const(ba), delta < 0 ? len : ba_get_len(ba));
    return out;
}

/* the signature of the variant 0 (7.1) is made and verified */
static bool signs(Dstu9212Params params, const ByteArray *sk, const ByteArray *pk, const ByteArray *msg, ByteArray **ds)
{
    ByteArray *none = ba_alloc();
    bool ok = dstu9212_sign(params, sk, msg, none, ds) == RET_OK && dstu9212_verify(params, pk, msg, *ds) == RET_OK;
    ba_free(none);
    return ok;
}

/* what needs only the interface of the library */
static void interface_cases(const char *mode, Dstu9212Params params)
{
    const Set *s = &sets[params - 1];
    const Example *x = &examples[params];
    ByteArray *msg = ba_alloc_from_uint8(message, sizeof(message)), *none = ba_alloc();
    ByteArray *a = NULL, *b = NULL, *c = NULL, *t = NULL, *sk2 = NULL, *pk2 = NULL;
    size_t i, p;
    int delta;

    /* table 6.2 with the values of annex A */
    check(mode, "sizes of table 6.2", dstu9212_pubkey_size(params) == pk_len(s) && dstu9212_privkey_size(params) == sk_len(s)
        && dstu9212_signature_size(params) == ds_len(s) && dstu9212_seed_size(params) == 3 * s->seed
        && dstu9212_rnd_size(params) == s->seed && dstu9212_mu_size(params) == s->hash
        && ba_get_len(x->pk) == pk_len(s) && ba_get_len(x->sk) == sk_len(s) && ba_get_len(x->ds) == ds_len(s));

    /* 6.2.3: rho, rho1, key are any strings of SEED_OCTETS octets */
    for (i = 0; i < 2; i++) {
        t = filled(3 * s->seed, i == 0 ? 0x00 : 0xFF);
        check(mode, i == 0 ? "keys of zeros" : "keys of ones", dstu9212_keypair_from_seed(params, t, &a, &b) == RET_OK
            && signs(params, a, b, msg, &c) && dstu9212_verify(params, x->pk, msg, c) == RET_VERIFY_FAILED);
        ba_free(t); ba_free(a); ba_free(b); ba_free(c); a = NULL; b = NULL; c = NULL;
    }
    for (delta = -1; delta <= 1; delta += 2) {
        t = resized(x->seed, delta);
        check(mode, "rho, rho1, key of another length", dstu9212_keypair_from_seed(params, t, &a, &b) != RET_OK && a == NULL && b == NULL);
        ba_free(t);

        /* 6.2.9, 6.2.11, 7.2.6.2: pk, sk, ds are PK_OCTETS, SK_OCTETS, DS_OCTETS octets */
        t = resized(x->ds, delta);
        check(mode, "ds of another length", dstu9212_verify(params, x->pk, msg, t) != RET_OK);
        ba_free(t);
        t = resized(x->pk, delta);
        check(mode, "pk of another length", dstu9212_verify(params, t, msg, x->ds) != RET_OK);
        ba_free(t);
        t = resized(x->sk, delta);
        check(mode, "sk of another length", dstu9212_sign(params, t, msg, none, &a) != RET_OK && a == NULL);
        ba_free(t);

        /* 7.1 step 5: the random component is SEED_OCTETS octets */
        t = filled(s->seed + (size_t)delta, 0x77);
        check(mode, "random component of another length", dstu9212_sign(params, x->sk, msg, t, &a) != RET_OK && a == NULL);
        ba_free(t);
    }

    /* 7.1 step 3: mu = hash(tr || m) for m of any length, the empty one too */
    t = filled(1, 0x00);
    check(mode, "empty message", signs(params, x->sk, x->pk, none, &a));
    check(mode, "message of one zero octet", signs(params, x->sk, x->pk, t, &b) && !same(a, b));
    check(mode, "ds of the empty message for another message", a != NULL && dstu9212_verify(params, x->pk, t, a) == RET_VERIFY_FAILED
        && dstu9212_verify(params, x->pk, msg, a) == RET_VERIFY_FAILED);
    check(mode, "ds of a message for the empty message", dstu9212_verify(params, x->pk, none, x->ds) == RET_VERIFY_FAILED);
    ba_free(t); ba_free(a); ba_free(b); a = NULL; b = NULL;
    t = filled(100000, 0xA5);
    check(mode, "message of 100000 octets", signs(params, x->sk, x->pk, t, &a));
    raw(t)[99999] ^= 1;
    check(mode, "the last octet of the message changed", a != NULL && dstu9212_verify(params, x->pk, t, a) == RET_VERIFY_FAILED);
    ba_free(t); ba_free(a); a = NULL;
    t = resized(msg, 1);
    check(mode, "message with one more octet", dstu9212_verify(params, x->pk, t, x->ds) == RET_VERIFY_FAILED);
    ba_free(t);

    /* 7: variant 0 gives the same ds for the same message, another variant does not; 7.1 steps 5, 6 */
    t = filled(s->seed, 0x77);
    check(mode, "variant 0 twice", dstu9212_sign(params, x->sk, msg, none, &a) == RET_OK && same(a, x->ds));
    check(mode, "random component of the library twice", dstu9212_sign(params, x->sk, msg, NULL, &b) == RET_OK
        && dstu9212_sign(params, x->sk, msg, NULL, &c) == RET_OK && !same(b, c) && !same(b, a)
        && dstu9212_verify(params, x->pk, msg, b) == RET_OK && dstu9212_verify(params, x->pk, msg, c) == RET_OK);
    ba_free(a); ba_free(b); ba_free(c); a = NULL; b = NULL; c = NULL;
    check(mode, "given random component twice", dstu9212_sign(params, x->sk, msg, t, &a) == RET_OK
        && dstu9212_sign(params, x->sk, msg, t, &b) == RET_OK && same(a, b) && !same(a, x->ds)
        && dstu9212_verify(params, x->pk, msg, a) == RET_OK);
    ba_free(t); ba_free(a); ba_free(b); a = NULL; b = NULL;

    /* 8.1 steps 1 - 13: one bit of seed or z changed, every 257th bit */
    for (p = 0; p < 8 * (s->seed + octets(20 * s->n * s->l)); p += 257) {
        raw(x->ds)[p / 8] ^= (uint8_t)(1 << (p % 8));
        check(mode, "one bit of seed or z changed", dstu9212_verify(params, x->pk, msg, x->ds) == RET_VERIFY_FAILED);
        raw(x->ds)[p / 8] ^= (uint8_t)(1 << (p % 8));
    }

    /* 8.1 steps 1, 4, 6, 7: one bit of rho or of t1 changed */
    for (p = 0; p < 8 * pk_len(s); p += 8 * pk_len(s) / 7 + 1) {
        raw(x->pk)[p / 8] ^= (uint8_t)(1 << (p % 8));
        check(mode, "one bit of pk changed", dstu9212_verify(params, x->pk, msg, x->ds) == RET_VERIFY_FAILED);
        raw(x->pk)[p / 8] ^= (uint8_t)(1 << (p % 8));
    }

    /* 8.1 steps 4, 5: mu is made of the hash of the public key */
    t = resized(x->seed, 0);
    raw(t)[s->seed] ^= 1;                                   /* another rho1: the same matrix, other s1, s2 */
    check(mode, "keys of another rho1", dstu9212_keypair_from_seed(params, t, &sk2, &pk2) == RET_OK && !same(pk2, x->pk));
    check(mode, "ds with another public key", pk2 != NULL && dstu9212_verify(params, pk2, msg, x->ds) == RET_VERIFY_FAILED);
    check(mode, "ds of another private key", sk2 != NULL && dstu9212_sign(params, sk2, msg, none, &a) == RET_OK
        && dstu9212_verify(params, x->pk, msg, a) == RET_VERIFY_FAILED && dstu9212_verify(params, pk2, msg, a) == RET_OK);
    check(mode, "mu of the public key", dstu9212_compute_mu(params, x->pk, msg, &b) == RET_OK
        && dstu9212_verify_mu(params, x->pk, b, x->ds) == RET_OK);
    check(mode, "mu of another public key", pk2 != NULL && dstu9212_compute_mu(params, pk2, msg, &c) == RET_OK && !same(b, c)
        && dstu9212_verify_mu(params, x->pk, c, x->ds) == RET_VERIFY_FAILED);
    ba_free(a); a = NULL;
    check(mode, "ds of mu of another public key", c != NULL && dstu9212_sign_mu(params, x->sk, c, none, &a) == RET_OK
        && dstu9212_verify(params, x->pk, msg, a) == RET_VERIFY_FAILED);
    ba_free(t); ba_free(a); ba_free(c); a = NULL; c = NULL;
    t = resized(b, -1);
    check(mode, "mu of another length", dstu9212_verify_mu(params, x->pk, t, x->ds) != RET_OK
        && dstu9212_sign_mu(params, x->sk, t, none, &a) != RET_OK && a == NULL);
    ba_free(t); ba_free(b); ba_free(sk2); ba_free(pk2); b = NULL;

    /*
     * 6.2.2: tr is the hash of pk, the coefficients of s1 are in [-eta, eta].  A key with
     * another tr, or with the first coefficient of s1 written as the largest number of
     * LOG2_2NJU bits (below -eta), must not give a signature of this public key.
     */
    t = resized(x->sk, 0);
    raw(t)[2 * s->seed] ^= 1;
    check(mode, "sk with another tr", dstu9212_sign(params, t, msg, none, &a) != RET_OK
        || dstu9212_verify(params, x->pk, msg, a) == RET_VERIFY_FAILED);
    ba_free(a); a = NULL;
    raw(t)[2 * s->seed] ^= 1;
    raw(t)[2 * s->seed + s->hash] |= (uint8_t)((1 << s->eta_bits) - 1);
    check(mode, "sk with a coefficient of s1 below -eta", dstu9212_sign(params, t, msg, none, &a) != RET_OK
        || dstu9212_verify(params, x->pk, msg, a) == RET_VERIFY_FAILED);
    ba_free(t); ba_free(a); a = NULL;

    /* pk and ds of this mode in the other modes */
    for (i = 1; i <= 4; i++) {
        if ((Dstu9212Params)i != params) {
            check(mode, "ds in another mode", dstu9212_verify((Dstu9212Params)i, examples[i].pk, msg, x->ds) != RET_OK);
            check(mode, "pk in another mode", dstu9212_verify((Dstu9212Params)i, x->pk, msg, examples[i].ds) != RET_OK);
        }
    }
    ba_free(msg); ba_free(none);
}

/* a line of dstu9212-edge.txt */
static void vector_case(char *line)
{
    char *cursor = line;
    const char *mode = strsep(&cursor, " "), *name = strsep(&cursor, " "), *expected = strsep(&cursor, " ");
    Dstu9212Params params = (Dstu9212Params)atoi(mode);
    ByteArray *msg = from_hex(strsep(&cursor, " ")), *ds = from_hex(strsep(&cursor, " \n"));
    int ret = dstu9212_verify(params, examples[params].pk, msg, ds);

    if (strcmp(expected, "OK") == 0) {
        check(mode, name, ret == RET_OK);
    } else if (strcmp(expected, "ANY") == 0) {
        check(mode, name, ret == RET_OK || ret == RET_VERIFY_FAILED);
        if (notes) {
            printf("     mode %s: %s: %s\n", mode, name, ret == RET_OK ? "accepted" : "refused");
        }
    } else {
        check(mode, name, ret == RET_VERIFY_FAILED);
    }
    ba_free(msg); ba_free(ds);
}

int main(int argc, char **argv)
{
    FILE *in, *edge;
    char *line = NULL;
    size_t capacity = 0;
    int i;

    if (argc < 3 || (in = fopen(argv[1], "r")) == NULL || (edge = fopen(argv[2], "r")) == NULL) {
        fprintf(stderr, "usage: dstu9212-edge dstu9212.txt dstu9212-edge.txt [notes]\n");
        return 2;
    }
    notes = argc > 3;

    while (getline(&line, &capacity, in) > 0) {
        char *cursor = line;
        Example *x = &examples[atoi(strsep(&cursor, " "))];
        x->seed = from_hex(strsep(&cursor, " ")); x->pk = from_hex(strsep(&cursor, " "));
        x->sk = from_hex(strsep(&cursor, " ")); x->ds = from_hex(strsep(&cursor, " \n"));
    }
    for (i = 1; i <= 4; i++) {
        char mode[2] = { (char)('0' + i), 0 };
        interface_cases(mode, (Dstu9212Params)i);
    }
    while (getline(&line, &capacity, edge) > 0) {
        vector_case(line);
    }

    printf("%d passed, %d failed\n", passed, failed);
    for (i = 1; i <= 4; i++) {
        Example *x = &examples[i];
        ba_free(x->seed); ba_free(x->pk); ba_free(x->sk); ba_free(x->ds);
    }
    fclose(in);
    fclose(edge);
    free(line);
    return failed == 0 ? 0 : 1;
}
