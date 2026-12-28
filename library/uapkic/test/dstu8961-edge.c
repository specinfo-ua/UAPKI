/*
 * DSTU 8961:2019, boundary cases: what follows from the text of the standard where its examples
 * are silent.  The keys and the starting material are the examples of the standard
 * (dstu8961.txt); ciphertexts that pass some checks of 7.3 and 8.6 and fail one, and what the
 * steps of the standard return for them, are prepared by dstu8961-edge-vectors.py from the text
 * (dstu8961-edge.txt).  The clause of every case is in EDGE-CASES-8961-9212.md.
 *
 *     dstu8961-edge dstu8961.txt dstu8961-edge.txt [notes]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "dstu8961.h"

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

/* annex A, the length of R3OS of table 6.1 */
typedef struct {
    int n, t, q, q_bits, lambda;
    size_t r3;
} Set;

static const Set sets[3] = {
    {  881, 159,  7673, 13, 256, 152 },
    { 1201, 192,  9227, 14, 384, 200 },
    { 1471, 255, 12269, 14, 512, 248 }
};

/* table 7.3 */
static size_t enc_len(const Set *s) { return ((size_t)s->q_bits * s->n + 7) / 8; }
static size_t buffer_len(const Set *s) { return (((size_t)s->n - 1) / 2 * 3 + 7) / 8; }
static size_t max_msg(const Set *s) { return buffer_len(s) - s->lambda / 8 - 1; }
static size_t c_len(const Set *s) { return s->lambda == 256 ? 32 : 64; }

/* the example of a mode */
typedef struct {
    ByteArray *seed, *pk, *sk, *m, *b, *e, *kb, *cc, *skey;
} Example;

static Example examples[4];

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
    return a != NULL && b != NULL && ba_get_len(a) == ba_get_len(b) && (ba_get_len(a) == 0 || ba_cmp(a, b) == 0);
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

static bool decrypt_refused(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *sk, const ByteArray *e)
{
    ByteArray *text = NULL;
    bool refused = dstu8961_decrypt(params, mech, sk, e, &text) != RET_OK && text == NULL;
    ba_free(text);
    return refused;
}

static bool decapsulate_refused(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *sk, const ByteArray *cc,
        size_t key_len)
{
    ByteArray *key = NULL;
    bool refused = dstu8961_decapsulate(params, mech, sk, cc, key_len, &key) != RET_OK && key == NULL;
    ba_free(key);
    return refused;
}

static bool round_trip(Dstu8961Params params, const Dstu8961Mech *mech, const Example *x, const ByteArray *msg)
{
    ByteArray *e = NULL, *back = NULL;
    bool ok = dstu8961_encrypt(params, mech, x->pk, msg, NULL, &e) == RET_OK
        && dstu8961_decrypt(params, mech, x->sk, e, &back) == RET_OK && same(back, msg);
    ba_free(e); ba_free(back);
    return ok;
}

/* what needs only the interface of the library */
static void interface_cases(const char *mode, Dstu8961Params params)
{
    const Set *s = &sets[params - 1];
    const Example *x = &examples[params];
    const size_t lb = (size_t)s->lambda / 8, bits = (size_t)s->q_bits * (s->n - 1);
    static const uint8_t other_kem[16] = { 'a', 'n', 'o', 't', 'h', 'e', 'r', ' ', 'm', 'e', 's', 's', 'a', 'g', 'e', 0 };
    Dstu8961Mech other_oid = { { 0, 0, 2 }, NULL, 0 }, other_m = { { 0, 0, 1 }, other_kem, sizeof(other_kem) };
    Dstu8961Mech long_m = { { 0, 0, 1 }, NULL, 0 };
    ByteArray *a = NULL, *b = NULL, *c = NULL, *t = NULL;
    size_t lens[3], i, p;
    int delta;

    /* annex A, tables 6.1, 7.3, 7.1.1 example 1, 8.4 step 2 */
    check(mode, "sizes of annex A and table 7.3", dstu8961_pubkey_size(params) == enc_len(s)
        && dstu8961_ciphertext_size(params) == enc_len(s) && dstu8961_kem_size(params) == c_len(s) + enc_len(s)
        && dstu8961_rnd_size(params) == lb && dstu8961_privkey_size(params) == s->r3 + enc_len(s)
        && dstu8961_seed_size(params) == (s->lambda == 256 ? 32 : 64) + 32);
    check(mode, "maxMsgLenBytes of table 7.3", dstu8961_max_msg_size(params) == max_msg(s));

    /* 7.2 step 2: every length up to maxMsgLenBytes is taken, one octet more is not */
    lens[0] = 0; lens[1] = 1; lens[2] = max_msg(s) - 1;
    for (i = 0; i < 3; i++) {
        a = filled(lens[i], 0x00); b = filled(lens[i], 0xFF);
        check(mode, "message of zeros", round_trip(params, NULL, x, a));
        check(mode, "message of ones", round_trip(params, NULL, x, b));
        ba_free(a); ba_free(b);
    }
    a = filled(max_msg(s), 0x5A); b = filled(max_msg(s) + 1, 0x5A);
    check(mode, "message of maxMsgLenBytes octets is encrypted", dstu8961_encrypt(params, NULL, x->pk, a, NULL, &c) == RET_OK);
    ba_free(c); c = NULL;
    check(mode, "message of maxMsgLenBytes + 1 octets", dstu8961_encrypt(params, NULL, x->pk, b, NULL, &c) != RET_OK && c == NULL);
    ba_free(a); ba_free(b); ba_free(c); c = NULL;

    /* 7.2: with the same b the same E; b is lambda / 8 octets; h is EncMsgLenBytes octets */
    check(mode, "the same b gives the same E", dstu8961_encrypt(params, NULL, x->pk, x->m, x->b, &a) == RET_OK
        && dstu8961_encrypt(params, NULL, x->pk, x->m, x->b, &b) == RET_OK && same(a, b) && same(a, x->e));
    ba_free(a); ba_free(b); a = NULL;
    for (delta = -1; delta <= 1; delta += 2) {
        b = resized(x->b, delta);
        check(mode, "b of another length", dstu8961_encrypt(params, NULL, x->pk, x->m, b, &a) != RET_OK && a == NULL);
        ba_free(b);
        b = resized(x->pk, delta);
        check(mode, "public key of another length", dstu8961_encrypt(params, NULL, b, x->m, NULL, &a) != RET_OK && a == NULL);
        check(mode, "public key of another length, encapsulation",
            dstu8961_encapsulate(params, NULL, b, NULL, lb, &a, &c) != RET_OK && a == NULL && c == NULL);
        ba_free(b);

        /* 7.3: E is EncMsgLenBytes octets; 8.6 step 3: Cc is offset + EncMsgLenBytes octets */
        b = resized(x->e, delta);
        check(mode, "E of another length", decrypt_refused(params, NULL, x->sk, b));
        ba_free(b);
        b = resized(x->cc, delta);
        check(mode, "Cc of another length", decapsulate_refused(params, NULL, x->sk, b, lb));
        ba_free(b);
        b = resized(x->sk, delta);
        check(mode, "private key of another length", decrypt_refused(params, NULL, b, x->e));
        ba_free(b);
        b = resized(x->seed, delta);
        check(mode, "generator key and vector of another length",
            dstu8961_keypair_from_seed(params, b, &a, &c) != RET_OK && a == NULL && c == NULL);
        ba_free(b);
    }

    /*
     * 7.3 steps 6 - 27: one bit of E changed.  Every 97th bit of all the coefficients but the
     * last one, which in modes 1 and 2 is outside the buffer M (see dstu8961-edge.txt).
     */
    for (p = 0; p < bits; p += 97) {
        raw(x->e)[p / 8] ^= (uint8_t)(0x80 >> (p % 8));
        check(mode, "one bit of E changed", decrypt_refused(params, NULL, x->sk, x->e));
        raw(x->e)[p / 8] ^= (uint8_t)(0x80 >> (p % 8));
    }

    /* 8.6 step 45: one bit of C changed; steps 11 - 35: one bit of c changed */
    for (p = 0; p < 8 * c_len(s); p += 13) {
        raw(x->cc)[p / 8] ^= (uint8_t)(0x80 >> (p % 8));
        check(mode, "one bit of C changed", decapsulate_refused(params, NULL, x->sk, x->cc, lb));
        raw(x->cc)[p / 8] ^= (uint8_t)(0x80 >> (p % 8));
    }
    for (p = 0; p < bits; p += 211) {
        raw(x->cc)[c_len(s) + p / 8] ^= (uint8_t)(0x80 >> (p % 8));
        check(mode, "one bit of c changed", decapsulate_refused(params, NULL, x->sk, x->cc, lb));
        raw(x->cc)[c_len(s) + p / 8] ^= (uint8_t)(0x80 >> (p % 8));
    }

    /* 8.4 step 6, 8.6 step 4: K_bytes <= lambda / 8; SKey is the first K_bytes octets (steps 30, 35, 46) */
    check(mode, "SKey of lambda / 8 octets", dstu8961_encapsulate(params, NULL, x->pk, x->kb, lb, &a, &b) == RET_OK
        && same(a, x->cc) && ba_get_len(b) == lb && memcmp(raw(b), ba_get_buf_const(x->skey), ba_get_len(x->skey)) == 0);
    lens[0] = 1; lens[1] = 16; lens[2] = lb;
    for (i = 0; i < 3; i++) {
        check(mode, "SKey of K_bytes octets, encapsulation", dstu8961_encapsulate(params, NULL, x->pk, x->kb, lens[i], &c, &t) == RET_OK
            && same(c, x->cc) && ba_get_len(t) == lens[i] && b != NULL && memcmp(raw(t), raw(b), lens[i]) == 0);
        ba_free(c); ba_free(t); c = NULL; t = NULL;
        check(mode, "SKey of K_bytes octets, decapsulation", dstu8961_decapsulate(params, NULL, x->sk, x->cc, lens[i], &t) == RET_OK
            && ba_get_len(t) == lens[i] && b != NULL && memcmp(raw(t), raw(b), lens[i]) == 0);
        ba_free(t); t = NULL;
    }
    ba_free(a); ba_free(b); a = NULL; b = NULL;
    check(mode, "K_bytes above lambda / 8, encapsulation",
        dstu8961_encapsulate(params, NULL, x->pk, x->kb, lb + 1, &a, &b) != RET_OK && a == NULL && b == NULL);
    check(mode, "K_bytes above lambda / 8, decapsulation", decapsulate_refused(params, NULL, x->sk, x->cc, lb + 1));

    /* table 7.4: OID and m_kem are parameters of the mechanism; they enter sData (7.2 step 10, 8.4 step 12) */
    check(mode, "another OID", dstu8961_encrypt(params, &other_oid, x->pk, x->m, x->b, &a) == RET_OK && !same(a, x->e)
        && dstu8961_decrypt(params, &other_oid, x->sk, a, &b) == RET_OK && same(b, x->m));
    check(mode, "E of another OID", a != NULL && decrypt_refused(params, NULL, x->sk, a));
    ba_free(a); ba_free(b); a = NULL; b = NULL;
    check(mode, "another m_kem", dstu8961_encapsulate(params, &other_m, x->pk, x->kb, lb, &a, &b) == RET_OK
        && dstu8961_decapsulate(params, &other_m, x->sk, a, lb, &c) == RET_OK && same(b, c));
    check(mode, "Cc of another m_kem (8.6 step 23)", a != NULL && decapsulate_refused(params, NULL, x->sk, a, lb));
    check(mode, "Cc of the test m_kem with another m_kem", decapsulate_refused(params, &other_m, x->sk, x->cc, lb));
    ba_free(a); ba_free(b); ba_free(c); a = NULL; b = NULL; c = NULL;

    /* table 7.4: m_kemBytes <= maxMsgLenBytes */
    t = filled(max_msg(s) + 1, 0x33);
    long_m.m_kem = raw(t);
    long_m.m_kem_len = max_msg(s) + 1;
    check(mode, "m_kem of maxMsgLenBytes + 1 octets",
        dstu8961_encapsulate(params, &long_m, x->pk, x->kb, lb, &a, &b) != RET_OK && a == NULL && b == NULL);
    long_m.m_kem_len = max_msg(s) - 1;
    check(mode, "m_kem of maxMsgLenBytes - 1 octets", dstu8961_encapsulate(params, &long_m, x->pk, x->kb, lb, &a, &b) == RET_OK
        && dstu8961_decapsulate(params, &long_m, x->sk, a, lb, &c) == RET_OK && same(b, c));
    ba_free(a); ba_free(b); ba_free(c); ba_free(t); a = NULL; b = NULL; c = NULL;

    /* 7.3 step 3, 8.6 step 8: another private key */
    t = resized(x->seed, 0);
    raw(t)[0] ^= 1;
    check(mode, "keys of another seed", dstu8961_keypair_from_seed(params, t, &a, &b) == RET_OK && !same(b, x->pk));
    check(mode, "E with another private key", a != NULL && decrypt_refused(params, NULL, a, x->e));
    check(mode, "Cc with another private key", a != NULL && decapsulate_refused(params, NULL, a, x->cc, lb));
    ba_free(a); ba_free(b); ba_free(t); a = NULL; b = NULL;

    /*
     * 7.1.2.1: F has exactly 2t coefficients that are not zero.  One of them is made zero
     * (6.3.1: the bit of the coefficient in bs1), then one bit of h inside the key is changed.
     */
    t = resized(x->sk, 0);
    for (p = 8 * (s->r3 - ((size_t)s->n + 15) / 16 * 2); (raw(t)[p / 8] & (0x80 >> (p % 8))) == 0; p++);
    raw(t)[p / 8] ^= (uint8_t)(0x80 >> (p % 8));
    check(mode, "F of 2t - 1 coefficients", decrypt_refused(params, NULL, t, x->e));
    raw(t)[p / 8] ^= (uint8_t)(0x80 >> (p % 8));
    raw(t)[s->r3 + enc_len(s) / 2] ^= 1;
    check(mode, "private key with another h (7.3 step 25)", decrypt_refused(params, NULL, t, x->e));
    ba_free(t);

    /* E and Cc of this mode in the other modes */
    for (i = 1; i <= 3; i++) {
        if ((Dstu8961Params)i != params) {
            check(mode, "E in another mode", decrypt_refused((Dstu8961Params)i, NULL, examples[i].sk, x->e));
            check(mode, "Cc in another mode", decapsulate_refused((Dstu8961Params)i, NULL, examples[i].sk, x->cc, 32));
        }
    }
}

/* a line of dstu8961-edge.txt */
static void vector_case(char *line)
{
    char *cursor = line;
    const char *kind = strsep(&cursor, " "), *mode = strsep(&cursor, " "), *name = strsep(&cursor, " ");
    Dstu8961Params params = (Dstu8961Params)atoi(mode);
    const Set *s = &sets[params - 1];
    const Example *x = &examples[params];
    ByteArray *in = NULL, *want = NULL, *got = NULL, *got2 = NULL, *pk = NULL, *m = NULL, *b = NULL;
    const char *expected;
    int ret;

    if (kind[0] == 'D' || kind[0] == 'K') {
        expected = strsep(&cursor, " ");
        in = from_hex(strsep(&cursor, " \n"));
        ret = (kind[0] == 'D') ? dstu8961_decrypt(params, NULL, x->sk, in, &got)
            : dstu8961_decapsulate(params, NULL, x->sk, in, (size_t)s->lambda / 8, &got);
        if (strncmp(expected, "OK:", 3) == 0) {
            want = from_hex(expected + 3);
            check(mode, name, ret == RET_OK && same(got, want));
        } else if (strncmp(expected, "ANY:", 4) == 0) {
            want = from_hex(expected + 4);
            check(mode, name, (ret != RET_OK && got == NULL) || (ret == RET_OK && same(got, want)));
            if (notes) {
                printf("     mode %s: %s: %s\n", mode, name, ret == RET_OK ? "accepted" : "refused");
            }
        } else {
            check(mode, name, ret != RET_OK && got == NULL);
        }
    } else if (kind[0] == 'E') {
        pk = from_hex(strsep(&cursor, " "));
        m = from_hex(strsep(&cursor, " "));
        b = from_hex(strsep(&cursor, " "));
        expected = strsep(&cursor, " \n");
        ret = dstu8961_encrypt(params, NULL, pk, m, b, &got);
        if (strcmp(expected, "RETRY") == 0) {
            check(mode, name, ret != RET_OK && got == NULL);
        } else if (strcmp(expected, "BAD-KEY") == 0) {
            check(mode, name, ret == RET_INVALID_PUBLIC_KEY && got == NULL);
            check(mode, name, dstu8961_encapsulate(params, NULL, pk, b, (size_t)s->lambda / 8, &got, &got2) == RET_INVALID_PUBLIC_KEY
                && got == NULL && got2 == NULL);
        } else {
            want = from_hex(expected);
            check(mode, name, ret == RET_OK && same(got, want));
        }
    } else {
        b = from_hex(strsep(&cursor, " "));
        expected = strsep(&cursor, " ");
        ret = dstu8961_encapsulate(params, NULL, x->pk, b, (size_t)s->lambda / 8, &got, &got2);
        if (strcmp(expected, "RETRY") == 0) {
            check(mode, name, ret != RET_OK && got == NULL && got2 == NULL);
        } else {
            want = from_hex(expected);
            in = from_hex(strsep(&cursor, " \n"));
            check(mode, name, ret == RET_OK && same(got, want) && same(got2, in));
        }
    }
    ba_free(in); ba_free(want); ba_free(got); ba_free(got2); ba_free(pk); ba_free(m); ba_free(b);
}

int main(int argc, char **argv)
{
    FILE *in, *edge;
    char *line = NULL;
    size_t capacity = 0;
    int i;

    if (argc < 3 || (in = fopen(argv[1], "r")) == NULL || (edge = fopen(argv[2], "r")) == NULL) {
        fprintf(stderr, "usage: dstu8961-edge dstu8961.txt dstu8961-edge.txt [notes]\n");
        return 2;
    }
    notes = argc > 3;

    while (getline(&line, &capacity, in) > 0) {
        char *cursor = line;
        Example *x = &examples[atoi(strsep(&cursor, " "))];
        x->seed = from_hex(strsep(&cursor, " ")); x->pk = from_hex(strsep(&cursor, " "));
        x->sk = from_hex(strsep(&cursor, " ")); x->m = from_hex(strsep(&cursor, " "));
        x->b = from_hex(strsep(&cursor, " ")); x->e = from_hex(strsep(&cursor, " "));
        x->kb = from_hex(strsep(&cursor, " ")); x->cc = from_hex(strsep(&cursor, " "));
        x->skey = from_hex(strsep(&cursor, " \n"));
    }
    for (i = 1; i <= 3; i++) {
        char mode[2] = { (char)('0' + i), 0 };
        interface_cases(mode, (Dstu8961Params)i);
    }
    while (getline(&line, &capacity, edge) > 0) {
        vector_case(line);
    }

    printf("%d passed, %d failed\n", passed, failed);
    for (i = 1; i <= 3; i++) {
        Example *x = &examples[i];
        ba_free(x->seed); ba_free(x->pk); ba_free(x->sk); ba_free(x->m); ba_free(x->b); ba_free(x->e);
        ba_free(x->kb); ba_free(x->cc); ba_free(x->skey);
    }
    fclose(in);
    fclose(edge);
    free(line);
    return failed == 0 ? 0 : 1;
}
