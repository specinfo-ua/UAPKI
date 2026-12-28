/*
 * DSTU 7564:2014 at the boundaries that follow from its text: the padding (clause 7) around the
 * block and around the place where the bit "1" and the 96 bits of the length no longer fit, every
 * length of the result and the two sizes of the block (clause 6), a message given in pieces, the
 * mode of the message authentication code (annex V), what has to be refused.  The examples of
 * annexes B and V are here octet for octet; the other values come from dstu7564-ref.py, which is
 * written from the text of the standard and does not use the library.
 *
 *     dstu7564-edge dstu7564-edge.txt
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "uapkic.h"
#include "dstu7564.h"

#define LONG_MESSAGE ((size_t)1 << 20)       /* from here on a message is hashed only once, 1 MiB at a time */

static int passed = 0, failed = 0;

static void check(const char *what, size_t n, size_t length, bool ok)
{
    if (ok) {
        passed++;
    } else {
        failed++;
        printf("FAIL %s: the result of %u octets, the message of %u octets\n", what, (unsigned)n, (unsigned)length);
    }
}

/* the message of the examples of the standard: 00 01 02 ... */
static uint8_t *message(size_t length)
{
    uint8_t *msg = malloc(length + 1);
    size_t i;
    for (i = 0; i < length; i++) {
        msg[i] = (uint8_t)i;
    }
    return msg;
}

/* the key of the examples of annex V: n-1 ... 01 00 */
static ByteArray *mac_key(size_t n)
{
    uint8_t key[64];
    size_t i;
    for (i = 0; i < n; i++) {
        key[i] = (uint8_t)(n - 1 - i);
    }
    return ba_alloc_from_uint8(key, n);
}

static bool update(Dstu7564Ctx *ctx, bool mac, const uint8_t *msg, size_t length)
{
    ByteArray *part = ba_alloc_from_uint8(msg, length);
    int ret = mac ? dstu7564_update_kmac(ctx, part) : dstu7564_update(ctx, part);
    ba_free(part);
    return ret == RET_OK;
}

static bool final(Dstu7564Ctx *ctx, bool mac, const ByteArray *expected)
{
    ByteArray *result = NULL;
    bool ok = (mac ? dstu7564_final_kmac(ctx, &result) : dstu7564_final(ctx, &result)) == RET_OK
        && ba_cmp(result, expected) == 0;
    ba_free(result);
    return ok;
}

/* the message in pieces: sizes[] one after another and again from the first, 0 is an empty piece */
static bool in_pieces(Dstu7564Ctx *ctx, bool mac, const uint8_t *msg, size_t length, const size_t *sizes, size_t count,
        const ByteArray *expected)
{
    size_t at = 0, i = 0;
    bool ok = true;
    while (at < length) {
        size_t piece = sizes[i++ % count];
        if (piece > length - at) {
            piece = length - at;
        }
        ok = ok && update(ctx, mac, msg + at, piece);
        at += piece;
    }
    return final(ctx, mac, expected) && ok;
}

static bool long_message(Dstu7564Ctx *ctx, size_t n, size_t length, const ByteArray *expected)
{
    uint8_t *chunk = message(LONG_MESSAGE);       /* a multiple of 256 octets, so every chunk is the same */
    ByteArray *part = ba_alloc_from_uint8(chunk, LONG_MESSAGE);
    bool ok = dstu7564_init(ctx, n) == RET_OK;
    size_t at;
    for (at = 0; at + LONG_MESSAGE <= length; at += LONG_MESSAGE) {
        ok = ok && dstu7564_update(ctx, part) == RET_OK;
    }
    ok = ok && update(ctx, false, chunk, length - at);
    ba_free(part);
    free(chunk);
    return final(ctx, false, expected) && ok;
}

/* one message and its expected result: in one call, again in the same context, in pieces */
static void run(bool mac, size_t n, const uint8_t *msg, size_t length, const char *hex)
{
    static const size_t one[] = { 1 }, mixed[] = { 1, 7, 0, 64, 3, 128, 61, 200 };
    Dstu7564Ctx *ctx = dstu7564_alloc();
    ByteArray *expected = ba_alloc_from_hex(hex), *key = mac_key(n);
    size_t place;
    bool ok = true;

    check(mac ? "MAC, start" : "hash, start", n, length,
        (mac ? dstu7564_init_kmac(ctx, key, n) : dstu7564_init(ctx, n)) == RET_OK && ba_get_len(expected) == n);
    check(mac ? "MAC, one call" : "hash, one call", n, length,
        (length == 0 || update(ctx, mac, msg, length)) && final(ctx, mac, expected));
    /* nothing is started again from here on: a result ends the message and leaves the context ready for the next one */
    check(mac ? "MAC, the same context again" : "hash, the same context again", n, length,
        update(ctx, mac, msg, length) && final(ctx, mac, expected));
    check(mac ? "MAC, octet by octet" : "hash, octet by octet", n, length, in_pieces(ctx, mac, msg, length, one, 1, expected));
    check(mac ? "MAC, pieces of 1, 7, 0, 64, 3, 128, 61, 200 octets" : "hash, pieces of 1, 7, 0, 64, 3, 128, 61, 200 octets", n, length,
        in_pieces(ctx, mac, msg, length, mixed, sizeof(mixed) / sizeof(mixed[0]), expected));
    for (place = 0; place <= length; place++) {
        ok = update(ctx, mac, msg, place) && update(ctx, mac, msg + place, length - place) && final(ctx, mac, expected) && ok;
    }
    check(mac ? "MAC, two pieces, cut at every place" : "hash, two pieces, cut at every place", n, length, ok);

    ba_free(expected);
    ba_free(key);
    dstu7564_free(ctx);
}

/* the examples of annex B that consist of whole octets: n in bits, N in bits, the hash value */
static const struct { size_t n, nbits; const char *hash; } examples[] = {
    { 256, 512, "08F4EE6F1BE6903B324C4E27990CB24EF69DD58DBE84813EE0A52F6631239875" },
    { 256, 1024, "0A9474E645A7D25E255E9E89FFF42EC7EB31349007059284F0B182E452BDA882" },
    { 256, 2048, "D305A32B963D149DC765F68594505D4077024F836C1BF03806E1624CE176C08F" },
    { 256, 8, "EA7677CA4526555680441C117982EA14059EA6D0D7124D6ECDB3DEEC49E890F4" },      /* the message FF */
    { 256, 760, "1075C8B0CB910F116BDA5FA1F19C29CF8ECC75CAFF7208BA2994B68FC56E8D16" },
    { 256, 0, "CD5101D1CCDF0D1D1F4ADA56E888CD724CA1A0838A3521E7131D4FB78D0F5EB6" },
    { 48, 512, "2F6631239875" },
    { 512, 512, "3813E2109118CDFB5A6D5E72F7208DCCC80A2DFB3AFDFB02F46992B5EDBE536B"
                "3560DD1D7E29C6F53978AF58B444E37BA685C0DD910533BA5D78EFFFC13DE62A" },
    { 512, 1024, "76ED1AC28B1D0143013FFA87213B4090B356441263C13E03FA060A8CADA32B97"
                 "9635657F256B15D5FCA4A174DE029F0B1B4387C878FCC1C00E8705D783FD7FFE" },
    { 512, 2048, "0DD03D7350C409CB3C29C25893A0724F6B133FA8B9EB90A64D1A8FA93B565566"
                 "11EB187D715A956B107E3BFC76482298133A9CE8CBC0BD5E1436A5B197284F7E" },
    { 512, 8, "871B18CF754B72740307A97B449ABEB32B64444CC0D5A4D65830AE5456837A72"         /* the message FF */
              "D8458F12C8F06C98C616ABE11897F86263B5CB77C420FB375374BEC52B6D0292" },
    { 512, 1536, "B189BFE987F682F5F167F0D7FA565330E126B6E592B1C55D44299064EF95B1A5"
                 "7F3C2D0ECF17869D1D199EBBD02E8857FB8ADD67A8C31F56CD82C016CF743121" },
    { 512, 0, "656B2F4CD71462388B64A37043EA55DBE445D452AECD46C3298343314EF04019"
              "BCFA3F04265A9857F91BE91FCE197096187CEDA78C9C1C021C294A0689198538" },
    { 304, 1024, "0A8CADA32B979635657F256B15D5FCA4A174DE029F0B1B4387C878FCC1C00E8705D783FD7FFE" },
    { 384, 760, "D9021692D84E5175735654846BA751E6D0ED0FAC36DFBC0841287DCB0B5584C7"
                "5016C3DECC2A6E47C50B2F3811E351B8" },
};

/* the examples of annex V: the message 00 .. 1E, the key n-1 .. 00 */
static const struct { size_t n; const char *mac; } mac_examples[] = {
    { 32, "B60594D56FA79BA210314C72C2495087CCD0A99FC04ACFE2A39EF669925D98EE" },
    { 48, "BEBFD8D730336F043ABACB41829E79A4D320AEDDD8D14024D5B805DA70C396FA"
          "295C281A38B30AE728A304B3F5AE490E" },
    { 64, "F270043C06A5C37E65D9D791C5FBFB966E5EE709F8F54019C9A55B76CA40B701"
          "00579F269CEC24E347A9D864614CF3ABBF6610742E4DB3BD2ABC000387C49D24" },
};

/* clause 6: n = 8s for s = 1..64, l = 512 up to n = 256 and 1024 above, R takes the last n bits of what l gives */
static void result_lengths(const uint8_t *msg, size_t length)
{
    Dstu7564Ctx *ctx = dstu7564_alloc();
    ByteArray *part = ba_alloc_from_uint8(msg, length), *whole[2] = { NULL, NULL }, *result = NULL;
    size_t n;

    check("the result of 0 octets is refused", 0, 0, dstu7564_init(ctx, 0) != RET_OK);
    check("the result of 65 octets is refused", 65, 0, dstu7564_init(ctx, 65) != RET_OK);
    check("the result of 2^32 octets is refused", 0, 0, dstu7564_init(ctx, (size_t)1 << 32) != RET_OK);
    dstu7564_init(ctx, 32);
    dstu7564_update(ctx, part);
    dstu7564_final(ctx, &whole[0]);
    dstu7564_init(ctx, 64);
    dstu7564_update(ctx, part);
    dstu7564_final(ctx, &whole[1]);
    for (n = 1; n <= 64; n++) {
        const ByteArray *full = whole[n > 32];
        check("the size of the block", n, length, dstu7564_init(ctx, n) == RET_OK
            && dstu7564_get_block_size(ctx) == (n <= 32 ? 64 : 128));
        check("the result is the end of the result of 256 or 512 bits", n, length,
            dstu7564_update(ctx, part) == RET_OK && dstu7564_final(ctx, &result) == RET_OK
            && ba_get_len(result) == n && ba_get_len(full) >= n
            && memcmp(ba_get_buf_const(result), ba_get_buf_const(full) + ba_get_len(full) - n, n) == 0);
        ba_free(result);
        result = NULL;
    }
    ba_free(part);
    ba_free(whole[0]);
    ba_free(whole[1]);
    dstu7564_free(ctx);
}

/* annex V.3: the key and the code are of 256, 384 or 512 bits, the code is as long as the key */
static void mac_refusals(void)
{
    static const size_t lengths[] = { 0, 1, 16, 31, 32, 33, 47, 48, 49, 63, 64, 65, 128 };
    Dstu7564Ctx *ctx = dstu7564_alloc();
    ByteArray *result = NULL;
    uint8_t octets[128] = { 0 };
    size_t k, m;

    for (k = 0; k < sizeof(lengths) / sizeof(lengths[0]); k++) {
        for (m = 0; m < sizeof(lengths) / sizeof(lengths[0]); m++) {
            ByteArray *key = ba_alloc_from_uint8(octets, lengths[k]);
            bool allowed = lengths[k] == lengths[m] && (lengths[k] == 32 || lengths[k] == 48 || lengths[k] == 64);
            int ret = dstu7564_init_kmac(ctx, key, lengths[m]);
            check(allowed ? "MAC: the key is accepted (the second number is its length)"
                          : "MAC: the key is refused (the second number is its length)", lengths[m], lengths[k],
                allowed ? ret == RET_OK : ret != RET_OK);
            ba_free(key);
        }
    }
    dstu7564_free(ctx);

    /* a context that was not started gives nothing */
    ctx = dstu7564_alloc();
    check("no result before the start", 0, 0, !update(ctx, false, octets, 1) && dstu7564_final(ctx, &result) != RET_OK
        && result == NULL);
    ba_free(result);
    dstu7564_free(ctx);
}

int main(int argc, char **argv)
{
    FILE *in;
    char kind[8], hex[136];
    size_t i, n, length;
    uint8_t *msg = message(4096);
    static const uint8_t ff[1] = { 0xFF };

    if (argc < 2 || (in = fopen(argv[1], "r")) == NULL) {
        fprintf(stderr, "usage: dstu7564-edge dstu7564-edge.txt\n");
        return 2;
    }

    for (i = 0; i < sizeof(examples) / sizeof(examples[0]); i++) {
        length = examples[i].nbits / 8;
        run(false, examples[i].n / 8, length == 1 ? ff : msg, length, examples[i].hash);
    }
    for (i = 0; i < sizeof(mac_examples) / sizeof(mac_examples[0]); i++) {
        run(true, mac_examples[i].n, msg, 31, mac_examples[i].mac);
    }

    while (fscanf(in, "%7s %zu %zu %135s", kind, &n, &length, hex) == 4) {
        if (length >= LONG_MESSAGE) {
            Dstu7564Ctx *ctx = dstu7564_alloc();
            ByteArray *expected = ba_alloc_from_hex(hex);
            check("a long message", n, length, long_message(ctx, n, length, expected));
            ba_free(expected);
            dstu7564_free(ctx);
        } else {
            run(strcmp(kind, "kmac") == 0, n, msg, length, hex);
        }
    }

    result_lengths(msg, 0);
    result_lengths(msg, 200);
    mac_refusals();

    printf("%d passed, %d failed\n", passed, failed);
    fclose(in);
    free(msg);
    return failed == 0 ? 0 : 1;
}
