/*
 * The functions take data, keys and vectors as const and must not write there, even the same octets: the data may be a
 * file mapped for reading, or be used by another thread.  Here every input is on pages closed for writing, its end is the
 * end of a page and the next page is closed altogether, so a write, or a read past the end, stops the program.
 *
 *     readonly-input
 */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "uapkic.h"
#include "byte-array-internal.h"

static int checks = 0, failed = 0;

static void check(const char *what, size_t len, bool ok)
{
    checks++;
    if (!ok) {
        failed++;
        printf("FAIL %s, %u octets\n", what, (unsigned)len);
    }
}

/* len octets up to the end of a page */
static ByteArray input(size_t len, uint8_t seed)
{
    const size_t page = (size_t)sysconf(_SC_PAGESIZE), size = (len + page - 1) / page * page + page;
    uint8_t *p = mmap(NULL, size + page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    ByteArray ba = { p + size - len, len };
    size_t i;
    for (i = 0; i < len; i++) {
        ba.buf[i] = (uint8_t)(seed + 7 * i);
    }
    mprotect(p, size, PROT_READ);
    mprotect(p + size, page, PROT_NONE);
    return ba;
}

static void hashes(void)
{
    static const size_t lengths[] = { 1, 63, 64, 65, 127, 128, 129, 200, 1000, 5000 };
    const ByteArray key = input(200, 1);
    int alg;
    size_t i;

    for (alg = HASH_ALG_UNDEFINED + 1; alg < 64; alg++) {
        for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
            const ByteArray data = input(lengths[i], (uint8_t)alg);
            ByteArray *out = NULL;
            HmacCtx *hmac;
            if (hash((HashAlg)alg, &data, &out) != RET_OK) {
                break;
            }
            ba_free(out);
            out = NULL;
            hmac = hmac_alloc((HashAlg)alg);
            if (hmac != NULL) {
                check("HMAC", data.len, hmac_init(hmac, &key) == RET_OK && hmac_update(hmac, &data) == RET_OK && hmac_final(hmac, &out) == RET_OK);
                ba_free(out);
                hmac_free(hmac);
            }
            check("hash", data.len, true);
        }
    }
}

typedef int (*Crypt)(void *ctx, const ByteArray *in, ByteArray **out);

static void both(const char *name, void *ctx, int inited, Crypt crypt, const ByteArray *data)
{
    ByteArray *out = NULL;
    check(name, data->len, inited == RET_OK && crypt(ctx, data, &out) == RET_OK);
    ba_free(out);
}

static void ciphers(void)
{
    const ByteArray data = input(4096, 3), key16 = input(16, 4), key24 = input(24, 5), key32 = input(32, 6), key64 = input(64, 7);
    const ByteArray iv8 = input(8, 8), iv16 = input(16, 9), iv32 = input(32, 10), iv64 = input(64, 11), aad = input(100, 12);
    const ByteArray *keys[] = { &key16, &key32, &key64 }, *ivs[] = { &iv16, &iv32, &iv64 };
    AesCtx *aes = aes_alloc();
    DesCtx *des = des_alloc();
    Gost28147Ctx *gost = gost28147_alloc(GOST28147_SBOX_ID_1);
    Dstu7624Ctx *kalyna = dstu7624_alloc(DSTU7624_SBOX_1);
    ByteArray *out = NULL, *mac = NULL;
    size_t k, b;

#define BOTH(name, ctx, init, enc, dec) \
    both(name, ctx, init, (Crypt)enc, &data); \
    both(name ", decryption", ctx, init, (Crypt)dec, &data)

    for (k = 0; k < 2; k++) {
        BOTH("AES-ECB", aes, aes_init_ecb(aes, keys[k]), aes_encrypt, aes_decrypt);
        BOTH("AES-CBC", aes, aes_init_cbc(aes, keys[k], &iv16), aes_encrypt, aes_decrypt);
        BOTH("AES-CFB", aes, aes_init_cfb(aes, keys[k], &iv16), aes_encrypt, aes_decrypt);
        BOTH("AES-OFB", aes, aes_init_ofb(aes, keys[k], &iv16), aes_encrypt, aes_decrypt);
        BOTH("AES-CTR", aes, aes_init_ctr(aes, keys[k], &iv16), aes_encrypt, aes_decrypt);
        both("AES-KW", aes, aes_init_wrap(aes, keys[k], NULL), (Crypt)aes_encrypt, &data);
        check("AES-CMAC", data.len, aes_init_cmac(aes, keys[k], 16) == RET_OK && aes_update_mac(aes, &data) == RET_OK && aes_final_mac(aes, &out) == RET_OK);
        ba_free(out);
        out = NULL;
        check("AES-GCM", data.len, aes_init_gcm(aes, keys[k], &iv16, 16) == RET_OK && aes_encrypt_mac(aes, &aad, &data, &mac, &out) == RET_OK);
        ba_free(out);
        ba_free(mac);
        out = mac = NULL;
    }
    BOTH("TDES-ECB", des, des_init_ecb(des, &key24), des3_encrypt, des3_decrypt);
    BOTH("TDES-CBC", des, des_init_cbc(des, &key24, &iv8), des3_encrypt, des3_decrypt);
    BOTH("TDES-CFB", des, des_init_cfb(des, &key24, &iv8), des3_encrypt, des3_decrypt);
    BOTH("TDES-OFB", des, des_init_ofb(des, &key24, &iv8), des3_encrypt, des3_decrypt);
    BOTH("TDES-CTR", des, des_init_ctr(des, &key24, &iv8), des3_encrypt, des3_decrypt);
    BOTH("GOST 28147 ECB", gost, gost28147_init_ecb(gost, &key32), gost28147_encrypt, gost28147_decrypt);
    BOTH("GOST 28147 CTR", gost, gost28147_init_ctr(gost, &key32, &iv8), gost28147_encrypt, gost28147_decrypt);
    BOTH("GOST 28147 CFB", gost, gost28147_init_cfb(gost, &key32, &iv8), gost28147_encrypt, gost28147_decrypt);
    check("GOST 28147 MAC", data.len, gost28147_init_mac(gost, &key32) == RET_OK && gost28147_update_mac(gost, &data) == RET_OK && gost28147_final_mac(gost, &out) == RET_OK);
    ba_free(out);
    out = NULL;

    for (b = 0; b < 3; b++) {
        for (k = b; k < 3 && k < b + 2; k++) {
            const size_t block = ivs[b]->len;
            BOTH("Kalyna-ECB", kalyna, dstu7624_init_ecb(kalyna, keys[k], block), dstu7624_encrypt, dstu7624_decrypt);
            BOTH("Kalyna-CBC", kalyna, dstu7624_init_cbc(kalyna, keys[k], ivs[b]), dstu7624_encrypt, dstu7624_decrypt);
            BOTH("Kalyna-CFB", kalyna, dstu7624_init_cfb(kalyna, keys[k], ivs[b], block), dstu7624_encrypt, dstu7624_decrypt);
            BOTH("Kalyna-OFB", kalyna, dstu7624_init_ofb(kalyna, keys[k], ivs[b]), dstu7624_encrypt, dstu7624_decrypt);
            BOTH("Kalyna-CTR", kalyna, dstu7624_init_ctr(kalyna, keys[k], ivs[b]), dstu7624_encrypt, dstu7624_decrypt);
            BOTH("Kalyna-XTS", kalyna, dstu7624_init_xts(kalyna, keys[k], ivs[b]), dstu7624_encrypt, dstu7624_decrypt);
            both("Kalyna-KW", kalyna, dstu7624_init_kw(kalyna, keys[k], block), (Crypt)dstu7624_encrypt, &data);
            check("Kalyna-CMAC", data.len, dstu7624_init_cmac(kalyna, keys[k], block, 16) == RET_OK && dstu7624_update_mac(kalyna, &data) == RET_OK && dstu7624_final_mac(kalyna, &out) == RET_OK);
            ba_free(out);
            out = NULL;
            check("Kalyna-GMAC", data.len, dstu7624_init_gmac(kalyna, keys[k], block, 16) == RET_OK && dstu7624_update_mac(kalyna, &data) == RET_OK && dstu7624_final_mac(kalyna, &out) == RET_OK);
            ba_free(out);
            out = NULL;
            check("Kalyna-GCM", data.len, dstu7624_init_gcm(kalyna, keys[k], ivs[b], 16) == RET_OK && dstu7624_encrypt_mac(kalyna, &aad, &data, &mac, &out) == RET_OK);
            ba_free(out);
            ba_free(mac);
            out = mac = NULL;
            check("Kalyna-CCM", data.len, dstu7624_init_ccm(kalyna, keys[k], ivs[b], 16, 48) == RET_OK && dstu7624_encrypt_mac(kalyna, &aad, &data, &mac, &out) == RET_OK);
            ba_free(out);
            ba_free(mac);
            out = mac = NULL;
        }
    }
    aes_free(aes);
    des_free(des);
    gost28147_free(gost);
    dstu7624_free(kalyna);
}

static void kmac(void)
{
    const ByteArray data = input(4096, 13), key = input(32, 14);
    Dstu7564Ctx *ctx = dstu7564_alloc();
    ByteArray *out = NULL;
    check("Kupyna KMAC", data.len, dstu7564_init_kmac(ctx, &key, 32) == RET_OK && dstu7564_update_kmac(ctx, &data) == RET_OK && dstu7564_final_kmac(ctx, &out) == RET_OK);
    ba_free(out);
    dstu7564_free(ctx);
}

static void signatures(void)
{
    const ByteArray data = input(5000, 15), seed32 = input(32, 16), seed64 = input(64, 17), seed96 = input(96, 18);
    ByteArray *sk = NULL, *pk = NULL, *out = NULL;

    check("Ed25519", data.len, eddsa_sign(EDWARDS_25519, &seed32, NULL, false, &data, &out) == RET_OK);
    ba_free(out);
    out = NULL;
    check("ML-DSA", data.len, mldsa_keypair_from_seed(MLDSA_44, &seed32, &sk, &pk) == RET_OK && mldsa_sign(MLDSA_44, sk, &data, NULL, NULL, &out) == RET_OK
        && mldsa_verify(MLDSA_44, pk, &data, NULL, out) == RET_OK);
    ba_free(sk);
    ba_free(pk);
    ba_free(out);
    sk = pk = out = NULL;
    check("SLH-DSA", data.len, slhdsa_generate_keypair(SLHDSA_SHAKE_128F, &sk, &pk) == RET_OK && slhdsa_sign(SLHDSA_SHAKE_128F, sk, &data, NULL, NULL, &out) == RET_OK
        && slhdsa_verify(SLHDSA_SHAKE_128F, pk, &data, NULL, out) == RET_OK);
    ba_free(sk);
    ba_free(pk);
    ba_free(out);
    sk = pk = out = NULL;
    check("DSTU 9212", data.len, dstu9212_keypair_from_seed(DSTU9212_128_64, &seed96, &sk, &pk) == RET_OK && dstu9212_sign(DSTU9212_128_64, sk, &data, NULL, &out) == RET_OK
        && dstu9212_verify(DSTU9212_128_64, pk, &data, out) == RET_OK);
    ba_free(sk);
    ba_free(pk);
    ba_free(out);
    sk = pk = NULL;
    check("ML-KEM", seed64.len, mlkem_keypair_from_seed(MLKEM_512, &seed64, &sk, &pk) == RET_OK);
    ba_free(sk);
    ba_free(pk);
}

int main(void)
{
    hashes();
    ciphers();
    kmac();
    signatures();
    printf("%d passed, %d failed\n", checks - failed, failed);
    return failed == 0 ? 0 : 1;
}
