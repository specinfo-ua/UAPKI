/*
 * Copyright 2026 The UAPKI Project Authors.
 * 
 * Redistribution and use in source and binary forms, with or without 
 * modification, are permitted provided that the following conditions are 
 * met:
 * 
 * 1. Redistributions of source code must retain the above copyright 
 * notice, this list of conditions and the following disclaimer.
 * 
 * 2. Redistributions in binary form must reproduce the above copyright 
 * notice, this list of conditions and the following disclaimer in the 
 * documentation and/or other materials provided with the distribution.
 * 
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS 
 * IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED 
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A 
 * PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT 
 * HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, 
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED 
 * TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR 
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF 
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING 
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS 
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/* ДСТУ 9212:2023, додаток Г (режим 1): rho || rho1 || key, повідомлення */
static const ByteArray sign_seed = TEST_DATA(
    0xDA, 0x1C, 0xB9, 0x14, 0x01, 0xFD, 0x9D, 0xE2, 0xC6, 0x07, 0x92, 0x43, 0x7C, 0x35, 0x0D, 0x49,
    0xFD, 0x97, 0x84, 0xD3, 0xDE, 0xBD, 0x3C, 0x19, 0xE7, 0xC1, 0x95, 0x3C, 0xA3, 0xD8, 0x09, 0x54,
    0x35, 0x58, 0xCF, 0xB7, 0xD9, 0x31, 0x91, 0x65, 0x75, 0x25, 0x25, 0xDB, 0xC6, 0x1D, 0xE9, 0x73,
    0xA8, 0xF4, 0xD7, 0xF3, 0xC9, 0xEE, 0xF3, 0xE8, 0x49, 0x80, 0xB7, 0x8B, 0x10, 0x46, 0x0B, 0x1E,
    0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);

static const ByteArray sign_msg = TEST_DATA(0x61, 0x61, 0x61, 0x00);

/* Геші ДСТУ 7564 на 256 бітів від відкритого ключа, особистого ключа і детермінованого підпису того самого прикладу */
static const uint8_t sign_pubkey_hash[32] = {
    0x21, 0x88, 0xD9, 0xBA, 0x1B, 0x1A, 0xAF, 0x68, 0x5C, 0x6B, 0xFE, 0x98, 0x3B, 0xFA, 0xD8, 0xC1,
    0x9B, 0x3B, 0x07, 0x7F, 0x0B, 0xE5, 0x5F, 0xEC, 0xB8, 0x6D, 0x78, 0x51, 0xE3, 0xDF, 0xAB, 0x93
};

static const uint8_t sign_privkey_hash[32] = {
    0x98, 0x2F, 0x29, 0x11, 0x43, 0x59, 0xC8, 0x53, 0x71, 0x5D, 0xF3, 0x47, 0xBA, 0xCA, 0xB6, 0x64,
    0x82, 0xB5, 0x9E, 0x82, 0xAA, 0xC2, 0x4E, 0xB0, 0x31, 0x74, 0xB2, 0x65, 0x69, 0x5F, 0x6B, 0xC8
};

static const uint8_t sign_hash[32] = {
    0x75, 0xA7, 0xC4, 0x4F, 0xAB, 0x45, 0x72, 0xF1, 0xB6, 0x84, 0x23, 0x96, 0xC6, 0x35, 0xAE, 0xA2,
    0xAE, 0xC3, 0x85, 0x55, 0xC8, 0x83, 0xC9, 0x8A, 0x39, 0xE2, 0xA7, 0xD1, 0xA3, 0x2B, 0xC8, 0x31
};

static int check_hash(const ByteArray *data, const uint8_t *expected)
{
    int ret = RET_OK;
    uint8_t digest[32];

    DO(hash3(digest, 32, data->buf, data->len, NULL, 0, NULL, 0));
    if (memcmp(digest, expected, 32) != 0) {
        SET_ERROR(RET_SELF_TEST_FAIL);
    }

cleanup:

    return ret;
}

int dstu9212_self_test(void)
{
    int ret = RET_OK;
    ByteArray *pk = NULL, *sk = NULL, *sign = NULL, *none = NULL;

    CHECK_NOT_NULL(none = ba_alloc());

    DO(dstu9212_keypair_from_seed(DSTU9212_128_64, &sign_seed, &sk, &pk));
    DO(check_hash(pk, sign_pubkey_hash));
    DO(check_hash(sk, sign_privkey_hash));

    DO(dstu9212_sign(DSTU9212_128_64, sk, &sign_msg, none, &sign));
    DO(check_hash(sign, sign_hash));

    DO(dstu9212_verify(DSTU9212_128_64, pk, &sign_msg, sign));

cleanup:

    ba_free(pk);
    ba_free_private(sk);
    ba_free(sign);
    ba_free(none);

    return ret;
}
