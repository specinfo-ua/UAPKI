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

/* Приклад режиму 1 (ДСТУ 8961, додаток Б): ключ і синхропосилка генератора, рядок b, ключ сесії; геші ДСТУ 7564-256
   відкритого ключа та результату інкапсуляції */
static const ByteArray kem_seed = TEST_DATA(
    0x8A, 0x80, 0xBF, 0xE4, 0x04, 0x5B, 0x8C, 0x30, 0x34, 0x76, 0xFB, 0x3F, 0xE5, 0x6C, 0x16, 0x00,
    0x5C, 0x11, 0xB9, 0x35, 0xF4, 0xEB, 0xD7, 0xF3, 0x77, 0xB4, 0xB0, 0xFE, 0x90, 0x38, 0xE2, 0xE0,
    0x5F, 0xE5, 0xD3, 0x03, 0xF4, 0x8B, 0x8D, 0xC5, 0xE7, 0xDD, 0x6D, 0x41, 0x92, 0x17, 0x4A, 0xF5,
    0xFE, 0x6D, 0x52, 0xC6, 0xAB, 0xB6, 0xD1, 0x2A, 0x32, 0x5F, 0x02, 0xA2, 0x8A, 0x2F, 0xD4, 0x91);

static const ByteArray kem_b = TEST_DATA(
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F);

static const ByteArray kem_key = TEST_DATA(0x34, 0xA3, 0x14, 0x5D, 0x3B, 0x8C, 0x64, 0x98, 0x58, 0x18, 0xDB, 0x12, 0xC3, 0x0C, 0xD0, 0xBB);

static const uint8_t kem_pubkey_hash[32] = {
    0x6D, 0xC8, 0x88, 0xA9, 0xB1, 0xD6, 0x4E, 0xBF, 0xC6, 0x99, 0xA7, 0x5B, 0x5F, 0x69, 0xE1, 0xFE,
    0x5C, 0xB2, 0xDE, 0x66, 0xA1, 0xAD, 0x11, 0x99, 0x83, 0xFF, 0x75, 0x98, 0x4E, 0x25, 0x38, 0x39
};

static const uint8_t kem_result_hash[32] = {
    0x83, 0x35, 0x3B, 0x47, 0x6A, 0xD1, 0x62, 0xE1, 0xF5, 0x24, 0xCE, 0xCC, 0x09, 0xAE, 0xF1, 0x67,
    0xEC, 0x55, 0xBD, 0x85, 0x39, 0xE1, 0x22, 0x53, 0x47, 0xC6, 0x59, 0x83, 0x6C, 0x35, 0xE5, 0x10
};

static int check_hash(const ByteArray *data, const uint8_t *expected)
{
    int ret = RET_OK;
    uint8_t digest[32];

    DO(hash(digest, 32, data->buf, data->len, NULL, 0, NULL, 0, NULL, 0));
    if (memcmp(digest, expected, 32) != 0) {
        SET_ERROR(RET_SELF_TEST_FAIL);
    }

cleanup:

    return ret;
}

int dstu8961_self_test(void)
{
    int ret = RET_OK;
    ByteArray *pk = NULL, *sk = NULL, *kem = NULL, *key = NULL;

    DO(dstu8961_keypair_from_seed(DSTU8961_256_128, &kem_seed, &sk, &pk));
    DO(check_hash(pk, kem_pubkey_hash));

    DO(dstu8961_encapsulate(DSTU8961_256_128, NULL, pk, &kem_b, 16, &kem, &key));
    DO(check_hash(kem, kem_result_hash));
    DO(self_test_check(&key, &kem_key));

    DO(dstu8961_decapsulate(DSTU8961_256_128, NULL, sk, kem, 16, &key));
    DO(self_test_check(&key, &kem_key));

cleanup:

    ba_free(pk);
    ba_free_private(sk);
    ba_free(kem);
    ba_free_private(key);

    return ret;
}
