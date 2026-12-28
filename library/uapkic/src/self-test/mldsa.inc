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

/*
 * Приклад 1 генерації ключів ML-DSA-44 з векторів NIST (ACVP, ML-DSA-keyGen-FIPS204, tcId 1): SHA3-256 ключів. Далі
 * детермінований підпис повідомлення "ML-DSA self-test" з порожнім контекстом: SHA3-256 підпису, той самий у незалежній
 * реалізації.
 */
static const ByteArray mldsa_seed = TEST_DATA(
    0x0B, 0x12, 0xFA, 0x1C, 0x4D, 0x28, 0xBC, 0x2E, 0xE2, 0x7D, 0x79, 0x73, 0xAE, 0x40, 0x09, 0x91,
    0xB2, 0x6C, 0x7D, 0x97, 0x49, 0x7B, 0x4F, 0x4E, 0xEF, 0x66, 0xD2, 0xD9, 0x45, 0xBD, 0xD2, 0x2B);

static const ByteArray mldsa_pubkey_hash = TEST_DATA(
    0x44, 0x52, 0xB9, 0xFC, 0xDD, 0xBA, 0xAB, 0xD8, 0x6E, 0x51, 0x55, 0x27, 0xDA, 0xAB, 0x8F, 0xC6,
    0x1F, 0x32, 0x8C, 0x61, 0x32, 0x0C, 0x45, 0xF3, 0xD1, 0xD0, 0xF7, 0x95, 0xC6, 0x6B, 0x9B, 0xA9);

static const ByteArray mldsa_privkey_hash = TEST_DATA(
    0x13, 0x22, 0xFC, 0xCD, 0xCB, 0xFC, 0xF7, 0x49, 0x2F, 0xDF, 0xF6, 0x82, 0x5D, 0x58, 0x2D, 0xE4,
    0x38, 0xBA, 0xAF, 0xD2, 0xBA, 0xEE, 0x1D, 0xB1, 0x6B, 0x26, 0x57, 0xF4, 0x2D, 0x82, 0xBC, 0x48);

static const ByteArray mldsa_signature_hash = TEST_DATA(
    0x95, 0xD5, 0xBA, 0xDB, 0xFF, 0xF9, 0xAD, 0x07, 0xEC, 0xEA, 0x1B, 0x25, 0x4A, 0xD4, 0xF0, 0x54,
    0x8E, 0x52, 0xB6, 0x61, 0x66, 0xAF, 0xE2, 0xCF, 0x4F, 0x6A, 0xD5, 0x8E, 0x3E, 0x74, 0x51, 0xEC);

static int check_sha3_256(const ByteArray *data, const ByteArray *expected)
{
    int ret = RET_OK;
    Sha3Ctx *sha = NULL;
    ByteArray *act = NULL;

    CHECK_NOT_NULL(sha = sha3_alloc(SHA3_VARIANT_256));
    DO(sha3_update(sha, data));
    DO(sha3_final(sha, &act));
    DO(self_test_check(&act, expected));

cleanup:

    sha3_free(sha);

    return ret;
}

int mldsa_self_test(void)
{
    static const uint8_t text[] = "ML-DSA self-test";
    const ByteArray msg = { (uint8_t *)text, sizeof(text) - 1 };
    int ret = RET_OK;
    ByteArray *pk = NULL, *sk = NULL, *rnd = NULL, *sign = NULL;

    DO(mldsa_keypair_from_seed(MLDSA_44, &mldsa_seed, &sk, &pk));
    DO(check_sha3_256(pk, &mldsa_pubkey_hash));
    DO(check_sha3_256(sk, &mldsa_privkey_hash));

    CHECK_NOT_NULL(rnd = ba_alloc_by_len(MLDSA_RND_SIZE));
    DO(ba_set(rnd, 0));
    DO(mldsa_sign(MLDSA_44, sk, &msg, NULL, rnd, &sign));
    DO(check_sha3_256(sign, &mldsa_signature_hash));
    DO(mldsa_verify(MLDSA_44, pk, &msg, NULL, sign));

cleanup:

    ba_free(pk);
    ba_free_private(sk);
    ba_free(rnd);
    ba_free(sign);

    return ret;
}
