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
 * Приклад детермінованого підпису SLH-DSA-SHA2-128f з векторів NIST (ACVP, SLH-DSA-sigGen-FIPS205, tcId 117,
 * slh_sign_internal): особистий ключ, повідомлення, SHA-256 підпису. Пара ключів формується з перших трьох частин того
 * самого особистого ключа.
 */
static const ByteArray slhdsa_privkey = TEST_DATA(
    0x90, 0x47, 0x52, 0xC0, 0x06, 0xBE, 0x93, 0x9C, 0x40, 0x16, 0xF2, 0xFD, 0x2B, 0x07, 0x7F, 0xD0,
    0xC4, 0x88, 0xA1, 0x9E, 0xB3, 0xAD, 0xCA, 0x41, 0xAE, 0xD3, 0x12, 0xD2, 0xD2, 0xE5, 0xAB, 0x94,
    0x44, 0xA2, 0x89, 0x5F, 0xA0, 0xCD, 0x6B, 0x64, 0x53, 0x53, 0x17, 0x28, 0x00, 0xA6, 0x34, 0x94,
    0x19, 0xAB, 0xE7, 0x6A, 0xA1, 0xBF, 0x60, 0xDE, 0x9D, 0xE4, 0xFA, 0x77, 0xCD, 0xCE, 0x56, 0xA5);

static const ByteArray slhdsa_msg = TEST_DATA(0x4C);

static const ByteArray slhdsa_signature_hash = TEST_DATA(
    0x75, 0x8F, 0xFA, 0x2A, 0x7A, 0xC4, 0xE9, 0x02, 0xF2, 0x60, 0xF8, 0xAE, 0x27, 0xE2, 0xE7, 0x7E,
    0x04, 0x96, 0x8E, 0x25, 0xB3, 0xB7, 0x8E, 0xB7, 0x85, 0x3C, 0xFD, 0x3D, 0xDF, 0xCE, 0x6C, 0x26);

int slhdsa_self_test(void)
{
    const ByteArray seeds = { slhdsa_privkey.buf, 48 }, pubkey = { slhdsa_privkey.buf + 32, 32 }, pk_seed = { pubkey.buf, 16 };
    int ret = RET_OK;
    ByteArray *sk = NULL, *pk = NULL, *sign = NULL, *sign_hash = NULL;

    DO(slhdsa_keypair_from_seeds(SLHDSA_SHA2_128F, &seeds, &sk, &pk));
    DO(self_test_check(&sk, &slhdsa_privkey));
    DO(self_test_check(&pk, &pubkey));

    DO(slhdsa_sign_internal(SLHDSA_SHA2_128F, &slhdsa_privkey, &slhdsa_msg, &pk_seed, &sign));
    DO(hash(HASH_ALG_SHA256, sign, &sign_hash));
    DO(self_test_check(&sign_hash, &slhdsa_signature_hash));
    DO(slhdsa_verify_internal(SLHDSA_SHA2_128F, &pubkey, &slhdsa_msg, sign));

cleanup:

    ba_free(sk);
    ba_free(pk);
    ba_free(sign);
    ba_free(sign_hash);

    return ret;
}
