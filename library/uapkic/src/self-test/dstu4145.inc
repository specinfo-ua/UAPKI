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
 * ДСТУ 4145-2002, додаток Б: крива M163 PB з додатка, геш H, ключі й підпис. Особистий ключ d, відкритий ключ, k, r
 * і s - молодшим октетом першим, як у функціях ДСТУ 4145 бібліотеки; ec_init_sign і ec_init_verify беруть старшим першим.
 */
static const ByteArray test_hash = TEST_DATA(
    0xFF, 0x47, 0x22, 0xF5, 0xAE, 0xED, 0x76, 0xEB, 0x2E, 0x53, 0x73, 0xDF, 0x6D, 0x16, 0x80, 0x71,
    0x5B, 0xB9, 0x2E, 0x3A, 0x88, 0x86, 0xE4, 0xAE, 0x9A, 0x0C, 0x91, 0x77, 0x42, 0xC4, 0xC9, 0x09);
static const ByteArray test_d = TEST_DATA(
    0x3E, 0x5A, 0x9B, 0x1C, 0x0C, 0x79, 0x73, 0xD0, 0xF8, 0x93, 0x71, 0xD6, 0x47, 0xFF, 0x51, 0x79,
    0xDF, 0x0F, 0xF6, 0x83, 0x01);
static const ByteArray test_qx = TEST_DATA(
    0xDA, 0xC2, 0xBD, 0x4A, 0xF6, 0x9C, 0xB7, 0xE4, 0x5C, 0x78, 0xAC, 0xB6, 0x9C, 0x92, 0xFF, 0x23,
    0xE0, 0xFD, 0xE7, 0x7D, 0x05);
static const ByteArray test_qy = TEST_DATA(
    0xAA, 0xB9, 0x32, 0x05, 0x77, 0x34, 0x5F, 0x7B, 0xAD, 0xF6, 0xAB, 0x85, 0xAD, 0x06, 0xCF, 0x4B,
    0x32, 0x44, 0x54, 0xE8, 0x03);
static const ByteArray test_k = TEST_DATA(
    0xC6, 0x61, 0x7F, 0x24, 0x2D, 0x93, 0x12, 0x8E, 0xDE, 0x79, 0x1D, 0x7A, 0x2B, 0x01, 0xDB, 0x97,
    0xBD, 0x40, 0x5E, 0x02, 0x01);
static const ByteArray test_r = TEST_DATA(
    0xA7, 0x08, 0x8D, 0x06, 0x93, 0x7A, 0xDE, 0x9A, 0xF5, 0x24, 0xA4, 0x80, 0x0D, 0x4A, 0x01, 0xAA,
    0x0C, 0x2C, 0xEA, 0x74, 0x02);
static const ByteArray test_s = TEST_DATA(
    0xCA, 0x5A, 0x61, 0xB3, 0x32, 0xA3, 0xD6, 0x5B, 0x0F, 0x23, 0x8C, 0x8E, 0x2B, 0x83, 0x31, 0x73,
    0x95, 0x86, 0x0D, 0x10, 0x02);

int dstu4145_self_test(void)
{
    int ret = RET_OK;
    EcCtx *ctx = NULL;
    WordArray *k = NULL;
    ByteArray *qx = NULL, *qy = NULL, *r = NULL, *s = NULL;
    ByteArray *d_be = NULL, *qx_be = NULL, *qy_be = NULL;

    CHECK_NOT_NULL(ctx = ec_alloc_default(EC_PARAMS_ID_DSTU4145_M163_PB_TEST));
    DO(dstu4145_get_pubkey(ctx, &test_d, &qx, &qy));
    DO(self_test_check(&qx, &test_qx));
    DO(self_test_check(&qy, &test_qy));

    CHECK_NOT_NULL(d_be = ba_alloc_from_uint8_be(test_d.buf, test_d.len));
    CHECK_NOT_NULL(k = wa_alloc_from_le(test_k.buf, test_k.len));
    DO(ec_init_sign(ctx, d_be));
    DO(dstu4145_sign_internal(ctx, &test_hash, k, &r, &s));
    DO(self_test_check(&r, &test_r));
    DO(self_test_check(&s, &test_s));

    CHECK_NOT_NULL(qx_be = ba_alloc_from_uint8_be(test_qx.buf, test_qx.len));
    CHECK_NOT_NULL(qy_be = ba_alloc_from_uint8_be(test_qy.buf, test_qy.len));
    DO(ec_init_verify(ctx, qx_be, qy_be));
    DO(dstu4145_verify(ctx, &test_hash, &test_r, &test_s));

cleanup:

    wa_free(k);
    ba_free(qx);
    ba_free(qy);
    ba_free(r);
    ba_free(s);
    ba_free_private(d_be);
    ba_free(qx_be);
    ba_free(qy_be);
    ec_free(ctx);

    return ret;
}
