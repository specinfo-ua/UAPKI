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

/* ДСТУ ISO/IEC 14888-3:2019, F.6.3: ECDSA на кривій P-192, SHA-1, повідомлення "abc" */
static const ByteArray test_msg = TEST_DATA(0x61, 0x62, 0x63);
static const ByteArray test_d = TEST_DATA(
    0x1A, 0x8D, 0x59, 0x8F, 0xC1, 0x5B, 0xF0, 0xFD, 0x89, 0x03, 0x0B, 0x5C, 0xB1, 0x11, 0x1A, 0xEB,
    0x92, 0xAE, 0x8B, 0xAF, 0x5E, 0xA4, 0x75, 0xFB);
static const ByteArray test_qx = TEST_DATA(
    0x62, 0xB1, 0x2D, 0x60, 0x69, 0x0C, 0xDC, 0xF3, 0x30, 0xBA, 0xBA, 0xB6, 0xE6, 0x97, 0x63, 0xB4,
    0x71, 0xF9, 0x94, 0xDD, 0x70, 0x2D, 0x16, 0xA5);
static const ByteArray test_qy = TEST_DATA(
    0x63, 0xBF, 0x5E, 0xC0, 0x80, 0x69, 0x70, 0x5F, 0xFF, 0xF6, 0x5E, 0x5C, 0xA5, 0xC0, 0xD6, 0x97,
    0x16, 0xDF, 0xCB, 0x34, 0x74, 0x37, 0x39, 0x02);
static const ByteArray test_k = TEST_DATA(
    0xFA, 0x6D, 0xE2, 0x97, 0x46, 0xBB, 0xEB, 0x7F, 0x8B, 0xB1, 0xE7, 0x61, 0xF8, 0x5F, 0x7D, 0xFB,
    0x29, 0x83, 0x16, 0x9D, 0x82, 0xFA, 0x2F, 0x4E);
static const ByteArray test_r = TEST_DATA(
    0x88, 0x50, 0x52, 0x38, 0x0F, 0xF1, 0x47, 0xB7, 0x34, 0xC3, 0x30, 0xC4, 0x3D, 0x39, 0xB2, 0xC4,
    0xA8, 0x9F, 0x29, 0xB0, 0xF7, 0x49, 0xFE, 0xAD);
static const ByteArray test_s = TEST_DATA(
    0xE9, 0xEC, 0xC7, 0x81, 0x06, 0xDE, 0xF8, 0x2B, 0xF1, 0x07, 0x0C, 0xF1, 0xD4, 0xD8, 0x04, 0xC3,
    0xCB, 0x39, 0x00, 0x46, 0x95, 0x1D, 0xF6, 0x86);

int ecdsa_self_test(void)
{
    int ret = RET_OK;
    EcCtx *ctx = NULL;
    WordArray *k = NULL;
    ByteArray *hash_value = NULL, *qx = NULL, *qy = NULL, *r = NULL, *s = NULL;

    CHECK_NOT_NULL(ctx = ec_alloc_default(EC_PARAMS_ID_NIST_P192));
    DO(ecdsa_get_pubkey(ctx, &test_d, &qx, &qy));
    DO(self_test_check(&qx, &test_qx));
    DO(self_test_check(&qy, &test_qy));

    DO(hash(HASH_ALG_SHA1, &test_msg, &hash_value));
    CHECK_NOT_NULL(k = wa_alloc_from_be(test_k.buf, test_k.len));
    DO(ec_init_sign(ctx, &test_d));
    DO(ecdsa_sign_internal(ctx, hash_value, k, &r, &s));
    DO(self_test_check(&r, &test_r));
    DO(self_test_check(&s, &test_s));

    DO(ec_init_verify(ctx, &test_qx, &test_qy));
    DO(ecdsa_verify(ctx, hash_value, &test_r, &test_s));

cleanup:

    wa_free(k);
    ba_free(hash_value);
    ba_free(qx);
    ba_free(qy);
    ba_free(r);
    ba_free(s);
    ec_free(ctx);

    return ret;
}
