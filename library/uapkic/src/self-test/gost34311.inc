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

/* RFC 5831, 7.3.2 (октети у зворотному порядку: у RFC числа записано старшим першим) */
static const ByteArray test_msg = TEST_DATA(
    0x53, 0x75, 0x70, 0x70, 0x6F, 0x73, 0x65, 0x20, 0x74, 0x68, 0x65, 0x20, 0x6F, 0x72, 0x69, 0x67,
    0x69, 0x6E, 0x61, 0x6C, 0x20, 0x6D, 0x65, 0x73, 0x73, 0x61, 0x67, 0x65, 0x20, 0x68, 0x61, 0x73,
    0x20, 0x6C, 0x65, 0x6E, 0x67, 0x74, 0x68, 0x20, 0x3D, 0x20, 0x35, 0x30, 0x20, 0x62, 0x79, 0x74,
    0x65, 0x73);
static const ByteArray test_hash = TEST_DATA(
    0x47, 0x1A, 0xBA, 0x57, 0xA6, 0x0A, 0x77, 0x0D, 0x3A, 0x76, 0x13, 0x06, 0x35, 0xC1, 0xFB, 0xEA,
    0x4E, 0xF1, 0x4D, 0xE5, 0x1F, 0x78, 0xB4, 0xAE, 0x57, 0xDD, 0x89, 0x3B, 0x62, 0xF5, 0x52, 0x08);

int gost34311_self_test(void)
{
    int ret = RET_OK;
    Gost34311Ctx *ctx = NULL;
    ByteArray *act = NULL;

    CHECK_NOT_NULL(ctx = gost34311_alloc(GOST28147_SBOX_ID_11, NULL));

    DO(gost34311_update(ctx, &test_msg));
    DO(gost34311_final(ctx, &act));
    DO(self_test_check(&act, &test_hash));

cleanup:

    ba_free(act);
    gost34311_free(ctx);

    return ret;
}
