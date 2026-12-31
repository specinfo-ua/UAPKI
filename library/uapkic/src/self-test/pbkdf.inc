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

/* NIST ACVP, PBKDF-1.0 (internalProjection.json), tcId 24: PBKDF2-HMAC-SHA-224, 398 ітерацій.
   FIPS 140-3 IG 10.3.A, Resolution 8: у прикладі щонайменше дві ітерації */
static const char test_password_2[] = "yvwnCKEAKFDQGMtgEHdxHsPNTAshbtQluPoffuBPjTGPYlbMRTPVN";
static const ByteArray test_salt_2 = TEST_DATA(
    0xEB, 0xB0, 0x1A, 0x6C, 0x19, 0xF3, 0x4E, 0x7D, 0xB5, 0x33, 0x1C, 0x5A, 0xFE, 0xCA, 0x28, 0x24,
    0x2E, 0x50, 0x3C, 0xFE, 0x60, 0xE0, 0x04, 0xDA, 0xAF, 0x09, 0x71, 0x6A);
static const ByteArray test_key_2 = TEST_DATA(
    0x3A, 0x6D, 0x45, 0x6A, 0x33, 0x9E, 0x2D, 0x9B, 0xE7, 0xE9, 0x93, 0x27, 0x45, 0xFC, 0x11, 0xEF,
    0x36, 0x49, 0x0B, 0xD1, 0x48, 0x0B, 0x45, 0x18, 0x85, 0x62, 0x47, 0x32, 0xF8, 0xF5);

int pbkdf_self_test(void)
{
    int ret = RET_OK;
    ByteArray *act = NULL;

    DO(pbkdf2(test_password_2, &test_salt_2, 398, test_key_2.len, HASH_ALG_SHA224, &act));
    DO(self_test_check(&act, &test_key_2));

cleanup:

    ba_free(act);

    return ret;
}
