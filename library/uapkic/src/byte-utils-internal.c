/*
 * Copyright 2026 The UAPKI Project Authors.
 * Copyright 2016 PrivatBank IT <acsk@privatbank.ua>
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

#define FILE_MARKER "uapkic/byte-utils-internal.c"

#include <stddef.h>
#include <string.h>

#include "byte-utils-internal.h"
#include "macros-internal.h"

int uint8_to_uint32(const uint8_t *in, size_t in_len, uint32_t *out, size_t out_len)
{
    int ret = RET_OK;

    CHECK_PARAM(in != NULL);
    CHECK_PARAM(in_len != 0);
    CHECK_PARAM(out != NULL);
    CHECK_PARAM(out_len * UINT32_LEN >= in_len);

    memcpy(out, in, in_len);
    if (out_len * UINT32_LEN > in_len) {
        memset((uint8_t *)out + in_len, 0, out_len * UINT32_LEN - in_len);
    }


cleanup:

    return ret;
}

int uint32_to_uint8(const uint32_t *in, size_t in_len, uint8_t *out, size_t out_len)
{
    int ret = RET_OK;

    CHECK_PARAM(in != NULL);
    CHECK_PARAM(in_len != 0);
    CHECK_PARAM(out != NULL);
    CHECK_PARAM(out_len >= in_len * UINT32_LEN);

    memcpy(out, in, in_len * UINT32_LEN);
    if (out_len > in_len * UINT32_LEN) {
        memset(out + in_len * UINT32_LEN, 0, out_len - in_len * UINT32_LEN);
    }


cleanup:

    return ret;
}

int uint8_to_uint64(const uint8_t *in, size_t in_len, uint64_t *out, size_t out_len)
{
    int ret = RET_OK;

    CHECK_PARAM(in != NULL);
    CHECK_PARAM(in_len != 0);
    CHECK_PARAM(out != NULL);
    CHECK_PARAM(out_len * UINT64_LEN >= in_len);

    memcpy(out, in, in_len);
    if (out_len * UINT64_LEN > in_len) {
        memset((uint8_t *)out + in_len, 0, out_len * UINT64_LEN - in_len);
    }


cleanup:

    return ret;
}

int uint64_to_uint8(const uint64_t *in, size_t in_len, uint8_t *out, size_t out_len)
{
    int ret = RET_OK;

    CHECK_PARAM(in != NULL);
    CHECK_PARAM(in_len != 0);
    CHECK_PARAM(out != NULL);
    CHECK_PARAM(out_len >= in_len * UINT64_LEN);

    memcpy(out, in, in_len * UINT64_LEN);
    if (out_len > in_len * UINT64_LEN) {
        memset(out + in_len * UINT64_LEN, 0, out_len - in_len * UINT64_LEN);
    }


cleanup:

    return ret;
}

uint8_t *uint8_swap_with_alloc(const uint8_t *in, size_t in_len)
{
    size_t i;
    int ret = RET_OK;
    uint8_t *out = NULL;

    MALLOC_CHECKED(out, in_len);

    for (i = 0; i < in_len; i++) {
        out[in_len - 1 - i] = in[i];
    }

cleanup:

    return out;
}

int uint8_swap(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len)
{
    size_t i;
    uint8_t tmp;
    int ret = RET_OK;

    CHECK_PARAM(in != NULL);
    CHECK_PARAM(in_len != 0);
    CHECK_PARAM(out != NULL);
    CHECK_PARAM(out_len == in_len);

    if (in == out) {
        for (i = 0; i < out_len / 2; i++) {
            tmp = out[i];
            out[i] = out[out_len - 1 - i];
            out[out_len - 1 - i] = tmp;
        }
    } else {
        for (i = 0; i < out_len; i++) {
            out[out_len - 1 - i] = in[i];
        }
    }

cleanup:

    return ret;
}

/* Виклик через volatile-вказівник компілятор не може прибрати, навіть якщо пам'ять далі не читається */
static void *(*const volatile memset_ptr)(void *, int, size_t) = memset;

void secure_zero(void *s, size_t n)
{
    if (s != NULL) {
        memset_ptr(s, 0, n);
    }
}

void secure_free(void *p, size_t n)
{
    secure_zero(p, n);
    free(p);
}

bool secure_equal(const void *a, const void *b, size_t n)
{
    const volatile uint8_t *pa = a;
    const volatile uint8_t *pb = b;
    uint8_t diff = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }

    return diff == 0;
}
