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

#define FILE_MARKER "uapkic/paddings.c"

#include <memory.h>

#include "paddings.h"
#include "byte-array-internal.h"
#include "macros-internal.h"

int make_pkcs7_padding(const ByteArray *data, uint8_t block_len, ByteArray **data_with_padding)
{
    ByteArray *padding = NULL;
    uint8_t padd_len = 0;
    int ret = RET_OK;

    CHECK_PARAM(data != NULL);
    CHECK_PARAM(data_with_padding != NULL);
    CHECK_PARAM(block_len != 0);

    padd_len = (uint8_t) (block_len - data->len % block_len);

    CHECK_NOT_NULL(padding = ba_alloc_by_len(padd_len));
    DO(ba_set(padding, padd_len));

    CHECK_NOT_NULL(*data_with_padding = ba_join(data, padding));

cleanup:

    ba_free(padding);

    return ret;
}

int make_pkcs7_unpadding(const ByteArray *data_with_padding, ByteArray **data_without_padding)
{
    int ret = RET_OK;
    size_t pad_len, i;

    CHECK_PARAM(data_with_padding != NULL);
    CHECK_PARAM(data_without_padding != NULL);

    /* Доповнення PKCS #7 (RFC 5652, 6.3): останній байт - кількість байтів доповнення (від 1), і всі вони йому
       дорівнюють. Інакше дані розшифровано не тим ключем або їх змінено */
    if (data_with_padding->len == 0) {
        SET_ERROR(RET_INVALID_PARAM);
    }
    pad_len = data_with_padding->buf[data_with_padding->len - 1];
    if ((pad_len == 0) || (pad_len > data_with_padding->len)) {
        SET_ERROR(RET_INVALID_PARAM);
    }
    for (i = data_with_padding->len - pad_len; i < data_with_padding->len; i++) {
        if (data_with_padding->buf[i] != pad_len) {
            SET_ERROR(RET_INVALID_PARAM);
        }
    }

    if (pad_len == data_with_padding->len) {
        /* Порожні дані: ba_copy_with_alloc з довжиною 0 копіює все */
        CHECK_NOT_NULL(*data_without_padding = ba_alloc());
    }
    else {
        CHECK_NOT_NULL(*data_without_padding = ba_copy_with_alloc(data_with_padding, 0, data_with_padding->len - pad_len));
    }

cleanup:

    return ret;
}

//ISO/IEC 7816-4
int make_iso_7816_4_padding(const ByteArray *data, uint8_t block_len, ByteArray **data_with_padding)
{
    ByteArray *padding = NULL;
    uint8_t padd_len = 0;
    int ret = RET_OK;

    CHECK_PARAM(data != NULL);
    CHECK_PARAM(data_with_padding != NULL);
    CHECK_PARAM(block_len != 0);

    padd_len = (uint8_t) (block_len - data->len % block_len);

    CHECK_NOT_NULL(padding = ba_alloc_by_len(padd_len));
    DO(ba_set(padding, 0));
    padding->buf[0] = 0x80;

    CHECK_NOT_NULL(*data_with_padding = ba_join(data, padding));

cleanup:

    ba_free(padding);

    return ret;
}
