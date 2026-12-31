/*
 * Copyright (c) 2026, The UAPKI Project Authors.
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

#ifndef UAPKIC_X963KDF_H
#define UAPKIC_X963KDF_H

#include "byte-array.h"
#include "hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Функція формування ключа ANSI X9.63: key = Hash(z || 1 || info) || Hash(z || 2 || info) || ...,
 * лічильник - 4 октети від старшого. Та сама функція - KDF2 (ANSI X9.44).
 *
 * @param hash_alg геш-функція
 * @param z спільний секрет
 * @param info спільні дані (SharedInfo), може бути NULL
 * @param len довжина ключа
 * @param key ключ
 * @return код помилки
 */
UAPKIC_EXPORT int x963_kdf(HashAlg hash_alg, const ByteArray *z, const ByteArray *info, size_t len, ByteArray **key);

#ifdef __cplusplus
}
#endif

#endif
