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

#ifndef UAPKIC_HKDF_H
#define UAPKIC_HKDF_H

#include "byte-array.h"
#include "hash.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Перший крок HKDF (RFC 5869, 2.2): prk = HMAC(salt, ikm).
 *
 * @param hash_alg геш-функція
 * @param salt сіль; NULL або порожня - нулі довжини геш-значення
 * @param ikm вхідний ключовий матеріал
 * @param prk псевдовипадковий ключ
 * @return код помилки
 */
UAPKIC_EXPORT int hkdf_extract(HashAlg hash_alg, const ByteArray *salt, const ByteArray *ikm, ByteArray **prk);

/**
 * Другий крок HKDF (RFC 5869, 2.3): len октетів ключа з prk.
 *
 * @param hash_alg геш-функція
 * @param prk псевдовипадковий ключ
 * @param info контекст, може бути NULL
 * @param len довжина ключа, не більше 255 геш-значень
 * @param okm ключ
 * @return код помилки
 */
UAPKIC_EXPORT int hkdf_expand(HashAlg hash_alg, const ByteArray *prk, const ByteArray *info, size_t len, ByteArray **okm);

/**
 * HKDF (RFC 5869): обидва кроки.
 */
UAPKIC_EXPORT int hkdf_derive(HashAlg hash_alg, const ByteArray *salt, const ByteArray *ikm, const ByteArray *info,
        size_t len, ByteArray **okm);

#ifdef __cplusplus
}
#endif

#endif
