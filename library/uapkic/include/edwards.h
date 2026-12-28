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

#ifndef UAPKIC_EDWARDS_H
#define UAPKIC_EDWARDS_H

#include <stdbool.h>
#include "byte-array.h"

#ifdef  __cplusplus
extern "C" {
#endif

/* Криві Едвардса: edwards25519 і edwards448 (RFC 8032) та відповідні їм curve25519 і curve448 (RFC 7748) */
typedef enum {
    EDWARDS_25519 = 1,
    EDWARDS_448 = 2
} EdwardsCurve;

/**
 * Відкритий ключ EdDSA за особистим (RFC 8032, 5.1.5, 5.2.5).
 *
 * @param curve крива
 * @param priv особистий ключ: 32 байти (Ed25519) або 57 байтів (Ed448)
 * @param pub відкритий ключ тієї ж довжини
 * @return код помилки
 */
UAPKIC_EXPORT int eddsa_get_pubkey(EdwardsCurve curve, const ByteArray *priv, ByteArray **pub);

/**
 * Підпис EdDSA (RFC 8032): Ed25519, Ed25519ctx (заданий контекст), Ed25519ph (prehash), Ed448, Ed448ph.
 *
 * @param curve крива
 * @param priv особистий ключ
 * @param context контекст до 255 байтів або NULL
 * @param prehash підписується геш від повідомлення (SHA-512 або SHAKE256), який функція обчислює сама
 * @param msg повідомлення
 * @param sig підпис: 64 байти (Ed25519) або 114 байтів (Ed448)
 * @return код помилки
 */
UAPKIC_EXPORT int eddsa_sign(EdwardsCurve curve, const ByteArray *priv, const ByteArray *context, bool prehash,
        const ByteArray *msg, ByteArray **sig);

/**
 * Перевірка підпису EdDSA.
 *
 * @return RET_OK, якщо підпис правильний, RET_VERIFY_FAILED або інший код помилки - якщо ні
 */
UAPKIC_EXPORT int eddsa_verify(EdwardsCurve curve, const ByteArray *pub, const ByteArray *context, bool prehash,
        const ByteArray *msg, const ByteArray *sig);

/**
 * Функції X25519 і X448 (RFC 7748).
 *
 * @param curve крива
 * @param priv особистий ключ: 32 байти (X25519) або 56 байтів (X448)
 * @param pub відкритий ключ іншої сторони або NULL, щоб отримати власний відкритий ключ
 * @param out спільний секрет (відкритий ключ) тієї ж довжини
 * @return код помилки; RET_INVALID_PUBLIC_KEY, якщо спільний секрет нульовий
 */
UAPKIC_EXPORT int xdh(EdwardsCurve curve, const ByteArray *priv, const ByteArray *pub, ByteArray **out);

#ifdef  __cplusplus
}
#endif

#endif
