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

#ifndef UAPKIC_SLHDSA_H
#define UAPKIC_SLHDSA_H

#include "byte-array.h"

#ifdef  __cplusplus
extern "C" {
#endif

/**
 * SLH-DSA, електронний підпис без стану на геш-функціях згідно з FIPS 205.
 *
 * Особистий ключ - SK.seed || SK.prf || PK.seed || PK.root (4n байтів), відкритий - PK.seed || PK.root (2n байтів);
 * n = 16, 24, 32 для 128-, 192- і 256-бітних наборів параметрів. Набори "s" дають коротший підпис, набори "f" -
 * швидше його формування.
 */
typedef enum {
    SLHDSA_SHA2_128S = 1,
    SLHDSA_SHA2_128F = 2,
    SLHDSA_SHA2_192S = 3,
    SLHDSA_SHA2_192F = 4,
    SLHDSA_SHA2_256S = 5,
    SLHDSA_SHA2_256F = 6,
    SLHDSA_SHAKE_128S = 7,
    SLHDSA_SHAKE_128F = 8,
    SLHDSA_SHAKE_192S = 9,
    SLHDSA_SHAKE_192F = 10,
    SLHDSA_SHAKE_256S = 11,
    SLHDSA_SHAKE_256F = 12
} SlhdsaParams;

/**
 * Геш-функція HashSLH-DSA (FIPS 205, 10.2.2): значення - останній байт її ідентифікатора
 * 2.16.840.1.101.3.4.2.x. Розмір гешу: для SHAKE128 - 32 байти, для SHAKE256 - 64 байти.
 */
typedef enum {
    SLHDSA_PH_SHA256 = 1,
    SLHDSA_PH_SHA384 = 2,
    SLHDSA_PH_SHA512 = 3,
    SLHDSA_PH_SHA224 = 4,
    SLHDSA_PH_SHA512_224 = 5,
    SLHDSA_PH_SHA512_256 = 6,
    SLHDSA_PH_SHA3_224 = 7,
    SLHDSA_PH_SHA3_256 = 8,
    SLHDSA_PH_SHA3_384 = 9,
    SLHDSA_PH_SHA3_512 = 10,
    SLHDSA_PH_SHAKE128 = 11,
    SLHDSA_PH_SHAKE256 = 12
} SlhdsaPreHash;

#define SLHDSA_MAX_CTX_SIZE  255

/**
 * Розміри відкритого ключа, особистого ключа та підпису.
 *
 * @param params набір параметрів
 * @return розмір у байтах, 0 для невідомого набору параметрів
 */
UAPKIC_EXPORT size_t slhdsa_pubkey_size(SlhdsaParams params);
UAPKIC_EXPORT size_t slhdsa_privkey_size(SlhdsaParams params);
UAPKIC_EXPORT size_t slhdsa_signature_size(SlhdsaParams params);

/**
 * Генерує пару ключів (slh_keygen).
 *
 * @param params набір параметрів
 * @param privkey особистий ключ
 * @param pubkey відкритий ключ, може бути NULL
 * @return код помилки
 */
UAPKIC_EXPORT int slhdsa_generate_keypair(SlhdsaParams params, ByteArray **privkey, ByteArray **pubkey);

/**
 * Формує пару ключів із заданих випадкових значень (slh_keygen_internal).
 *
 * @param params набір параметрів
 * @param seeds SK.seed || SK.prf || PK.seed, 3n байтів
 * @param privkey особистий ключ
 * @param pubkey відкритий ключ, може бути NULL
 * @return код помилки
 */
UAPKIC_EXPORT int slhdsa_keypair_from_seeds(SlhdsaParams params, const ByteArray *seeds, ByteArray **privkey, ByteArray **pubkey);

/**
 * Повертає відкритий ключ, що є частиною особистого, і перевіряє його: PK.root обчислюється наново.
 *
 * @param params набір параметрів
 * @param privkey особистий ключ
 * @param pubkey відкритий ключ
 * @return код помилки, RET_INVALID_PRIVATE_KEY - PK.root не відповідає особистому ключу
 */
UAPKIC_EXPORT int slhdsa_get_pubkey(SlhdsaParams params, const ByteArray *privkey, ByteArray **pubkey);

/**
 * Формує підпис повідомлення (slh_sign).
 *
 * @param params набір параметрів
 * @param privkey особистий ключ
 * @param msg повідомлення
 * @param ctx контекст, до 255 байтів, може бути NULL
 * @param rnd n байтів випадковості; NULL - генеруються бібліотекою (типовий варіант стандарту);
 *            PK.seed дає детермінований підпис
 * @param sign підпис
 * @return код помилки
 */
UAPKIC_EXPORT int slhdsa_sign(SlhdsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *ctx,
        const ByteArray *rnd, ByteArray **sign);

/**
 * Перевіряє підпис повідомлення (slh_verify).
 *
 * @return RET_OK, якщо підпис правильний, RET_VERIFY_FAILED - якщо ні, або код помилки
 */
UAPKIC_EXPORT int slhdsa_verify(SlhdsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *ctx,
        const ByteArray *sign);

/**
 * Формує та перевіряє підпис за гешем повідомлення (hash_slh_sign, hash_slh_verify).
 * Геш обчислює той, хто викликає; його розмір має відповідати алгоритму.
 *
 * @param pre_hash геш-функція, якою обчислено геш
 * @param hash геш повідомлення
 */
UAPKIC_EXPORT int slhdsa_sign_hash(SlhdsaParams params, const ByteArray *privkey, SlhdsaPreHash pre_hash, const ByteArray *hash,
        const ByteArray *ctx, const ByteArray *rnd, ByteArray **sign);
UAPKIC_EXPORT int slhdsa_verify_hash(SlhdsaParams params, const ByteArray *pubkey, SlhdsaPreHash pre_hash, const ByteArray *hash,
        const ByteArray *ctx, const ByteArray *sign);

/**
 * slh_sign_internal та slh_verify_internal над готовим M' (для перевірки на векторах).
 */
UAPKIC_EXPORT int slhdsa_sign_internal(SlhdsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *rnd,
        ByteArray **sign);
UAPKIC_EXPORT int slhdsa_verify_internal(SlhdsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *sign);

#ifdef  __cplusplus
}
#endif

#endif
