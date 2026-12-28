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

#ifndef UAPKIC_MLDSA_H
#define UAPKIC_MLDSA_H

#include "byte-array.h"

#ifdef  __cplusplus
extern "C" {
#endif

/**
 * ML-DSA, електронний підпис на модульних решітках згідно з FIPS 204.
 *
 * Особистий ключ існує у двох формах: початкове значення (seed, 32 байти) та
 * розгорнутий ключ (sk за FIPS 204). Усі операції приймають розгорнутий ключ;
 * з початкового значення його дає mldsa_keypair_from_seed().
 */
typedef enum {
    MLDSA_44 = 1,
    MLDSA_65 = 2,
    MLDSA_87 = 3
} MldsaParams;

/**
 * Геш-функція HashML-DSA (FIPS 204, 5.4): значення - останній байт її ідентифікатора
 * 2.16.840.1.101.3.4.2.x. Розмір гешу: для SHAKE128 - 32 байти, для SHAKE256 - 64 байти.
 */
typedef enum {
    MLDSA_PH_SHA256 = 1,
    MLDSA_PH_SHA384 = 2,
    MLDSA_PH_SHA512 = 3,
    MLDSA_PH_SHA224 = 4,
    MLDSA_PH_SHA512_224 = 5,
    MLDSA_PH_SHA512_256 = 6,
    MLDSA_PH_SHA3_224 = 7,
    MLDSA_PH_SHA3_256 = 8,
    MLDSA_PH_SHA3_384 = 9,
    MLDSA_PH_SHA3_512 = 10,
    MLDSA_PH_SHAKE128 = 11,
    MLDSA_PH_SHAKE256 = 12
} MldsaPreHash;

#define MLDSA_SEED_SIZE     32
#define MLDSA_RND_SIZE      32
#define MLDSA_MU_SIZE       64
#define MLDSA_MAX_CTX_SIZE  255

/**
 * Розміри відкритого ключа, розгорнутого особистого ключа та підпису.
 *
 * @param params набір параметрів
 * @return розмір у байтах, 0 для невідомого набору параметрів
 */
UAPKIC_EXPORT size_t mldsa_pubkey_size(MldsaParams params);
UAPKIC_EXPORT size_t mldsa_privkey_size(MldsaParams params);

/**
 * Генерує початкове значення особистого ключа (32 випадкові байти).
 *
 * @param seed початкове значення
 * @return код помилки
 */
UAPKIC_EXPORT int mldsa_generate_seed(ByteArray **seed);

/**
 * Формує пару ключів з початкового значення (ML-DSA.KeyGen_internal).
 *
 * @param params набір параметрів
 * @param seed початкове значення, 32 байти
 * @param privkey розгорнутий особистий ключ, може бути NULL
 * @param pubkey відкритий ключ, може бути NULL
 * @return код помилки
 */
UAPKIC_EXPORT int mldsa_keypair_from_seed(MldsaParams params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey);

/**
 * Формує відкритий ключ за розгорнутим особистим.
 *
 * @param params набір параметрів
 * @param privkey розгорнутий особистий ключ
 * @param pubkey відкритий ключ
 * @return код помилки
 */
UAPKIC_EXPORT int mldsa_get_pubkey(MldsaParams params, const ByteArray *privkey, ByteArray **pubkey);

/**
 * Формує підпис повідомлення (ML-DSA.Sign).
 *
 * @param params набір параметрів
 * @param privkey розгорнутий особистий ключ
 * @param msg повідомлення
 * @param ctx контекст, до 255 байтів, може бути NULL
 * @param rnd 32 байти випадковості; NULL - генеруються бібліотекою (типовий варіант стандарту);
 *            32 нульові байти дають детермінований підпис
 * @param sign підпис
 * @return код помилки
 */
UAPKIC_EXPORT int mldsa_sign(MldsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *ctx,
        const ByteArray *rnd, ByteArray **sign);

/**
 * Перевіряє підпис повідомлення (ML-DSA.Verify).
 *
 * @return RET_OK, якщо підпис правильний, RET_VERIFY_FAILED - якщо ні, або код помилки
 */
UAPKIC_EXPORT int mldsa_verify(MldsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *ctx,
        const ByteArray *sign);

/**
 * Формує та перевіряє підпис за гешем повідомлення (HashML-DSA.Sign, HashML-DSA.Verify).
 * Геш обчислює той, хто викликає; його розмір має відповідати алгоритму.
 *
 * @param pre_hash геш-функція, якою обчислено геш
 * @param hash геш повідомлення
 */
UAPKIC_EXPORT int mldsa_sign_hash(MldsaParams params, const ByteArray *privkey, MldsaPreHash pre_hash, const ByteArray *hash,
        const ByteArray *ctx, const ByteArray *rnd, ByteArray **sign);
UAPKIC_EXPORT int mldsa_verify_hash(MldsaParams params, const ByteArray *pubkey, MldsaPreHash pre_hash, const ByteArray *hash,
        const ByteArray *ctx, const ByteArray *sign);

/**
 * Обчислює представлення повідомлення mu = H(H(pk, 64) || M', 64), де M' = 0 || len(ctx) || ctx || msg,
 * для підпису зовнішнього значення mu.
 *
 * @param pubkey відкритий ключ
 * @param msg повідомлення
 * @param ctx контекст, до 255 байтів, може бути NULL
 * @param mu представлення повідомлення, 64 байти
 * @return код помилки
 */
UAPKIC_EXPORT int mldsa_compute_mu(const ByteArray *pubkey, const ByteArray *msg, const ByteArray *ctx, ByteArray **mu);

/**
 * Формує та перевіряє підпис зовнішнього значення mu (64 байти).
 */
UAPKIC_EXPORT int mldsa_sign_mu(MldsaParams params, const ByteArray *privkey, const ByteArray *mu, const ByteArray *rnd,
        ByteArray **sign);
UAPKIC_EXPORT int mldsa_verify_mu(MldsaParams params, const ByteArray *pubkey, const ByteArray *mu, const ByteArray *sign);

/**
 * ML-DSA.Sign_internal та ML-DSA.Verify_internal над готовим M' (для перевірки на векторах).
 */
UAPKIC_EXPORT int mldsa_sign_internal(MldsaParams params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *rnd,
        ByteArray **sign);
UAPKIC_EXPORT int mldsa_verify_internal(MldsaParams params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *sign);

#ifdef  __cplusplus
}
#endif

#endif
