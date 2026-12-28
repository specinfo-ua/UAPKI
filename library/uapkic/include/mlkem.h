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

#ifndef UAPKIC_MLKEM_H
#define UAPKIC_MLKEM_H

#include "byte-array.h"

#ifdef  __cplusplus
extern "C" {
#endif

/**
 * ML-KEM, механізм інкапсуляції ключів на модульних решітках згідно з FIPS 203.
 *
 * Особистий ключ існує у двох формах: початкове значення (seed, 64 байти: d || z) та
 * розгорнутий ключ декапсуляції (dk за FIPS 203). Операції приймають розгорнутий ключ;
 * з початкового значення його дає mlkem_keypair_from_seed().
 */
typedef enum {
    MLKEM_512 = 1,
    MLKEM_768 = 2,
    MLKEM_1024 = 3
} MlkemParams;

#define MLKEM_SEED_SIZE     64
#define MLKEM_SECRET_SIZE   32
#define MLKEM_MSG_SIZE      32

UAPKIC_EXPORT size_t mlkem_privkey_size(MlkemParams params);

/**
 * Генерує початкове значення особистого ключа (64 випадкові байти, d || z).
 *
 * @param seed початкове значення
 * @return код помилки
 */
UAPKIC_EXPORT int mlkem_generate_seed(ByteArray **seed);

/**
 * Формує пару ключів з початкового значення (ML-KEM.KeyGen_internal).
 *
 * @param params набір параметрів
 * @param seed початкове значення, 64 байти (d || z)
 * @param privkey ключ декапсуляції, може бути NULL
 * @param pubkey ключ інкапсуляції, може бути NULL
 * @return код помилки
 */
UAPKIC_EXPORT int mlkem_keypair_from_seed(MlkemParams params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey);

/**
 * Перевіряє ключ інкапсуляції: розмір і те, що всі коефіцієнти менші за модуль (FIPS 203, 7.2).
 *
 * @return RET_OK або RET_INVALID_PUBLIC_KEY
 */
UAPKIC_EXPORT int mlkem_check_pubkey(MlkemParams params, const ByteArray *pubkey);

/**
 * Перевіряє ключ декапсуляції: розмір і геш вкладеного ключа інкапсуляції (FIPS 203, 7.3).
 *
 * @return RET_OK або RET_INVALID_PRIVATE_KEY
 */
UAPKIC_EXPORT int mlkem_check_privkey(MlkemParams params, const ByteArray *privkey);

/**
 * Повертає ключ інкапсуляції, вкладений у ключ декапсуляції.
 */
UAPKIC_EXPORT int mlkem_get_pubkey(MlkemParams params, const ByteArray *privkey, ByteArray **pubkey);

/**
 * Інкапсуляція (ML-KEM.Encaps): спільний секрет і шифротекст для власника ключа.
 *
 * @param params набір параметрів
 * @param pubkey ключ інкапсуляції
 * @param msg 32 байти випадковості; NULL - генеруються бібліотекою
 * @param ciphertext шифротекст
 * @param secret спільний секрет, 32 байти
 * @return код помилки
 */
UAPKIC_EXPORT int mlkem_encapsulate(MlkemParams params, const ByteArray *pubkey, const ByteArray *msg,
        ByteArray **ciphertext, ByteArray **secret);

/**
 * Декапсуляція (ML-KEM.Decaps): спільний секрет за шифротекстом. Для зміненого шифротексту
 * повертається інше, псевдовипадкове значення (неявна відмова), а не помилка.
 *
 * @param params набір параметрів
 * @param privkey ключ декапсуляції
 * @param ciphertext шифротекст
 * @param secret спільний секрет, 32 байти
 * @return код помилки
 */
UAPKIC_EXPORT int mlkem_decapsulate(MlkemParams params, const ByteArray *privkey, const ByteArray *ciphertext, ByteArray **secret);

#ifdef  __cplusplus
}
#endif

#endif
