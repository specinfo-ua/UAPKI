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

#ifndef UAPKIC_DSTU8961_H
#define UAPKIC_DSTU8961_H

#include "byte-array.h"

#ifdef  __cplusplus
extern "C" {
#endif

/**
 * ДСТУ 8961:2019 "Скеля" - асиметричне шифрування та інкапсуляція ключів на алгебраїчних
 * решітках (кільце (Z/q)[x] / (x^n - x - 1)). Геш-функція - ДСТУ 7564, генератор
 * псевдовипадкової послідовності - ДСТУ 8845.
 *
 * Особистий ключ існує у двох формах: початкове значення (seed: ключ і синхропосилка
 * генератора, з якого виробляються поліноми ключа) та повний ключ (R3OS(F) || h).
 * Операції приймають повний ключ; з початкового значення його дає dstu8961_keypair_from_seed().
 */
typedef enum {
    DSTU8961_256_128 = 1,
    DSTU8961_384_192 = 2,
    DSTU8961_512_256 = 3
} Dstu8961Params;

/**
 * Параметри механізму (таблиця 7.4), для яких стандарт наводить лише тестові значення:
 * ідентифікатор методу та стале повідомлення протоколу інкапсуляції. NULL замість вказівника
 * на цю структуру - тестові значення стандарту.
 */
typedef struct {
    uint8_t oid[3];
    const uint8_t *m_kem;
    size_t m_kem_len;
} Dstu8961Mech;

/**
 * Розміри: початкового значення, відкритого ключа, особистого ключа, шифротексту, результату
 * інкапсуляції, найдовшого повідомлення, випадкового рядка b та найдовшого ключа сесії.
 *
 * @param params режим
 * @return розмір у байтах, 0 для невідомого режиму
 */
UAPKIC_EXPORT size_t dstu8961_seed_size(Dstu8961Params params);
UAPKIC_EXPORT size_t dstu8961_pubkey_size(Dstu8961Params params);
UAPKIC_EXPORT size_t dstu8961_privkey_size(Dstu8961Params params);
UAPKIC_EXPORT size_t dstu8961_ciphertext_size(Dstu8961Params params);
UAPKIC_EXPORT size_t dstu8961_kem_size(Dstu8961Params params);
UAPKIC_EXPORT size_t dstu8961_max_msg_size(Dstu8961Params params);
UAPKIC_EXPORT size_t dstu8961_rnd_size(Dstu8961Params params);

/**
 * Генерує початкове значення особистого ключа.
 */
UAPKIC_EXPORT int dstu8961_generate_seed(Dstu8961Params params, ByteArray **seed);

/**
 * Формує пару ключів з початкового значення (GenKeys, 7.1.2.4).
 *
 * @param params режим
 * @param seed початкове значення: ключ генератора (32 байти для режиму 1, 64 - для режимів 2, 3)
 *             та синхропосилка (32 байти), у порядку, в якому їх друкують приклади стандарту
 * @param privkey особистий ключ, може бути NULL
 * @param pubkey відкритий ключ, може бути NULL
 * @return код помилки
 */
UAPKIC_EXPORT int dstu8961_keypair_from_seed(Dstu8961Params params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey);

/**
 * Повертає відкритий ключ, вкладений в особистий.
 */
UAPKIC_EXPORT int dstu8961_get_pubkey(Dstu8961Params params, const ByteArray *privkey, ByteArray **pubkey);

/**
 * Зашифрування (Encrypt, 7.2).
 *
 * @param params режим
 * @param mech параметри механізму або NULL
 * @param pubkey відкритий ключ; ключ з нулів - RET_INVALID_PUBLIC_KEY
 * @param msg повідомлення, не довше за dstu8961_max_msg_size()
 * @param rnd випадковий рядок b, dstu8961_rnd_size() байтів; NULL - генерується бібліотекою.
 *            Заданий рядок може не підійти (крок 17) - тоді RET_INVALID_PARAM, слід узяти інший
 * @param ciphertext шифротекст
 * @return код помилки
 */
UAPKIC_EXPORT int dstu8961_encrypt(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *pubkey,
        const ByteArray *msg, const ByteArray *rnd, ByteArray **ciphertext);

/**
 * Розшифрування (Decrypt, 7.3).
 *
 * @return RET_OK; RET_VERIFY_FAILED для будь-якого неправильного шифротексту
 */
UAPKIC_EXPORT int dstu8961_decrypt(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *privkey,
        const ByteArray *ciphertext, ByteArray **msg);

/**
 * Інкапсуляція ключа (CodeKem, 8.4).
 *
 * @param rnd випадковий рядок b або NULL (див. dstu8961_encrypt)
 * @param secret_len довжина ключа сесії, не більша за dstu8961_rnd_size()
 * @param kem результат інкапсуляції
 * @param secret ключ сесії
 */
UAPKIC_EXPORT int dstu8961_encapsulate(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *pubkey,
        const ByteArray *rnd, size_t secret_len, ByteArray **kem, ByteArray **secret);

/**
 * Декапсуляція ключа (DecodeKem, 8.6).
 *
 * @return RET_OK; RET_VERIFY_FAILED для будь-якого неправильного результату інкапсуляції
 */
UAPKIC_EXPORT int dstu8961_decapsulate(Dstu8961Params params, const Dstu8961Mech *mech, const ByteArray *privkey,
        const ByteArray *kem, size_t secret_len, ByteArray **secret);

#ifdef  __cplusplus
}
#endif

#endif
