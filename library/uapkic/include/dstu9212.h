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

#ifndef UAPKIC_DSTU9212_H
#define UAPKIC_DSTU9212_H

#include "byte-array.h"

#ifdef  __cplusplus
extern "C" {
#endif

/**
 * ДСТУ 9212:2023 "Вершина" - електронний підпис на алгебраїчних решітках з відхиленнями.
 * Геш-функція - ДСТУ 7564, генератор псевдовипадкової послідовності - ДСТУ 8845.
 *
 * Особистий ключ існує у двох формах: початкове значення (seed: rho || rho1 || key, три рядки
 * по dstu9212_seed_size() / 3 байтів) та повний ключ (sk за стандартом). Операції приймають
 * повний ключ; з початкового значення його дає dstu9212_keypair_from_seed().
 */
typedef enum {
    DSTU9212_128_64 = 1,
    DSTU9212_256_128 = 2,
    DSTU9212_384_192 = 3,
    DSTU9212_512_256 = 4
} Dstu9212Params;

/**
 * Розміри початкового значення, відкритого ключа, особистого ключа, підпису та випадкової
 * складової підпису.
 *
 * @param params режим
 * @return розмір у байтах, 0 для невідомого режиму
 */
UAPKIC_EXPORT size_t dstu9212_seed_size(Dstu9212Params params);
UAPKIC_EXPORT size_t dstu9212_pubkey_size(Dstu9212Params params);
UAPKIC_EXPORT size_t dstu9212_privkey_size(Dstu9212Params params);
UAPKIC_EXPORT size_t dstu9212_signature_size(Dstu9212Params params);
UAPKIC_EXPORT size_t dstu9212_rnd_size(Dstu9212Params params);

/**
 * Генерує початкове значення особистого ключа.
 *
 * @param params режим
 * @param seed початкове значення
 * @return код помилки
 */
UAPKIC_EXPORT int dstu9212_generate_seed(Dstu9212Params params, ByteArray **seed);

/**
 * Формує пару ключів з початкового значення (ds_gen_key, 6.2.3).
 *
 * @param params режим
 * @param seed початкове значення: rho || rho1 || key
 * @param privkey особистий ключ, може бути NULL
 * @param pubkey відкритий ключ, може бути NULL
 * @return код помилки
 */
UAPKIC_EXPORT int dstu9212_keypair_from_seed(Dstu9212Params params, const ByteArray *seed, ByteArray **privkey, ByteArray **pubkey);

/**
 * Обчислює відкритий ключ за особистим і перевіряє, що особистий ключ узгоджений
 * (геш відкритого ключа в ньому збігається з обчисленим).
 *
 * @return код помилки, RET_INVALID_PRIVATE_KEY для неузгодженого ключа
 */
UAPKIC_EXPORT int dstu9212_get_pubkey(Dstu9212Params params, const ByteArray *privkey, ByteArray **pubkey);

/**
 * Формує підпис (ds_sign, 7.1).
 *
 * @param params режим
 * @param privkey особистий ключ
 * @param msg повідомлення
 * @param rnd випадкова складова, dstu9212_rnd_size() байтів; NULL - генерується бібліотекою;
 *            порожній масив - детермінований варіант підпису (варіант 0)
 * @param sign підпис
 * @return код помилки
 */
UAPKIC_EXPORT int dstu9212_sign(Dstu9212Params params, const ByteArray *privkey, const ByteArray *msg, const ByteArray *rnd,
        ByteArray **sign);

/**
 * Перевіряє підпис (ds_verify, 8.1).
 *
 * @return RET_OK, RET_VERIFY_FAILED або код помилки
 */
UAPKIC_EXPORT int dstu9212_verify(Dstu9212Params params, const ByteArray *pubkey, const ByteArray *msg, const ByteArray *sign);

/**
 * Розмір представлення повідомлення mu: 32, 64, 96 або 128 байтів за режимом.
 *
 * @return розмір у байтах, 0 для невідомого режиму
 */
UAPKIC_EXPORT size_t dstu9212_mu_size(Dstu9212Params params);

/**
 * Обчислює представлення повідомлення mu = hash(hash(pk) || msg) (крок 3 ds_sign, кроки 4, 5
 * ds_verify) для підпису зовнішнього значення mu.
 *
 * @param params режим
 * @param pubkey відкритий ключ
 * @param msg повідомлення
 * @param mu представлення повідомлення, dstu9212_mu_size() байтів
 * @return код помилки
 */
UAPKIC_EXPORT int dstu9212_compute_mu(Dstu9212Params params, const ByteArray *pubkey, const ByteArray *msg, ByteArray **mu);

/**
 * Формує та перевіряє підпис зовнішнього значення mu; підпис той самий, що й для повідомлення.
 */
UAPKIC_EXPORT int dstu9212_sign_mu(Dstu9212Params params, const ByteArray *privkey, const ByteArray *mu, const ByteArray *rnd,
        ByteArray **sign);
UAPKIC_EXPORT int dstu9212_verify_mu(Dstu9212Params params, const ByteArray *pubkey, const ByteArray *mu, const ByteArray *sign);

#ifdef  __cplusplus
}
#endif

#endif
