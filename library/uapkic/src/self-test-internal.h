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

#ifndef UAPKIC_SELF_TEST_INTERNAL_H
#define UAPKIC_SELF_TEST_INTERNAL_H

#include <stddef.h>

#include "byte-array-internal.h"
#include "uapkic-errors.h"

#ifdef  __cplusplus
extern "C" {
#endif

/* Ідентифікатори самотестів. Порядок збігається з таблицею в self-test.c та з індексами
   uapkic_self_test_state(). */
typedef enum {
    SELF_TEST_ID_ENTROPY = 0,
    SELF_TEST_ID_DRBG,
    SELF_TEST_ID_DSTU7564,
    SELF_TEST_ID_GOST34311,
    SELF_TEST_ID_SHA1,
    SELF_TEST_ID_SHA2,
    SELF_TEST_ID_SHA3,
    SELF_TEST_ID_SM3,
    SELF_TEST_ID_HMAC,
    SELF_TEST_ID_DSTU4145,
    SELF_TEST_ID_ECDSA,
    SELF_TEST_ID_SM2DSA,
    SELF_TEST_ID_EDDSA,
    SELF_TEST_ID_DSTU9041,
    SELF_TEST_ID_RSA,
    SELF_TEST_ID_DSTU7624,
    SELF_TEST_ID_GOST28147,
    SELF_TEST_ID_AES,
    SELF_TEST_ID_DES3,
    SELF_TEST_ID_DSTU8845,
    SELF_TEST_ID_KEY_WRAP,
    SELF_TEST_ID_PBKDF,
    SELF_TEST_ID_ECDH,
    SELF_TEST_ID_MLDSA,
    SELF_TEST_ID_MLKEM,
    SELF_TEST_ID_DSTU9212,
    SELF_TEST_ID_DSTU8961,
    SELF_TEST_ID_SLHDSA,
    SELF_TEST_ID_HKDF,
    SELF_TEST_ID_X963_KDF,
    SELF_TEST_ID_COUNT
} SelfTestId;

/**
 * Гарантує, що самотест алгоритму пройдено: якщо він ще не виконувався - виконує його
 * (один раз, інші потоки чекають на результат). Викликається на вході в алгоритм.
 * Поки самотест хоча б одного алгоритму не пройдено, повертає RET_SELF_TEST_FAIL для кожного.
 *
 * @param id ідентифікатор самотесту
 * @return RET_OK або RET_SELF_TEST_FAIL
 */
int self_test_require(SelfTestId id);

/**
 * Скидає стан пройдених самотестів у "не виконувався"; не пройдені лишаються не пройденими,
 * стан помилки не знімається. Викликач гарантує, що жоден інший потік у цей час не використовує
 * бібліотеку.
 */
void self_test_reset(void);

/*
 * Самотест кожного алгоритму - в окремому файлі self-test/<алгоритм>.inc. Його підключає сам файл алгоритму
 * останнім рядком, тому функції, потрібні лише тестам, лишаються static.
 *
 * Приклади записуються як сталі ByteArray на рівні файлу.
 */
#define TEST_DATA(...)  { (uint8_t *)(const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ }) }
#define TEST_NO_DATA    { NULL, 0 }

/**
 * Порівнює обчислене значення з прикладом і звільняє його (*actual стає NULL).
 *
 * @return RET_OK або RET_SELF_TEST_FAIL
 */
int self_test_check(ByteArray **actual, const ByteArray *expected);

/* Самотести алгоритмів; RET_OK - пройдено */
int entropy_self_test(void);
int drbg_self_test(void);
int dstu7564_self_test(void);
int gost34311_self_test(void);
int sha1_self_test(void);
int sha2_self_test(void);
int sha3_self_test(void);
int sm3_self_test(void);
int hmac_self_test(void);
int dstu4145_self_test(void);
int ecdsa_self_test(void);
int sm2dsa_self_test(void);
int eddsa_self_test(void);
int dstu9041_self_test(void);
int rsa_self_test(void);
int dstu7624_self_test(void);
int gost28147_self_test(void);
int aes_self_test(void);
int des3_self_test(void);
int dstu8845_self_test(void);
int key_wrap_self_test(void);
int pbkdf_self_test(void);
int ec_dh_self_test(void);
int mldsa_self_test(void);
int mlkem_self_test(void);
int dstu9212_self_test(void);
int dstu8961_self_test(void);
int slhdsa_self_test(void);
int hkdf_self_test(void);
int x963_kdf_self_test(void);

#ifdef  __cplusplus
}
#endif

#endif
