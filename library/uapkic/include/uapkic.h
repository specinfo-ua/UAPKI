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

#ifndef UAPKIC_H
#define UAPKIC_H

#include "drbg.h"
#include "des.h"
#include "aes.h"
#include "gost28147.h"
#include "dstu7624.h"
#include "dstu8845.h"
#include "ecdsa.h"
#include "entropy.h"
#include "sm2dsa.h"
#include "edwards.h"
#include "dstu9041.h"
#include "mldsa.h"
#include "slhdsa.h"
#include "mlkem.h"
#include "dstu9212.h"
#include "dstu8961.h"
#include "dstu4145.h"
#include "rsa.h"
#include "ec-default-params.h"
#include "sha1.h"
#include "sha2.h"
#include "sha3.h"
#include "sm3.h"
#include "gost34311.h"
#include "dstu7564.h"
#include "hash.h"
#include "hmac.h"
#include "pbkdf.h"
#include "hkdf.h"
#include "x963kdf.h"
#include "keywrap.h"
#include "paddings.h"
//#include "stacktrace.h"
#include "uapkic-errors.h"


#define SELF_TEST_ENTROPY_FAIL   0x00000001
#define SELF_TEST_DRBG_FAIL      0x00000002

#define SELF_TEST_DSTU7564_FAIL  0x00000004
#define SELF_TEST_GOST34311_FAIL 0x00000008
#define SELF_TEST_SHA1_FAIL      0x00000010
#define SELF_TEST_SHA2_FAIL      0x00000020
#define SELF_TEST_SHA3_FAIL      0x00000040
#define SELF_TEST_SM3_FAIL       0x00000100

#define SELF_TEST_DSTU4145_FAIL  0x00001000
#define SELF_TEST_ECDSA_FAIL     0x00002000
#define SELF_TEST_SM2DSA_FAIL    0x00020000
#define SELF_TEST_RSA_FAIL       0x00040000

#define SELF_TEST_HMAC_FAIL      0x00080000

/* Не пройдено самотест алгоритму, який не має власного біта (ML-DSA, ML-KEM, SLH-DSA, ДСТУ 9212,
   ДСТУ 8961 та подальші); який саме - повертає uapkic_self_test_state() */
#define SELF_TEST_OTHER_FAIL     0x00100000

#define SELF_TEST_DSTU7624_FAIL  0x01000000
#define SELF_TEST_GOST28147_FAIL 0x02000000
#define SELF_TEST_AES_FAIL       0x04000000
#define SELF_TEST_3DES_FAIL      0x08000000
#define SELF_TEST_DSTU8845_FAIL  0x10000000

#define SELF_TEST_KEY_WRAP_FAIL  0x20000000
#define SELF_TEST_PBKDF_FAIL     0x40000000

#define SELF_TEST_ECDH_FAIL      0x80000000

#ifdef  __cplusplus
extern "C" {
#endif

/* Стан самотесту алгоритму */
#define UAPKIC_SELF_TEST_NOT_RUN 0
#define UAPKIC_SELF_TEST_PASSED  1
#define UAPKIC_SELF_TEST_FAILED  2

/**
 * Ініціалізує ГПВП, виконує самотестування.
 *
 * Самотестування комбіноване: якщо self_test_status не NULL, усі самотести виконуються одразу;
 * якщо NULL - виконуються лише самотести джерела ентропії та ГПВП (з алгоритмами, на яких він
 * побудований), а самотест кожного іншого алгоритму виконується перед його першим використанням
 * або явним викликом uapkic_self_test().
 *
 * Стан помилки: поки самотест хоча б одного алгоритму не пройдено, жоден алгоритм не працює -
 * функції повертають RET_SELF_TEST_FAIL (функції, що повертають контекст, - NULL), ця функція теж.
 * Зі стану помилки виводить лише самотестування, яке виконано наново і пройдено повністю: ця
 * функція з self_test_status або uapkic_self_test().
 *
 * @param version повертає адресу константного рядка з версією бібліотеки, може бути NULL
 * @param self_test_status повертає результат самотестування (біти SELF_TEST_*_FAIL), може бути NULL
 * @return код помилки
 */
UAPKIC_EXPORT int uapkic_init(const char** version, uint32_t* self_test_status);

/**
 * Повертає версію бібліотеки
 *
 * @return адреса константного рядка з версією бібліотеки, наприклад "3.0.0-rc.1"
 */
UAPKIC_EXPORT const char* uapkic_version(void);

/**
 * Звільняє глобальний стан бібліотеки: затирає та звільняє стан ГПВП, звільняє кеш параметрів
 * еліптичних кривих і стеки помилок. Після виклику бібліотека залишається працездатною:
 * стан створюється знову при наступному використанні. Стан помилки самотестування не знімається.
 * Викликач гарантує, що під час виклику жоден інший потік не використовує бібліотеку.
 */
UAPKIC_EXPORT void uapkic_deinit(void);

/**
 * Виконує самотестування всіх алгоритмів (також тих, самотест яких уже виконувався).
 *
 * @return 0, якщо всі самотести пройдено, інакше - біти SELF_TEST_*_FAIL
 */
UAPKIC_EXPORT uint32_t uapkic_self_test(void);

/**
 * Повертає ознаку стану помилки: самотест хоча б одного алгоритму не пройдено, і жоден алгоритм
 * не працює, доки самотестування не буде виконано наново і пройдено повністю.
 *
 * @return 1 - стан помилки, 0 - ні
 */
UAPKIC_EXPORT int uapkic_self_test_failed(void);

/**
 * Повертає кількість самотестів (алгоритмів, що мають окремий самотест).
 */
UAPKIC_EXPORT size_t uapkic_self_test_count(void);

/**
 * Повертає стан самотесту за його номером.
 *
 * @param index номер самотесту, від 0 до uapkic_self_test_count() - 1
 * @param name повертає адресу константного рядка з назвою алгоритму, може бути NULL
 * @return UAPKIC_SELF_TEST_NOT_RUN, UAPKIC_SELF_TEST_PASSED або UAPKIC_SELF_TEST_FAILED
 */
UAPKIC_EXPORT int uapkic_self_test_state(size_t index, const char** name);

/**
 * Звільняє блок даних
 *
 * @param ptr блок даних
 */
UAPKIC_EXPORT void uapkic_free(void* ptr);

#ifdef  __cplusplus
}
#endif

#endif
