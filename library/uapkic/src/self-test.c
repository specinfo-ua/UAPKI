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

#define FILE_MARKER "uapkic/self-test.c"

#include "uapkic.h"
#include "self-test-internal.h"
#include "pthread-internal.h"
#include "macros-internal.h"

/*
 * Комбіноване самотестування. Кожен алгоритм має свій самотест і стан: не виконувався,
 * виконується, пройдено, не пройдено. Самотест виконується або явно - усі разом
 * (uapkic_self_test(), uapkic_init() з self_test_status), або неявно - перед першим
 * використанням алгоритму (self_test_require() на вході в алгоритм).
 *
 * Стан помилки: поки самотест хоча б одного алгоритму не пройдено, не працює жоден алгоритм -
 * self_test_require() повертає RET_SELF_TEST_FAIL для кожного. Зі стану помилки виводить лише
 * самотестування, яке виконано наново і пройдено повністю (uapkic_self_test(), uapkic_init() з
 * self_test_status); uapkic_deinit() його не знімає.
 *
 * Самотести виконуються під одним м'ютексом; потік, що його тримає, позначено лічильником
 * вкладеності в локальній пам'яті потоку - так самотест може викликати алгоритм, який
 * перевіряється, і алгоритми, від яких той залежить (їх самотести виконуються вкладено).
 *
 * Стан "пройдено" ніколи не змінюється на "не виконувався" під час роботи (лише в
 * self_test_reset()): потік, який уже увійшов в алгоритм і тримає інший м'ютекс (наприклад,
 * ГПВП), не чекатиме на м'ютекс самотестування і взаємного блокування не виникне. З тієї ж
 * причини алгоритм, що працює під власним м'ютексом, перелічує в deps усе, чим користується,
 * і вимагає це до захоплення свого м'ютекса.
 *
 * Стан самотесту й ознаку стану помилки вхід в алгоритм читає без м'ютекса, тому їх читання
 * і запис атомарні (get(), set()).
 */

#if defined(_MSC_VER)
#define THREAD_LOCAL __declspec(thread)
#else
#define THREAD_LOCAL __thread
#endif

enum { NOT_RUN = UAPKIC_SELF_TEST_NOT_RUN, PASSED = UAPKIC_SELF_TEST_PASSED, FAILED = UAPKIC_SELF_TEST_FAILED, RUNNING = 3 };

#define MAX_DEPS 3

typedef struct {
    const char* name;
    int (*test)(void);
    uint32_t fail_flag;             /* біт у результаті uapkic_self_test() */
    int deps[MAX_DEPS];             /* самотести, які мають бути пройдені раніше; -1 - немає */
    volatile int state;
} SelfTest;

/* Порядок - як у SelfTestId */
static SelfTest tests[SELF_TEST_ID_COUNT] = {
    { "ENTROPY", entropy_self_test, SELF_TEST_ENTROPY_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "DRBG", drbg_self_test, SELF_TEST_DRBG_FAIL, { SELF_TEST_ID_ENTROPY, SELF_TEST_ID_SHA2, SELF_TEST_ID_HMAC }, NOT_RUN },
    { "DSTU7564", dstu7564_self_test, SELF_TEST_DSTU7564_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "GOST34311", gost34311_self_test, SELF_TEST_GOST34311_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "SHA1", sha1_self_test, SELF_TEST_SHA1_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "SHA2", sha2_self_test, SELF_TEST_SHA2_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "SHA3", sha3_self_test, SELF_TEST_SHA3_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "SM3", sm3_self_test, SELF_TEST_SM3_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "HMAC", hmac_self_test, SELF_TEST_HMAC_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "DSTU4145", dstu4145_self_test, SELF_TEST_DSTU4145_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "ECDSA", ecdsa_self_test, SELF_TEST_ECDSA_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "SM2DSA", sm2dsa_self_test, SELF_TEST_SM2DSA_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "EDDSA", eddsa_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "DSTU9041", dstu9041_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "RSA", rsa_self_test, SELF_TEST_RSA_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "DSTU7624", dstu7624_self_test, SELF_TEST_DSTU7624_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "GOST28147", gost28147_self_test, SELF_TEST_GOST28147_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "AES", aes_self_test, SELF_TEST_AES_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "3DES", des3_self_test, SELF_TEST_3DES_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "DSTU8845", dstu8845_self_test, SELF_TEST_DSTU8845_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "KEY_WRAP", key_wrap_self_test, SELF_TEST_KEY_WRAP_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "PBKDF", pbkdf_self_test, SELF_TEST_PBKDF_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "ECDH", ec_dh_self_test, SELF_TEST_ECDH_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "MLDSA", mldsa_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "MLKEM", mlkem_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "DSTU9212", dstu9212_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "DSTU8961", dstu8961_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "SLHDSA", slhdsa_self_test, SELF_TEST_OTHER_FAIL, { SELF_TEST_ID_SHA2, SELF_TEST_ID_SHA3, SELF_TEST_ID_HMAC }, NOT_RUN },
    { "HKDF", hkdf_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN },
    { "X963_KDF", x963_kdf_self_test, SELF_TEST_OTHER_FAIL, { -1, -1, -1 }, NOT_RUN }
};

static pthread_mutex_t self_test_mutex = PTHREAD_MUTEX_INITIALIZER;
static THREAD_LOCAL int depth = 0;  /* > 0: цей потік тримає self_test_mutex */
static volatile int failed = 0;     /* стан помилки: самотест хоча б одного алгоритму не пройдено */

static int get(const volatile int* value)
{
#if defined(_MSC_VER)
    return *value;
#else
    return __atomic_load_n(value, __ATOMIC_ACQUIRE);
#endif
}

static void set(volatile int* value, int state)
{
#if defined(_MSC_VER)
    *value = state;
#else
    __atomic_store_n(value, state, __ATOMIC_RELEASE);
#endif
}

/* Виконує самотест зі стану "не виконувався"; м'ютекс тримає цей потік */
static int run(SelfTestId id)
{
    int ret = RET_OK;
    int i;

    set(&tests[id].state, RUNNING);
    for (i = 0; (i < MAX_DEPS) && (ret == RET_OK); i++) {
        if (tests[id].deps[i] >= 0) {
            ret = self_test_require((SelfTestId)tests[id].deps[i]);
        }
    }
    if (ret == RET_OK) {
        ret = tests[id].test();
    }
    if (ret != RET_OK) {
        set(&failed, 1);
    }
    set(&tests[id].state, (ret == RET_OK) ? PASSED : FAILED);
    return (ret == RET_OK) ? RET_OK : RET_SELF_TEST_FAIL;
}

int self_test_require(SelfTestId id)
{
    int ret;
    int state;

    if ((int)id < 0 || id >= SELF_TEST_ID_COUNT) {
        return RET_INVALID_PARAM;
    }

    state = get(&tests[id].state);
    if (depth > 0) {
        /* Виклик із самотесту: алгоритм, що перевіряється, працює; інший - перевіряється вкладено */
        if (state == NOT_RUN) {
            return run(id);
        }
        return (state == FAILED) ? RET_SELF_TEST_FAIL : RET_OK;
    }

    /* Стан помилки: не працює жоден алгоритм */
    if (get(&failed)) {
        return RET_SELF_TEST_FAIL;
    }
    if (state == PASSED) {
        return RET_OK;
    }

    pthread_mutex_lock(&self_test_mutex);
    depth = 1;
    if (get(&failed)) {
        ret = RET_SELF_TEST_FAIL;
    }
    else {
        ret = (get(&tests[id].state) == NOT_RUN) ? run(id) : RET_OK;
    }
    depth = 0;
    pthread_mutex_unlock(&self_test_mutex);

    return ret;
}

/* Виконує всі самотести наново - також ті, що вже пройдені або не пройдені раніше */
static int self_test_run_all(void)
{
    int ret = RET_OK;
    int i;

    if (depth > 0) {
        return RET_INVALID_CTX;
    }

    pthread_mutex_lock(&self_test_mutex);
    depth = 1;
    /* Не пройдені раніше виконуються наново з початку */
    for (i = 0; i < SELF_TEST_ID_COUNT; i++) {
        if (get(&tests[i].state) == FAILED) {
            set(&tests[i].state, NOT_RUN);
        }
    }
    for (i = 0; i < SELF_TEST_ID_COUNT; i++) {
        if (get(&tests[i].state) == NOT_RUN) {
            (void)run((SelfTestId)i);
        }
        else if (get(&tests[i].state) == PASSED) {
            /* Повторна перевірка: стан лишається "пройдено", доки тест не дасть помилку */
            if (tests[i].test() != RET_OK) {
                set(&tests[i].state, FAILED);
            }
        }
        if (get(&tests[i].state) != PASSED) {
            ret = RET_SELF_TEST_FAIL;
        }
    }
    /* Зі стану помилки виводить лише самотестування, пройдене повністю */
    set(&failed, ret != RET_OK);
    depth = 0;
    pthread_mutex_unlock(&self_test_mutex);

    return ret;
}

int self_test_check(ByteArray **actual, const ByteArray *expected)
{
    int ret = RET_OK;

    if (ba_cmp(*actual, expected) != 0) {
        SET_ERROR(RET_SELF_TEST_FAIL);
    }

cleanup:

    ba_free(*actual);
    *actual = NULL;

    return ret;
}

void self_test_reset(void)
{
    int i;

    pthread_mutex_lock(&self_test_mutex);
    for (i = 0; i < SELF_TEST_ID_COUNT; i++) {
        if (get(&tests[i].state) != FAILED) {
            set(&tests[i].state, NOT_RUN);
        }
    }
    pthread_mutex_unlock(&self_test_mutex);
}

uint32_t uapkic_self_test(void)
{
    uint32_t test_status = 0;
    int i;

    (void)self_test_run_all();
    for (i = 0; i < SELF_TEST_ID_COUNT; i++) {
        if (get(&tests[i].state) != PASSED) {
            test_status |= tests[i].fail_flag;
        }
    }

    return test_status;
}

int uapkic_self_test_failed(void)
{
    return get(&failed);
}

size_t uapkic_self_test_count(void)
{
    return SELF_TEST_ID_COUNT;
}

int uapkic_self_test_state(size_t index, const char** name)
{
    int state;

    if (index >= SELF_TEST_ID_COUNT) {
        if (name) {
            *name = NULL;
        }
        return UAPKIC_SELF_TEST_NOT_RUN;
    }

    if (name) {
        *name = tests[index].name;
    }
    state = get(&tests[index].state);
    return (state == RUNNING) ? UAPKIC_SELF_TEST_NOT_RUN : state;
}
