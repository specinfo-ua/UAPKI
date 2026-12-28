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

#ifndef UAPKIC_DSTU9041_H
#define UAPKIC_DSTU9041_H

#include "byte-array.h"

#ifdef  __cplusplus
extern "C" {
#endif

/*
 * ДСТУ 9041:2020. Шифрування коротких повідомлень на скручених кривих Едвардса x^2 + 2y^2 = 1 + d x^2 y^2.
 * Числа - рядки байтів, старший перший, довжиною l(p) / 8; відкритий ключ - x || y; повідомлення - цілі байти.
 */
typedef enum {
    DSTU9041_E256_1 = 1,
    DSTU9041_E256_2 = 2,
    DSTU9041_E256_3 = 3,
    DSTU9041_E256_4 = 4,
    DSTU9041_E256_5 = 5,
    DSTU9041_E384_1 = 6,
    DSTU9041_E384_2 = 7,
    DSTU9041_E384_3 = 8,
    DSTU9041_E384_4 = 9,
    DSTU9041_E384_5 = 10,
    DSTU9041_E512_1 = 11,
    DSTU9041_E512_2 = 12,
    DSTU9041_E512_3 = 13,
    DSTU9041_E512_4 = 14,
    DSTU9041_E512_5 = 15,
    DSTU9041_E768_1 = 16,
    DSTU9041_E768_2 = 17,
    DSTU9041_E768_3 = 18,
    DSTU9041_E768_4 = 19,
    DSTU9041_E768_5 = 20
} Dstu9041Params;

/** Довжина числа і особистого ключа в байтах (32, 48, 64, 96); 0 для невідомої кривої */
UAPKIC_EXPORT size_t dstu9041_key_size(Dstu9041Params params);
/** Найбільша довжина повідомлення в байтах (25, 37, 53, 77) */
UAPKIC_EXPORT size_t dstu9041_max_msg_size(Dstu9041Params params);

UAPKIC_EXPORT int dstu9041_generate_privkey(Dstu9041Params params, ByteArray **e);
UAPKIC_EXPORT int dstu9041_get_pubkey(Dstu9041Params params, const ByteArray *e, ByteArray **q);
/** Відкритий ключ - точка кривої порядку n */
UAPKIC_EXPORT int dstu9041_check_pubkey(Dstu9041Params params, const ByteArray *q);

UAPKIC_EXPORT int dstu9041_encrypt(Dstu9041Params params, const ByteArray *q, const ByteArray *msg, ByteArray **ct);
/** Зашифрування із заданим разовим ключем eps - для контрольних прикладів */
UAPKIC_EXPORT int dstu9041_encrypt_eps(Dstu9041Params params, const ByteArray *q, const ByteArray *msg, const ByteArray *eps,
        ByteArray **ct);
/** RET_INVALID_MAC для шифротексту, який стандарт називає неправильним */
UAPKIC_EXPORT int dstu9041_decrypt(Dstu9041Params params, const ByteArray *e, const ByteArray *ct, ByteArray **msg);

#ifdef  __cplusplus
}
#endif

#endif
