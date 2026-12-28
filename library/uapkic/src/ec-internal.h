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

#ifndef UAPKIC_EC_INTERNAL_H
#define UAPKIC_EC_INTERNAL_H

#include <stdint.h>
#include <stdbool.h>

#include "byte-array.h"
#include "word-internal.h"
#include "ec.h"
#include "math-ec-point-internal.h"
#include "math-int-internal.h"
#include "math-ec2m-internal.h"
#include "math-ecp-internal.h"

#ifdef  __cplusplus
extern "C" {
#endif

typedef struct EcParamsCtx_st EcParamsCtx;
typedef struct EcPrecomp_st EcPrecomp;

struct EcParamsCtx_st {
    volatile long ref_count;        /* Кількість власників */
    EcFieldType ec_field;           /* Тип основного поля (просте чи розширене) */
    ECPoint* p;                     /* Базова точка (генератор підгрупи) */
    WordArray* n;                   /* Порядок підгрупи групи точок еліптичної кривої. */
    GfpCtx* gfn;                    /* Арифметика за модулем n */
    EcGfpCtx* ecp;                  /* Параметри простого поля */
    EcGf2mCtx* ec2m;                /* Параметри розширеного поля */
    bool is_onb;                    /* Чи є формат подання у розширеному полі ОНБ */
    size_t m;                       /* Степінь основного поля (ОНБ) */
    WordArray** to_pb;              /* Матриця перетворення елемента з ОНБ у ПБ */
    WordArray** to_onb;             /* Матриця перетворення елемента з ПБ у ОНБ */
    EcPrecomp* base;                /* Таблиця кратних базової точки */
};

/* Контекст має або особистий ключ (для формування підпису), або відкритий (для перевірки) */
struct EcCtx_st {
    EcParamsCtx* params;            /* Параметри еліптичної кривої */
    WordArray* priv_key;            /* Особистий ключ */
    EcPrecomp* pub_key;             /* Таблиця кратних відкритого ключа */
};

/* Довжина координати точки в словах і в байтах */
static inline size_t ec_field_len(const EcParamsCtx* params)
{
    return (params->ec_field == EC_FIELD_PRIME) ? params->ecp->len : params->ec2m->len;
}

static inline size_t ec_field_bytes(const EcParamsCtx* params)
{
    return (params->ec_field == EC_FIELD_PRIME) ? (int_bit_len(params->ecp->gfp->p) + 7) / 8 : (params->m + 7) / 8;
}

void ec_params_free_default(void);

const int *get_defaut_f_onb(size_t m);

int init_onb_params(EcParamsCtx *params, size_t m);

/**
 * Перетворює елемент з ОНБ у ПБ.
 *
 * @param params параметри
 * @param x елемент поля
 */
int onb_to_pb(const EcParamsCtx *params, WordArray *x);

/**
 * Виконує перетворення елемента поля GF(2^m) з ПБ у ОНБ.
 *
 * @param params параметри криптосистеми
 * @param x елемент поля
 */
int pb_to_onb(const EcParamsCtx *params, WordArray *x);

int ec2m_decompress_point_core(const EcParamsCtx* params, const ByteArray* x, int compressed_y, ByteArray** x_out, ByteArray** y_out);

int public_key_to_ec_point(const EcParamsCtx* params, const ByteArray* qx, const ByteArray* qy, ECPoint** q);

/**
 * Генерує особистий ключ для будь-якого алгоритму підпису або Д-Х на ЕК.
 *
 * @param ctx контекст ЕК
 * @param d особистий ключ
 * @return код помилки
 */
int ec_generate_privkey(const EcCtx* ctx, ByteArray** d);

/* Відкритий ключ d * P; числа - старшим байтом уперед */
int ec_calc_pubkey(const EcCtx* ctx, const ByteArray* d, ByteArray** qx, ByteArray** qy);

#ifdef  __cplusplus
}
#endif

#endif
