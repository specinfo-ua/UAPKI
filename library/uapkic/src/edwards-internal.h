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

#ifndef UAPKIC_EDWARDS_INTERNAL_H
#define UAPKIC_EDWARDS_INTERNAL_H

#include <stdbool.h>
#include "math-gfp-internal.h"

/*
 * Крива Едвардса a*x^2 + y^2 = 1 + d*x^2*y^2 над простим полем: a = -1 (edwards25519), 1 (edwards448),
 * 2 (ДСТУ 9041). Числа - масиви слів, молодше перше; точка - у проєктивних координатах (x/z, y/z),
 * нейтральна точка - (0, 1).
 */
#define ED_LEN WA_LEN_FROM_BITS(768)

typedef word_t Fe[ED_LEN];

typedef struct {
    Fe x, y, z;
} EdPoint;

typedef struct {
    GfpCtx *gfp;        /* поле */
    GfpCtx *gfq;        /* числа за модулем q (EdDSA) */
    Fe p;               /* модуль поля */
    Fe q;               /* порядок базової точки */
    Fe d;
    EdPoint base;
    int a;
    size_t len;         /* слів в елементі поля */
    size_t qlen;        /* слів у числі за модулем q (EdDSA: геш удвічі довший) */
    size_t blen;        /* байтів у ключі */
} EdCtx;

void fe_from_hex(const char *hex, word_t *out);
int fe_cmp(const word_t *a, const word_t *b);                   /* числа, заповнені до ED_LEN слів */
bool fe_equal(const EdCtx *c, const word_t *a, const word_t *b);    /* елементи поля: c->len слів */
bool fe_is_zero(const EdCtx *c, const word_t *a);
void fe_mul(const EdCtx *c, const word_t *a, const word_t *b, word_t *r);
void fe_add(const EdCtx *c, const word_t *a, const word_t *b, word_t *r);
void fe_sub(const EdCtx *c, const word_t *a, const word_t *b, word_t *r);
bool fe_inv(const EdCtx *c, const word_t *a, word_t *r);
void ed_mul(const EdCtx *c, const word_t *k, size_t bits, const EdPoint *p, EdPoint *r);

#endif
