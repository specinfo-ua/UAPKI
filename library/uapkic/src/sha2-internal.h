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

#ifndef UAPKIC_SHA2_INTERNAL_H
#define UAPKIC_SHA2_INTERNAL_H

#include "sha2.h"

#define SHA256_BLOCK_SIZE  (512 >> 3)
#define SHA512_BLOCK_SIZE  (1024 >> 3)

struct Sha256Ctx_st {
    uint64_t tot_len;
    size_t len;
    uint8_t block[SHA256_BLOCK_SIZE << 1];
    uint32_t h[8];
};

struct Sha512Ctx_st {
    uint64_t tot_len[2];
    size_t len;
    uint8_t block[SHA512_BLOCK_SIZE << 1];
    uint64_t h[8];
};

typedef struct Sha256Ctx_st Sha224Ctx;
typedef struct Sha256Ctx_st Sha256Ctx;
typedef struct Sha512Ctx_st Sha384Ctx;
typedef struct Sha512Ctx_st Sha512Ctx;

/* SHA-2 у пам'яті викликача: без виділення пам'яті, тож без відмов під час гешування */
struct Sha2Ctx_st {
    Sha2Variant variant;
    union {
        Sha224Ctx ctx224;
        Sha256Ctx ctx256;
        Sha384Ctx ctx384;
        Sha512Ctx ctx512;
    } type;
};

int sha2_init(Sha2Ctx *ctx, Sha2Variant variant);

/* Записує геш і готує контекст до наступного повідомлення */
void sha2_final_to(Sha2Ctx *ctx, uint8_t *digest);

#endif
