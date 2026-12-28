/*
 * Copyright (c) 2021, The UAPKI Project Authors.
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


#ifndef ISO_15946_H
#define ISO_15946_H

#include "uapkic.h"
#include "cm-export.h"

#ifdef __cplusplus
extern "C" {
#endif


/**
* Повертає закодований SharedInfo. (rfc3278, $8.2)
*
* @param oid            ідентифікатор алгоритму
* @param baEntityInfo   64-байтний масив випадкових чисел
* @param keySize
* @param baEncoded
*/
int iso15946_encode_sharedinfo (
    const char* oid,
    const ByteArray* baEntityInfo,
    const int keySize,
    ByteArray** baEncoded
);

//  The hash of a key agreement scheme with a KDF: the national ones, dhSinglePass-(std|cofactor)DH-sha*kdf-scheme
//  (RFC 5753, 7.1.4) and dhSinglePass-stdDH-hkdf-sha*-scheme (RFC 8418, 7); HASH_ALG_UNDEFINED if the scheme is not
//  supported
HashAlg iso15946_hash_from_oid_dhkdf (
    const char* oid,
    bool* withCofactor
);

//  A scheme with HKDF (RFC 8418)
bool iso15946_is_hkdf (
    const char* oidDhKdf
);

//  The length of the key-encryption key of a key wrap algorithm, bytes; 0 if it is not supported
size_t iso15946_kek_size (
    const char* oidWrapAlgo
);

//  The key-encryption key: the KDF of the scheme oidDhKdf for the shared secret baZx
int iso15946_generate_secretc (
    const char* oidDhKdf,
    const char* oidWrapAlgo,
    const ByteArray* baEntityInfo,
    const ByteArray* baZx,
    ByteArray** baSecret
);


#ifdef __cplusplus
}
#endif

#endif