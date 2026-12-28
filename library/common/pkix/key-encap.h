/*
 * Copyright (c) 2026, The UAPKI Project Authors.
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

#ifndef UAPKI_KEY_ENCAP_H
#define UAPKI_KEY_ENCAP_H

#include "uapkic.h"
#include "cm-export.h"

#ifdef __cplusplus
extern "C" {
#endif

//  A recipient with a key of a KEM, KEMRecipientInfo (RFC 9629): the shared secret of the KEM gives the
//  key-encryption key (KEK), which wraps the content-encryption key.
//
//  ML-KEM (RFC 9936): the KDF is HKDF with SHA-256, SHA-384 or SHA-512 (RFC 5869, RFC 8619), the key wrap is
//  AES Key Wrap (RFC 3394); another key wrap mode (key-wrap.h) may be chosen.
//  DSTU 8961 "Skelya" has no published profile. The one here is the proposal of this project, by analogy with
//  ML-KEM, not agreed with other developers: the KDF is KDF2 (ANSI X9.44; RFC 9690, B.1) with DSTU 7564-256,
//  that is the function of the national envelope (K = H(Z || 00000001 || info)), the key wrap is DSTU 7624
//  wrap with a 256-bit key, as in the national envelope, or a key wrap mode (key-wrap.h).

//  The KEK (RFC 9629, 5): KDF(baSecret, kekLength, the DER of CMSORIforKEMOtherInfo { wrap, kekLength, ukm }).
//  oidKdf, baKdfParams - the field kdf: id-alg-hkdf-with-sha256, -sha384, -sha512 without parameters, or
//  id-kdf-kdf2 with the hash function in its parameters. baWrap - the encoded AlgorithmIdentifier of the field
//  wrap; kekLength has to be the length of the key of that algorithm. baUkm may be NULL
int key_encap_kek (const char* oidKdf, const ByteArray* baKdfParams, const ByteArray* baWrap,
        const size_t kekLength, const ByteArray* baUkm, const ByteArray* baSecret, ByteArray** baKek);

//  The key wrap: DSTU 7624 wrap (a key of 256 bits only) or a key wrap mode (key-wrap.h)
int key_encap_wrap (const char* oidWrap, const ByteArray* baKek, const ByteArray* baKey, ByteArray** baWrappedKey);

//  The recipient: the KEK by the shared secret, then the key unwrap. baKdf - the encoded AlgorithmIdentifier of the
//  field kdf, the other parameters are as above. A wrapped key that is not of this secret gives
//  RET_CM_INVALID_WRAPPED_KEY
int key_encap_unwrap (const ByteArray* baKdf, const ByteArray* baWrap, const size_t kekLength, const ByteArray* baUkm,
        const ByteArray* baSecret, const ByteArray* baWrappedKey, ByteArray** baKey);

#ifdef __cplusplus
}
#endif

#endif
