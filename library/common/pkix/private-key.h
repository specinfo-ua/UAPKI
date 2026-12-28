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

#ifndef UAPKI_PRIVATE_KEY_H
#define UAPKI_PRIVATE_KEY_H

#include "uapkic.h"
#include "cm-export.h"

#ifdef __cplusplus
extern "C" {
#endif

int private_key_generate(const char* alg, const char* param, ByteArray** key);
int private_key_get_info(const ByteArray* key, char** alg, char** param);
int private_key_get_spki(const ByteArray* key, ByteArray** spki);
//  The private part of a key as PKCS #11 takes it in C_CreateObject: big-endian unsigned integers.
//  EC and DSTU 4145: one value - the scalar, of the length of the order of the base point. RSA: eight values -
//  modulus, publicExponent, privateExponent, prime1, prime2, exponent1, exponent2, coefficient.
//  values has room for PRIVATE_KEY_INTEGERS_MAX; the caller frees them with ba_free_private()
#define PRIVATE_KEY_INTEGERS_MAX 8
int private_key_get_integers(const ByteArray* key, ByteArray** values, size_t* count);

int spki_get_key_id(const ByteArray* baSpki, ByteArray** baKeyId);
int spki_get_algo_param(const ByteArray* baSpki, char** algo, char** algoParam);
int spki_get_pubkey(const ByteArray* baSpki, ByteArray** baPubkey);
//  SM2 (ISO/IEC 14888-3): Z_A - the SM3 hash of the default identifier "1234567812345678", the parameters of the
//  curve and the public key (the point 04 || X || Y); the signed value is SM3(Z_A || M)
int sm2_za(const ByteArray* baPoint, ByteArray** baZa);
int spki_get_subject_publickey(const ByteArray* baSpki, ByteArray** baPubkey);
int spki_get_dstu_dke(const ByteArray* baSpki, ByteArray** baDKE);

//  For a signature algorithm that signs the message itself (signature_signs_message(), ML-DSA, SLH-DSA): the signature
//  of the data by the key; the context string of the algorithm is empty
int private_key_sign_data(const ByteArray* key, const char* signAlgo, const ByteArray* data, ByteArray** signature);
//  The same for several messages: all the signatures, or an error and none
int private_key_sign_messages(const ByteArray* key, const ByteArray** messages, size_t messages_count,
        const char* signAlgo, ByteArray*** signatures);
int private_key_sign_check(const ByteArray* key, const char* signAlgo, const ByteArray* signAlgoParams, HashAlg* hashAlgo);
int private_key_sign_single(const ByteArray* key, const char* signAlgo, const ByteArray* signAlgoParams,
        const ByteArray* hash, ByteArray** signature);
int private_key_sign(const ByteArray* key, const ByteArray** hashes, size_t hashes_count,
        const char* signAlgo, const ByteArray* signAlgoParams, ByteArray*** signatures);
//  Decryption of a key by an RSA private key: baAlgorithmIdentifier - rsaEncryption or id-RSAES-OAEP with its parameters
int private_key_decrypt(const ByteArray* key, const ByteArray* baAlgorithmIdentifier,
        const ByteArray* baEncryptedKey, ByteArray** baDecryptedKey);
//  Decapsulation by a private key of a KEM (ML-KEM, DSTU 8961): baAlgorithmIdentifier - the identifier of the key,
//  baSecret - the shared secret (32 bytes of ML-KEM; 32, 48, 64 by the mode of DSTU 8961)
int private_key_decapsulate(const ByteArray* key, const ByteArray* baAlgorithmIdentifier,
        const ByteArray* baKemCt, ByteArray** baSecret);
//  Key encapsulation for a public key of ML-KEM or DSTU 8961: the ciphertext for its owner and the shared secret.
//  The parameters of the mechanism of DSTU 8961 (table 7.4) are the test values of the standard
int spki_encapsulate(const ByteArray* baSpki, ByteArray** baKemCt, ByteArray** baSecret);
//  The shared secret of two keys of one algorithm: DSTU 4145, ECDSA, X25519 or X448
int private_key_ecdh(const bool withCofactor, const ByteArray* baSenderKey,
        const ByteArray* baRecipientSpki, ByteArray** baCommonSecret);

int keyid_by_cert (const ByteArray * baCert, ByteArray ** baKeyId);
int keyid_by_privkeyinfo (const ByteArray * baPrivateKeyInfo, ByteArray ** baKeyId);
int spki_by_privkeyinfo (const ByteArray * baPrivateKeyInfo, ByteArray ** baAlgoId, ByteArray ** baPubkey);


#ifdef __cplusplus
}
#endif

#endif
