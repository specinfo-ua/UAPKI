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

#ifndef UAPKI_OID_UTILS_H
#define UAPKI_OID_UTILS_H


#include <stddef.h>
#include "../../uapkic/include/ec-default-params.h"
#include "../../uapkic/include/hash.h"
#include "oids.h"
#include "uapkif.h"


#ifdef __cplusplus
extern "C" {
#endif


typedef enum {
    SIGN_UNDEFINED = 0,
    SIGN_DSTU4145 = 1,
    SIGN_ECDSA = 2,
    SIGN_SM2DSA = 6,
    SIGN_RSA_PKCS_1_5 = 7,
    SIGN_RSA_PSS = 8,
    SIGN_ML_DSA = 9,
    SIGN_DSTU9212 = 10,
    SIGN_EDDSA = 11,
    SIGN_SLH_DSA = 12
} SignAlg;


//  true for a signature algorithm that signs the message itself, not its hash (ML-DSA and SLH-DSA in the pure mode), and for
//  SM2, the hash of which begins with a value of the public key of the signer
bool signature_signs_message (const char* oid);
//  SLH-DSA (RFC 9909): the parameter set (SlhdsaParams) the identifier names, 0 for another identifier
int slhdsa_params_from_oid (const char* oid);
//  true for a key of key encapsulation: ML-KEM (RFC 9935) and DSTU 8961 "Skelya"
bool key_is_kem (const char* oid);
//  true for a key of X25519 or X448 (RFC 8410)
bool key_is_xdh (const char* oid);
const char* ecid_to_oid (EcParamsId ecid);
EcParamsId ecid_from_oid (const char* oid);
EcParamsId ecid_from_OID (const OBJECT_IDENTIFIER_t* oid);
const char* hash_to_oid (HashAlg hash);
HashAlg hash_from_oid (const char* oid);
HashAlg hash_from_OID (const OBJECT_IDENTIFIER_t* oid);
SignAlg signature_from_oid (const char* oid);
//  ECDSA: the signature algorithm with the hash of the size of the curve (RFC 5753, 8): SHA-384 for P-384, SHA-512 for
//  P-521, SHA-256 for the other curves
const char* ecdsa_signalgo_by_curve (const char* curveOid);
SignAlg signature_from_OID (const OBJECT_IDENTIFIER_t* oid);
bool OID_is_child_oid (const OBJECT_IDENTIFIER_t* oid, const char* strOidParent);
bool OID_is_equal_oid (const OBJECT_IDENTIFIER_t* oid, const char* strOid);
const char* oid_to_rdname (const char* oid);


#ifdef __cplusplus
}
#endif

#endif
