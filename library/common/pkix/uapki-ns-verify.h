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

#ifndef UAPKI_NS_VERIFY_H
#define UAPKI_NS_VERIFY_H


#include "uapkic.h"
#include <vector>
#include "oid-utils.h"
#include "uapki-ns.h"


namespace UapkiNS {

namespace Verify {


int parseSpki (
    const ByteArray* baSignerSPKI,
    SignAlg* keyAlgo,
    EcParamsId* ecParamsId,
    ByteArray** baPubkey,
    ByteArray** baPubkeyRsaE
);
int verifyEcSign (
    const SignAlg signAlgo,
    const EcParamsId ecParamId,
    const ByteArray* baPubkey,
    const ByteArray* baHash,
    const ByteArray* baSignValue
);
int verifyRsaV15Sign (
    const HashAlg hashAlgo,
    const ByteArray* baPubkeyN,
    const ByteArray* baPubkeyE,
    const ByteArray* baHash,
    const ByteArray* baSignValue
);
//  digestAlgo - the digest algorithm of a CMS SignerInfo: used when signAlgo is rsaEncryption, which does not
//  name the hash (RFC 3370, 3.2); nullptr - signAlgo has to name the hash itself
//  RSASSA-PSS-params (RFC 4055, 3.1) of a signature the library makes: the hash, MGF1 with the same hash,
//  the salt of the length of the hash, the trailer field by default
int rsaPssParamsEncode (
    const HashAlg hashAlgo,
    ByteArray** baEncoded
);
//  The hash and the salt length of RSASSA-PSS-params; UNSUPPORTED_ALG if MGF1 has another hash
int rsaPssParamsDecode (
    const ByteArray* baEncoded,
    HashAlg& hashAlgo,
    size_t& saltLength
);
//  The hash algorithm of a signature algorithm; of RSASSA-PSS - of its parameters, SHA-1 by default (RFC 4055, 3.1)
HashAlg signatureHashAlgo (
    const char* signAlgo,
    const ByteArray* baParameters
);
//  The hash algorithm of digestAlgorithm of a CMS SignerInfo. id-shake256-len with the parameter 512 (Ed448: RFC 8419,
//  2.3, 3.1) is SHAKE256 with the output of 512 bits, as id-shake256 without parameters (RFC 8702, 3.1)
HashAlg digestHashAlgo (
    const char* digestAlgo,
    const ByteArray* baParameters
);
//  The hash algorithm a request names by "digestAlgo" or "hashAlgo". id-shake256-len (RFC 8419, 2.3) is accepted as
//  SHAKE256 with the output of 512 bits: with no parameter or with the parameter 512. The second form writes it in
//  aidDigest as id-shake256 without parameters - the one name of this hash inside the library
HashAlg digestAlgoOfRequest (
    const char* digestAlgo
);
HashAlg digestAlgoOfRequest (
    AlgorithmIdentifier& aidDigest
);
//  The hash algorithm of what is made beside a signature with the digest algorithm aidDigest: the imprints of its time-stamps,
//  the hashes of certificates and of references. The same algorithm, but SHAKE is not used as a hash there: SHA3-256 instead
//  of SHAKE128, SHA3-512 instead of SHAKE256
int auxDigestAlgo (
    const AlgorithmIdentifier& aidDigest,
    HashAlg& hashAlgo,
    AlgorithmIdentifier& aidHash
);
//  For a signature algorithm that signs the message itself (ML-DSA): the message representative mu of the data -
//  the value that takes the place of the hash of the data when the key signs or the signature is verified
//  (FIPS 204, external mu). It depends on the public key of the signer: baPubkey are the octets of the key. EdDSA and
//  SLH-DSA have no such value: the message itself is given back, and the functions for parts return an error
int messageRepresentative (
    const char* signAlgo,
    const ByteArray* baPubkey,
    const ByteArray* baData,
    ByteArray** baMu
);
//  The same for data that are hashed by parts (a file): the hash hashAlgo of prefix || data, where the prefix is made
//  of the public key of the signer, and messageRepresentativeFinish() of that hash is the message representative
//  (ML-DSA: SHAKE256, taken as it is; DSTU 9212: DSTU 7564, extended for the modes with a hash of 96 and 128 bytes)
int messageRepresentativePrefix (
    const char* signAlgo,
    const ByteArray* baPubkey,
    std::vector<uint8_t>& prefix,
    HashAlg& hashAlgo
);
int messageRepresentativeFinish (
    const char* signAlgo,
    const ByteArray* baHash,
    ByteArray** baMu
);
int verifySignature (
    const char* signAlgo,
    const ByteArray* baData,
    const bool isHash,
    const ByteArray* baSignerSPKI,
    const ByteArray* baSignValue,
    const char* digestAlgo = nullptr,
    const ByteArray* baSignAlgoParams = nullptr
);


}   //  end namespace Verify

}   //  end namespace UapkiNS


#endif
