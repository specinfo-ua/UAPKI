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

namespace UapkiNet;

public partial class Uapki
{
    public enum SignatureFormat
    {
        CAdES_BES,
        CAdES_T,
        CAdES_C,
        CAdES_XL,
        CAdES_LT,
        CAdES_A,
        CAdES_LTA,
        CMS,
        RAW,
        /// <summary>ETSI EN 319 122-1: the validation data in SignedData</summary>
        CAdES_B_LT,
        /// <summary>ETSI EN 319 122-1: CAdES-B-LT with archive-time-stamp-v3</summary>
        CAdES_B_LTA,
        /// <summary>ETSI EN 319 132-1: a signature of an XML document (SignXades)</summary>
        XAdES_B_B,
        XAdES_B_T,
        XAdES_B_LT,
        XAdES_B_LTA
    }

    public enum KeyUsage
    {
        Signature = 1,
        KeyAgreement = 2,
        KeyEncipherment = 3,
        Any = 4
    }

    public enum KeyStorageOpenMode
    {
        RO = 0,
        RW = 1,
        CREATE = 2
    }

    //  The confirmation a key needs before each of its operations ("presence" of KEYS, SELECT_KEY and KEY_STATE).
    //  Button: the button of the token has to be held while the key signs; ButtonEach: a new press for every
    //  operation; Confirm: a confirmation is needed, the token does not tell how
    public enum KeyPresence
    {
        None,
        Confirm,
        Button,
        ButtonEach
    }

    public enum KeyAlgo
    {
        Dstu4145,
        Ecdsa,
        Rsa,
        //  ML-DSA (FIPS 204), SLH-DSA (FIPS 205): the parameter set is a part of the algorithm, the key has no parameter
        MlDsa44,
        MlDsa65,
        MlDsa87,
        SlhDsaSha2_128s,
        SlhDsaSha2_128f,
        SlhDsaSha2_192s,
        SlhDsaSha2_192f,
        SlhDsaSha2_256s,
        SlhDsaSha2_256f,
        SlhDsaShake_128s,
        SlhDsaShake_128f,
        SlhDsaShake_192s,
        SlhDsaShake_192f,
        SlhDsaShake_256s,
        SlhDsaShake_256f,
        //  The key of SM2 is on its own curve, KeyParameter.Sm2
        Sm2,
        //  EdDSA (RFC 8410), DSTU 9212 "Vershyna": signature keys, without a parameter
        Ed25519,
        Ed448,
        Dstu9212_128_64,
        Dstu9212_256_128,
        Dstu9212_384_192,
        Dstu9212_512_256,
        //  X25519, X448 (RFC 8410): key agreement; ML-KEM (FIPS 203), DSTU 8961 "Skelya": key encapsulation
        X25519,
        X448,
        MlKem512,
        MlKem768,
        MlKem1024,
        Dstu8961_256_128,
        Dstu8961_384_192,
        Dstu8961_512_256,
        Unsupported = 100
    }

    public enum KeyParameter
    {
        M233_PB,
        M257_PB,
        M307_PB,
        M367_PB,
        M431_PB,
        P256,
        P384,
        P521,
        RSA1024,
        RSA1536,
        RSA2048,
        RSA3072,
        RSA4096,
        //  The curve of SM2
        Sm2,
        Unsupported = 100,
        //  The key algorithm has no parameter (ML-DSA, SLH-DSA, EdDSA, DSTU 9212, ...)
        None = 101
    }

    public enum SignAlgo
    {
        Dstu4145_Gost34311,
        Dstu4145_Kupyna256,
        Dstu4145_Kupyna384,
        Dstu4145_Kupyna512,
        Ecdsa_Sha,
        Ecdsa_Sha224,
        Ecdsa_Sha256,
        Ecdsa_Sha384,
        Ecdsa_Sha512,
        RsaPkcs_Sha,
        RsaPkcs_Sha224,
        RsaPkcs_Sha256,
        RsaPkcs_Sha384,
        RsaPkcs_Sha512,
        RsaPss,
        MlDsa44,
        MlDsa65,
        MlDsa87,
        SlhDsaSha2_128s,
        SlhDsaSha2_128f,
        SlhDsaSha2_192s,
        SlhDsaSha2_192f,
        SlhDsaSha2_256s,
        SlhDsaSha2_256f,
        SlhDsaShake_128s,
        SlhDsaShake_128f,
        SlhDsaShake_192s,
        SlhDsaShake_192f,
        SlhDsaShake_256s,
        SlhDsaShake_256f,
        Ecdsa_Sha3_224,
        Ecdsa_Sha3_256,
        Ecdsa_Sha3_384,
        Ecdsa_Sha3_512,
        RsaPkcs_Sha512_224,
        RsaPkcs_Sha512_256,
        RsaPkcs_Sha3_224,
        RsaPkcs_Sha3_256,
        RsaPkcs_Sha3_384,
        RsaPkcs_Sha3_512,
        RsaPkcs_Sm3,
        Sm2_Sm3,
        Ed25519,
        Ed448,
        Dstu9212_128_64,
        Dstu9212_256_128,
        Dstu9212_384_192,
        Dstu9212_512_256,
        Unsupported = 100
    }

    public enum HashAlgo
    {
        Gost34311,
        Kupyna256,
        Kupyna384,
        Kupyna512,
        Sha,
        Sha224,
        Sha256,
        Sha384,
        Sha512,
        Sha3_224,
        Sha3_256,
        Sha3_384,
        Sha3_512,
        //  SHAKE as a hash of a fixed length (RFC 8702): 256 bits of SHAKE128, 512 bits of SHAKE256
        Shake128,
        Shake256,
        Sha512_224,
        Sha512_256,
        Sm3,
        Unsupported = 100
    }
}
