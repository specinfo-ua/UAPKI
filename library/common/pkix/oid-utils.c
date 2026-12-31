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

#include "oid-utils.h"
#include "../../uapkic/include/slhdsa.h"


const char* ecid_to_oid (EcParamsId ecid)
{
    switch (ecid) {
    case EC_PARAMS_ID_DSTU4145_M163_PB:
        return OID_DSTU4145_PARAM_M163_PB;
    case EC_PARAMS_ID_DSTU4145_M167_PB:
        return OID_DSTU4145_PARAM_M167_PB;
    case EC_PARAMS_ID_DSTU4145_M173_PB:
        return OID_DSTU4145_PARAM_M173_PB;
    case EC_PARAMS_ID_DSTU4145_M179_PB:
        return OID_DSTU4145_PARAM_M179_PB;
    case EC_PARAMS_ID_DSTU4145_M191_PB:
        return OID_DSTU4145_PARAM_M191_PB;
    case EC_PARAMS_ID_DSTU4145_M233_PB:
        return OID_DSTU4145_PARAM_M233_PB;
    case EC_PARAMS_ID_DSTU4145_M257_PB:
        return OID_DSTU4145_PARAM_M257_PB;
    case EC_PARAMS_ID_DSTU4145_M307_PB:
        return OID_DSTU4145_PARAM_M307_PB;
    case EC_PARAMS_ID_DSTU4145_M367_PB:
        return OID_DSTU4145_PARAM_M367_PB;
    case EC_PARAMS_ID_DSTU4145_M431_PB:
        return OID_DSTU4145_PARAM_M431_PB;
    case EC_PARAMS_ID_DSTU4145_M173_ONB:
        return OID_DSTU4145_PARAM_M173_ONB;
    case EC_PARAMS_ID_DSTU4145_M179_ONB:
        return OID_DSTU4145_PARAM_M179_ONB;
    case EC_PARAMS_ID_DSTU4145_M191_ONB:
        return OID_DSTU4145_PARAM_M191_ONB;
    case EC_PARAMS_ID_DSTU4145_M233_ONB:
        return OID_DSTU4145_PARAM_M233_ONB;
    case EC_PARAMS_ID_DSTU4145_M431_ONB:
        return OID_DSTU4145_PARAM_M431_ONB;
    case EC_PARAMS_ID_NIST_P192:
        return OID_NIST_P192;
    case EC_PARAMS_ID_NIST_P224:
        return OID_NIST_P224;
    case EC_PARAMS_ID_NIST_P256:
        return OID_NIST_P256;
    case EC_PARAMS_ID_NIST_P384:
        return OID_NIST_P384;
    case EC_PARAMS_ID_NIST_P521:
        return OID_NIST_P521;
    case EC_PARAMS_ID_NIST_B233:
        return OID_NIST_B233;
    case EC_PARAMS_ID_NIST_B283:
        return OID_NIST_B283;
    case EC_PARAMS_ID_NIST_B409:
        return OID_NIST_B409;
    case EC_PARAMS_ID_NIST_B571:
        return OID_NIST_B571;
    case EC_PARAMS_ID_NIST_K233:
        return OID_NIST_K233;
    case EC_PARAMS_ID_NIST_K283:
        return OID_NIST_K283;
    case EC_PARAMS_ID_NIST_K409:
        return OID_NIST_K409;
    case EC_PARAMS_ID_NIST_K571:
        return OID_NIST_K571;
    case EC_PARAMS_ID_SEC_P256_K1:
        return OID_SECP256K1;
    case EC_PARAMS_ID_BRAINPOOL_P224_R1:
        return OID_BRAINPOOL_P224R1;
    case EC_PARAMS_ID_BRAINPOOL_P256_R1:
        return OID_BRAINPOOL_P256R1;
    case EC_PARAMS_ID_BRAINPOOL_P384_R1:
        return OID_BRAINPOOL_P384R1;
    case EC_PARAMS_ID_BRAINPOOL_P512_R1:
        return OID_BRAINPOOL_P512R1;
    case EC_PARAMS_ID_SM2_P256:
        return OID_SM2DSA_P256;
    default:
        return NULL;
    }
}

EcParamsId ecid_from_oid (const char* oid)
{
    if (oid_is_equal(OID_DSTU4145_PARAM_M257_PB, oid)) return EC_PARAMS_ID_DSTU4145_M257_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M431_PB, oid)) return EC_PARAMS_ID_DSTU4145_M431_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M307_PB, oid)) return EC_PARAMS_ID_DSTU4145_M307_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M367_PB, oid)) return EC_PARAMS_ID_DSTU4145_M367_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M163_PB, oid)) return EC_PARAMS_ID_DSTU4145_M163_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M167_PB, oid)) return EC_PARAMS_ID_DSTU4145_M167_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M173_PB, oid)) return EC_PARAMS_ID_DSTU4145_M173_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M179_PB, oid)) return EC_PARAMS_ID_DSTU4145_M179_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M191_PB, oid)) return EC_PARAMS_ID_DSTU4145_M191_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M233_PB, oid)) return EC_PARAMS_ID_DSTU4145_M233_PB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M173_ONB, oid)) return EC_PARAMS_ID_DSTU4145_M173_ONB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M179_ONB, oid)) return EC_PARAMS_ID_DSTU4145_M179_ONB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M191_ONB, oid)) return EC_PARAMS_ID_DSTU4145_M191_ONB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M233_ONB, oid)) return EC_PARAMS_ID_DSTU4145_M233_ONB;
    if (oid_is_equal(OID_DSTU4145_PARAM_M431_ONB, oid)) return EC_PARAMS_ID_DSTU4145_M431_ONB;
    if (oid_is_equal(OID_NIST_P192, oid)) return EC_PARAMS_ID_NIST_P192;
    if (oid_is_equal(OID_NIST_P224, oid)) return EC_PARAMS_ID_NIST_P224;
    if (oid_is_equal(OID_NIST_P256, oid)) return EC_PARAMS_ID_NIST_P256;
    if (oid_is_equal(OID_NIST_P384, oid)) return EC_PARAMS_ID_NIST_P384;
    if (oid_is_equal(OID_NIST_P521, oid)) return EC_PARAMS_ID_NIST_P521;
    if (oid_is_equal(OID_NIST_B233, oid)) return EC_PARAMS_ID_NIST_B233;
    if (oid_is_equal(OID_NIST_B283, oid)) return EC_PARAMS_ID_NIST_B283;
    if (oid_is_equal(OID_NIST_B409, oid)) return EC_PARAMS_ID_NIST_B409;
    if (oid_is_equal(OID_NIST_B571, oid)) return EC_PARAMS_ID_NIST_B571;
    if (oid_is_equal(OID_NIST_K233, oid)) return EC_PARAMS_ID_NIST_K233;
    if (oid_is_equal(OID_NIST_K283, oid)) return EC_PARAMS_ID_NIST_K283;
    if (oid_is_equal(OID_NIST_K409, oid)) return EC_PARAMS_ID_NIST_K409;
    if (oid_is_equal(OID_NIST_K571, oid)) return EC_PARAMS_ID_NIST_K571;
    if (oid_is_equal(OID_SECP256K1, oid)) return EC_PARAMS_ID_SEC_P256_K1;
    if (oid_is_equal(OID_BRAINPOOL_P224R1, oid)) return EC_PARAMS_ID_BRAINPOOL_P224_R1;
    if (oid_is_equal(OID_BRAINPOOL_P256R1, oid)) return EC_PARAMS_ID_BRAINPOOL_P256_R1;
    if (oid_is_equal(OID_BRAINPOOL_P384R1, oid)) return EC_PARAMS_ID_BRAINPOOL_P384_R1;
    if (oid_is_equal(OID_BRAINPOOL_P512R1, oid)) return EC_PARAMS_ID_BRAINPOOL_P512_R1;
    if (oid_is_equal(OID_SM2DSA_P256, oid)) return EC_PARAMS_ID_SM2_P256;
    return EC_PARAMS_ID_UNDEFINED;
}

static const char* oid_text (const OBJECT_IDENTIFIER_t* oid, char* buf, size_t size, char** heap)
{
    *heap = NULL;
    if (asn_oid_to_text_buf(oid, buf, size) >= 0) return buf;
    return (asn_oid_to_text(oid, heap) == RET_OK) ? *heap : NULL;
}

EcParamsId ecid_from_OID (const OBJECT_IDENTIFIER_t* oid)
{
    char buf[ASN_OID_TEXT_MAX];
    char* heap;
    const char* s_oid = oid_text(oid, buf, sizeof(buf), &heap);
    const EcParamsId rv_ecid = s_oid ? ecid_from_oid(s_oid) : EC_PARAMS_ID_UNDEFINED;
    free(heap);
    return rv_ecid;
}

const char* hash_to_oid (HashAlg hash)
{
    switch (hash) {
    case HASH_ALG_DSTU7564_256:
        return OID_DSTU7564_256;
    case HASH_ALG_DSTU7564_384:
        return OID_DSTU7564_384;
    case HASH_ALG_DSTU7564_512:
        return OID_DSTU7564_512;
    case HASH_ALG_GOST34311:
        return OID_GOST34311;
    case HASH_ALG_SHA1:
        return OID_SHA1;
    case HASH_ALG_SHA224:
        return OID_SHA224;
    case HASH_ALG_SHA256:
        return OID_SHA256;
    case HASH_ALG_SHA384:
        return OID_SHA384;
    case HASH_ALG_SHA512:
        return OID_SHA512;
    case HASH_ALG_SHA512_224:
        return OID_SHA512_224;
    case HASH_ALG_SHA512_256:
        return OID_SHA512_256;
    case HASH_ALG_SHA3_224:
        return OID_SHA3_224;
    case HASH_ALG_SHA3_256:
        return OID_SHA3_256;
    case HASH_ALG_SHA3_384:
        return OID_SHA3_384;
    case HASH_ALG_SHA3_512:
        return OID_SHA3_512;
    case HASH_ALG_SHAKE128:
        return OID_SHA3_SHAKE128;
    case HASH_ALG_SHAKE256:
        return OID_SHA3_SHAKE256;
    case HASH_ALG_SM3:
        return OID_SM3;
    default:
        return NULL;
    }
}

HashAlg hash_from_oid (const char* oid)
{
    if (oid_is_equal(OID_DSTU7564_256, oid) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564_256, oid) ||
        oid_is_equal(OID_DSTU7564_256_MAC, oid))
        return HASH_ALG_DSTU7564_256;
    if (oid_is_equal(OID_DSTU7564_384, oid) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564_384, oid) ||
        oid_is_equal(OID_DSTU7564_384_MAC, oid))
        return HASH_ALG_DSTU7564_384;
    if (oid_is_equal(OID_DSTU7564_512, oid) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564_512, oid) ||
        oid_is_equal(OID_DSTU7564_512_MAC, oid))
        return HASH_ALG_DSTU7564_512;
    if (oid_is_equal(OID_GOST34311, oid) ||
        oid_is_equal(OID_HMAC_GOST34311, oid) ||
        oid_is_parent(OID_DSTU4145_WITH_GOST3411, oid))
        return HASH_ALG_GOST34311;
    if (oid_is_equal(OID_SHA1, oid) ||
        oid_is_equal(OID_HMAC_SHA1, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA1, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA1, oid))
        return HASH_ALG_SHA1;
    if (oid_is_equal(OID_SHA224, oid) ||
        oid_is_equal(OID_HMAC_SHA224, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA224, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA224, oid))
        return HASH_ALG_SHA224;
    if (oid_is_equal(OID_SHA256, oid) ||
        oid_is_equal(OID_HMAC_SHA256, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA256, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA256, oid))
        return HASH_ALG_SHA256;
    if (oid_is_equal(OID_SHA384, oid) ||
        oid_is_equal(OID_HMAC_SHA384, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA384, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA384, oid))
        return HASH_ALG_SHA384;
    if (oid_is_equal(OID_SHA512, oid) ||
        oid_is_equal(OID_HMAC_SHA512, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA512, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA512, oid))
        return HASH_ALG_SHA512;
    if (oid_is_equal(OID_SHA512_224, oid) ||
        oid_is_equal(OID_HMAC_SHA512_224, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA512_224, oid))
        return HASH_ALG_SHA512_224;
    if (oid_is_equal(OID_SHA512_256, oid) ||
        oid_is_equal(OID_HMAC_SHA512_256, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA512_256, oid))
        return HASH_ALG_SHA512_256;
    if (oid_is_equal(OID_SHA3_224, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_224, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_224, oid))
        return HASH_ALG_SHA3_224;
    if (oid_is_equal(OID_SHA3_256, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_256, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_256, oid))
        return HASH_ALG_SHA3_256;
    if (oid_is_equal(OID_SHA3_384, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_384, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_384, oid))
        return HASH_ALG_SHA3_384;
    if (oid_is_equal(OID_SHA3_SHAKE128, oid))
        return HASH_ALG_SHAKE128;
    if (oid_is_equal(OID_SHA3_SHAKE256, oid))
        return HASH_ALG_SHAKE256;
    if (oid_is_equal(OID_SHA3_512, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_512, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_512, oid))
        return HASH_ALG_SHA3_512;
    if (oid_is_equal(OID_SM3, oid) ||
        oid_is_equal(OID_SM3_ISO, oid) ||
        oid_is_equal(OID_SM2_WITH_SM3, oid) ||
        oid_is_equal(OID_RSA_WITH_SM3, oid))
        return HASH_ALG_SM3;
    return HASH_ALG_UNDEFINED;
}

HashAlg hash_from_OID (const OBJECT_IDENTIFIER_t* oid)
{
    char buf[ASN_OID_TEXT_MAX];
    char* heap;
    const char* s_oid = oid_text(oid, buf, sizeof(buf), &heap);
    const HashAlg rv_hashalg = s_oid ? hash_from_oid(s_oid) : HASH_ALG_UNDEFINED;
    free(heap);
    return rv_hashalg;
}

const char* ecdsa_signalgo_by_curve (const char* curveOid)
{
    if (curveOid && oid_is_equal(OID_NIST_P384, curveOid)) return OID_ECDSA_WITH_SHA384;
    if (curveOid && oid_is_equal(OID_NIST_P521, curveOid)) return OID_ECDSA_WITH_SHA512;
    return OID_ECDSA_WITH_SHA256;
}

SignAlg signature_from_oid (const char* oid)
{
    if (oid_is_parent(OID_DSTU4145_PARAM_PB_LE, oid) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, oid)) {
        return SIGN_DSTU4145;
    }

    if (oid_is_equal(OID_ECDSA_WITH_SHA1, oid) ||
        oid_is_parent("1.2.840.10045.4.3", oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_224, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_256, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_384, oid) ||
        oid_is_equal(OID_ECDSA_WITH_SHA3_512, oid)) {
        return SIGN_ECDSA;
    }

    if (oid_is_equal(OID_SM2_WITH_SM3, oid)) {
        return SIGN_SM2DSA;
    }

    if (oid_is_equal(OID_ML_DSA_44, oid) ||
        oid_is_equal(OID_ML_DSA_65, oid) ||
        oid_is_equal(OID_ML_DSA_87, oid)) {
        return SIGN_ML_DSA;
    }

    if (slhdsa_params_from_oid(oid) != 0) {
        return SIGN_SLH_DSA;
    }

    //  DSTU 9212 "Vershyna": the identifiers are temporary, not agreed
    if (oid_is_equal(OID_DSTU9212_128_64, oid) ||
        oid_is_equal(OID_DSTU9212_256_128, oid) ||
        oid_is_equal(OID_DSTU9212_384_192, oid) ||
        oid_is_equal(OID_DSTU9212_512_256, oid)) {
        return SIGN_DSTU9212;
    }

    if (oid_is_equal(OID_ED25519, oid) || oid_is_equal(OID_ED448, oid)) {
        return SIGN_EDDSA;
    }

    //  Before the other OIDs of PKCS #1 (1.2.840.113549.1.1.*): RSASSA-PSS is 1.2.840.113549.1.1.10
    if (oid_is_equal(OID_RSA_PSS, oid)) {
        return SIGN_RSA_PSS;
    }

    if (oid_is_parent("1.2.840.113549.1.1", oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_224, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_256, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_384, oid) ||
        oid_is_equal(OID_RSA_WITH_SHA3_512, oid) ||
        oid_is_equal(OID_RSA_WITH_SM3, oid)) {
        return SIGN_RSA_PKCS_1_5;
    }

    return SIGN_UNDEFINED;
}

int slhdsa_params_from_oid (const char* oid)
{
    //  In the order of SlhdsaParams
    const char* const oids[] = {
        OID_SLH_DSA_SHA2_128S, OID_SLH_DSA_SHA2_128F, OID_SLH_DSA_SHA2_192S, OID_SLH_DSA_SHA2_192F,
        OID_SLH_DSA_SHA2_256S, OID_SLH_DSA_SHA2_256F, OID_SLH_DSA_SHAKE_128S, OID_SLH_DSA_SHAKE_128F,
        OID_SLH_DSA_SHAKE_192S, OID_SLH_DSA_SHAKE_192F, OID_SLH_DSA_SHAKE_256S, OID_SLH_DSA_SHAKE_256F
    };
    size_t i;

    for (i = 0; i < sizeof(oids) / sizeof(oids[0]); i++) {
        if (oid_is_equal(oids[i], oid)) return SLHDSA_SHA2_128S + (int)i;
    }
    return 0;
}

bool key_is_kem (const char* oid)
{
    return oid_is_equal(OID_ML_KEM_512, oid) || oid_is_equal(OID_ML_KEM_768, oid) || oid_is_equal(OID_ML_KEM_1024, oid)
        || oid_is_equal(OID_DSTU8961_256_128, oid) || oid_is_equal(OID_DSTU8961_384_192, oid) || oid_is_equal(OID_DSTU8961_512_256, oid);
}

bool key_is_xdh (const char* oid)
{
    return oid_is_equal(OID_X25519, oid) || oid_is_equal(OID_X448, oid);
}

bool signature_signs_message (const char* oid)
{
    const SignAlg sign_alg = signature_from_oid(oid);

    return (sign_alg == SIGN_ML_DSA) || (sign_alg == SIGN_DSTU9212) || (sign_alg == SIGN_SM2DSA) || (sign_alg == SIGN_EDDSA)
        || (sign_alg == SIGN_SLH_DSA);
}

SignAlg signature_from_OID (const OBJECT_IDENTIFIER_t* oid)
{
    char buf[ASN_OID_TEXT_MAX];
    char* heap;
    const char* s_oid = oid_text(oid, buf, sizeof(buf), &heap);
    const SignAlg rv_signalg = s_oid ? signature_from_oid(s_oid) : SIGN_UNDEFINED;
    free(heap);
    return rv_signalg;
}

bool OID_is_child_oid (const OBJECT_IDENTIFIER_t* oid, const char* strOidParent)
{
    char buf[ASN_OID_TEXT_MAX];
    char* heap;
    const char* s_oid = oid_text(oid, buf, sizeof(buf), &heap);
    const bool is_child = s_oid && oid_is_parent(strOidParent, s_oid);
    free(heap);
    return is_child;
}

bool OID_is_equal_oid (const OBJECT_IDENTIFIER_t* oid, const char* strOid)
{
    char buf[ASN_OID_TEXT_MAX];
    char* heap;
    const char* s_oid = oid_text(oid, buf, sizeof(buf), &heap);
    const bool is_equal = s_oid && oid_is_equal(strOid, s_oid);
    free(heap);
    return is_equal;
}

const char* oid_to_rdname (const char* oid)
{
    const char* rv_s = oid;
    if (strcmp(oid,      OID_X520_CommonName            ) == 0) rv_s = "CN";
    else if (strcmp(oid, OID_X520_Surname               ) == 0) rv_s = "SN";
    else if (strcmp(oid, OID_X520_SerialNumber          ) == 0) rv_s = "SERIALNUMBER";
    else if (strcmp(oid, OID_X520_Country               ) == 0) rv_s = "C";
    else if (strcmp(oid, OID_X520_Locality              ) == 0) rv_s = "L";
    else if (strcmp(oid, OID_X520_State                 ) == 0) rv_s = "S";
    else if (strcmp(oid, OID_X520_StreetAddress         ) == 0) rv_s = "STREET";
    else if (strcmp(oid, OID_X520_Organization          ) == 0) rv_s = "O";
    else if (strcmp(oid, OID_X520_OrganizationalUnit    ) == 0) rv_s = "OU";
    else if (strcmp(oid, OID_X520_Title                 ) == 0) rv_s = "TITLE";
    else if (strcmp(oid, OID_X520_GivenName             ) == 0) rv_s = "G";
    else if (strcmp(oid, OID_X520_OrganizationIdentifier) == 0) rv_s = "OI";
    return rv_s;
}
