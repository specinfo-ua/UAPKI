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

#include "cm-api.h"
#include "cm-errors.h"
#include "cm-pkcs12.h"
#include "oids.h"
#include "oid-utils.h"
#include "parson.h"
#include "parson-helper.h"


#define CHECK_JSON(func)                    \
    {                                       \
        if (!(func)) {                      \
            cm_err = RET_CM_JSON_FAILURE;   \
            goto cleanup;                   \
        }                                   \
    }

#define DO_JSON(func)                       \
    {                                       \
        if ((func) != JSONSuccess) {        \
            cm_err = RET_CM_JSON_FAILURE;   \
            goto cleanup;                   \
        }                                   \
    }


using namespace std;


const char* CmPkcs12::CM_SESSION_DESCRIPTION    = "PKCS#12";
const char* CmPkcs12::CM_SESSION_MANUFACTURER   = "SPECINFOSYSTEMS LLC";
const char* CmPkcs12::CM_SESSION_MODEL          = "PKCS#12";
const char* CmPkcs12::FILENAME_ON_MEMORY        = "file://memory";


static const size_t DSTU_ECNAMES_NUMBER = 5;
static const char* DSTU_ECNAMES[DSTU_ECNAMES_NUMBER] = {
    OID_DSTU4145_PARAM_M257_PB,
    OID_DSTU4145_PARAM_M431_PB,
    OID_DSTU4145_PARAM_M233_PB,
    OID_DSTU4145_PARAM_M307_PB,
    OID_DSTU4145_PARAM_M367_PB
};

static const size_t SIGN_ALGO_DSTU_NUMBER = 4;
static const char* SIGN_ALGO_DSTU[SIGN_ALGO_DSTU_NUMBER] = {
    OID_DSTU4145_WITH_DSTU7564_256_PB,
    OID_DSTU4145_WITH_DSTU7564_384_PB,
    OID_DSTU4145_WITH_DSTU7564_512_PB,
    OID_DSTU4145_PARAM_PB_LE
};

static const size_t EC_NAMES_NUMBER = 4;
static const char* EC_NAMES[EC_NAMES_NUMBER] = {
    OID_NIST_P256, OID_NIST_P384, OID_NIST_P521,
    OID_SM2DSA_P256     //  the curve SM2: the key signs by SM2 with SM3
};

static const size_t SIGN_ALGO_ECDSA_NUMBER = 6;
static const char* SIGN_ALGOS_ECDSA[SIGN_ALGO_ECDSA_NUMBER] = {
    OID_ECDSA_WITH_SHA256, OID_ECDSA_WITH_SHA384, OID_ECDSA_WITH_SHA512,        //  ECDSA with SHA2
    OID_ECDSA_WITH_SHA3_256, OID_ECDSA_WITH_SHA3_384, OID_ECDSA_WITH_SHA3_512   //  ECDSA with SHA3
};

static const size_t RSA_BITS_NUMBER = 3;
static const char* RSA_BITS[RSA_BITS_NUMBER] = { "2048", "3072", "4096" };

static const size_t SIGN_ALGO_RSA_NUMBER = 9;
static const char* SIGN_ALGOS_RSA[SIGN_ALGO_RSA_NUMBER] = {
    OID_RSA_WITH_SHA256, OID_RSA_WITH_SHA384, OID_RSA_WITH_SHA512,          //  RSA with SHA2
    OID_RSA_WITH_SHA3_256, OID_RSA_WITH_SHA3_384, OID_RSA_WITH_SHA3_512,    //  RSA with SHA3
    OID_RSA_WITH_SHA512_224, OID_RSA_WITH_SHA512_256,
    OID_RSA_PSS
};


static CM_ERROR build_dstu_parameters (
        ParsonHelper& json
)
{
    CM_ERROR cm_err = RET_OK;
    JSON_Array* ja = nullptr;

    CHECK_JSON(json.setString("name", "DSTU-4145"));
    ja = json.setArray("keyParam");
    for (size_t i = 0; i < DSTU_ECNAMES_NUMBER; i++) {
        DO_JSON(json_array_append_string(ja, DSTU_ECNAMES[i]));
    }
    ja = json.setArray("signAlgo");
    for (size_t i = 0; i < SIGN_ALGO_DSTU_NUMBER; i++) {
        DO_JSON(json_array_append_string(ja, SIGN_ALGO_DSTU[i]));
    }

cleanup:
    return cm_err;
}

static CM_ERROR build_ecdsa_parameters (
        ParsonHelper& json
)
{
    CM_ERROR cm_err = RET_OK;
    JSON_Array* ja = nullptr;

    CHECK_JSON(json.setString("name", "ECDSA"));
    ja = json.setArray("keyParam");
    for (size_t i = 0; i < EC_NAMES_NUMBER; i++) {
        DO_JSON(json_array_append_string(ja, EC_NAMES[i]));
    }
    ja = json.setArray("signAlgo");
    for (size_t i = 0; i < SIGN_ALGO_ECDSA_NUMBER; i++) {
        DO_JSON(json_array_append_string(ja, SIGN_ALGOS_ECDSA[i]));
    }

cleanup:
    return cm_err;
}

static CM_ERROR build_rsa_parameters (
        ParsonHelper& json
)
{
    CM_ERROR cm_err = RET_OK;
    JSON_Array* ja = nullptr;

    CHECK_JSON(json.setString("name", "RSA"));
    ja = json.setArray("keyParam");
    for (size_t i = 0; i < RSA_BITS_NUMBER; i++) {
        DO_JSON(json_array_append_string(ja, RSA_BITS[i]));
    }
    ja = json.setArray("signAlgo");
    for (size_t i = 0; i < SIGN_ALGO_RSA_NUMBER; i++) {
        DO_JSON(json_array_append_string(ja, SIGN_ALGOS_RSA[i]));
    }

cleanup:
    return cm_err;
}

//  ML-DSA (RFC 9881): the identifier of the key is the mechanism and the only signature algorithm of the key;
//  there are no parameters of the key
static const char* mldsa_name (
        const char* mechanismId
)
{
    if (oid_is_equal(OID_ML_DSA_44, mechanismId)) return "ML-DSA-44";
    if (oid_is_equal(OID_ML_DSA_65, mechanismId)) return "ML-DSA-65";
    if (oid_is_equal(OID_ML_DSA_87, mechanismId)) return "ML-DSA-87";
    //  SLH-DSA (RFC 9909) and EdDSA (RFC 8410) are offered the same way
    if (oid_is_equal(OID_SLH_DSA_SHA2_128S, mechanismId)) return "SLH-DSA-SHA2-128s";
    if (oid_is_equal(OID_SLH_DSA_SHA2_128F, mechanismId)) return "SLH-DSA-SHA2-128f";
    if (oid_is_equal(OID_SLH_DSA_SHA2_192S, mechanismId)) return "SLH-DSA-SHA2-192s";
    if (oid_is_equal(OID_SLH_DSA_SHA2_192F, mechanismId)) return "SLH-DSA-SHA2-192f";
    if (oid_is_equal(OID_SLH_DSA_SHA2_256S, mechanismId)) return "SLH-DSA-SHA2-256s";
    if (oid_is_equal(OID_SLH_DSA_SHA2_256F, mechanismId)) return "SLH-DSA-SHA2-256f";
    if (oid_is_equal(OID_SLH_DSA_SHAKE_128S, mechanismId)) return "SLH-DSA-SHAKE-128s";
    if (oid_is_equal(OID_SLH_DSA_SHAKE_128F, mechanismId)) return "SLH-DSA-SHAKE-128f";
    if (oid_is_equal(OID_SLH_DSA_SHAKE_192S, mechanismId)) return "SLH-DSA-SHAKE-192s";
    if (oid_is_equal(OID_SLH_DSA_SHAKE_192F, mechanismId)) return "SLH-DSA-SHAKE-192f";
    if (oid_is_equal(OID_SLH_DSA_SHAKE_256S, mechanismId)) return "SLH-DSA-SHAKE-256s";
    if (oid_is_equal(OID_SLH_DSA_SHAKE_256F, mechanismId)) return "SLH-DSA-SHAKE-256f";
    if (oid_is_equal(OID_ED25519, mechanismId)) return "Ed25519";
    if (oid_is_equal(OID_ED448, mechanismId)) return "Ed448";
    //  DSTU 9212 "Vershyna" is offered the same way; its identifiers are temporary, not agreed
    if (oid_is_equal(OID_DSTU9212_128_64, mechanismId)) return "DSTU-9212-128-64";
    if (oid_is_equal(OID_DSTU9212_256_128, mechanismId)) return "DSTU-9212-256-128";
    if (oid_is_equal(OID_DSTU9212_384_192, mechanismId)) return "DSTU-9212-384-192";
    if (oid_is_equal(OID_DSTU9212_512_256, mechanismId)) return "DSTU-9212-512-256";
    return nullptr;
}

static CM_ERROR build_mldsa_parameters (
        const char* mechanismId,
        ParsonHelper& json
)
{
    CM_ERROR cm_err = RET_OK;
    JSON_Array* ja = nullptr;

    CHECK_JSON(json.setString("name", mldsa_name(mechanismId)));
    (void)json.setArray("keyParam");
    ja = json.setArray("signAlgo");
    DO_JSON(json_array_append_string(ja, mechanismId));

cleanup:
    return cm_err;
}

//  ML-KEM (RFC 9935), DSTU 8961 "Skelya", X25519 and X448 (RFC 8410): the identifier of the key is the mechanism; the key has neither
//  parameters nor signature algorithms - it is a recipient key of encrypted data
static const char* recipient_key_name (
        const char* mechanismId
)
{
    if (oid_is_equal(OID_ML_KEM_512, mechanismId)) return "ML-KEM-512";
    if (oid_is_equal(OID_ML_KEM_768, mechanismId)) return "ML-KEM-768";
    if (oid_is_equal(OID_ML_KEM_1024, mechanismId)) return "ML-KEM-1024";
    if (oid_is_equal(OID_DSTU8961_256_128, mechanismId)) return "DSTU-8961-256-128";
    if (oid_is_equal(OID_DSTU8961_384_192, mechanismId)) return "DSTU-8961-384-192";
    if (oid_is_equal(OID_DSTU8961_512_256, mechanismId)) return "DSTU-8961-512-256";
    if (oid_is_equal(OID_X25519, mechanismId)) return "X25519";
    if (oid_is_equal(OID_X448, mechanismId)) return "X448";
    return nullptr;
}

static CM_ERROR build_recipient_key_parameters (
        const char* mechanismId,
        ParsonHelper& json
)
{
    CM_ERROR cm_err = RET_OK;

    CHECK_JSON(json.setString("name", recipient_key_name(mechanismId)));
    (void)json.setArray("keyParam");
    (void)json.setArray("signAlgo");

cleanup:
    return cm_err;
}

static CM_ERROR build_dstu_keywrap_parameters (
        const char* mechanismId,
        ParsonHelper& json
)
{
    CM_ERROR cm_err = RET_OK;
    JSON_Array* ja = nullptr;
    const bool is_dstu7624wrap = oid_is_equal(OID_DSTU7624_WRAP, mechanismId);

    CHECK_JSON(json.setString("name", (is_dstu7624wrap) ? "DSTU7624-WRAP" : "GOST28147-WRAP (DSTU)"));
    ja = json.setArray("keyAlgo");
    DO_JSON(json_array_append_string(ja, OID_DSTU4145_PARAM_PB_LE));
    ja = json.setArray("dhKdf");
    DO_JSON(json_array_append_string(ja, (is_dstu7624wrap) ? OID_COFACTOR_DH_DSTU7564_KDF : OID_COFACTOR_DH_GOST34311_KDF));
    DO_JSON(json_array_append_string(ja, (is_dstu7624wrap) ? OID_STD_DH_DSTU7564_KDF : OID_STD_DH_GOST34311_KDF));

cleanup:
    return cm_err;
}


CM_ERROR CmPkcs12::keyInfoToJson (
        const StoreKeyInfo& keyInfo,
        JSON_Object* joResult
)
{
    CM_ERROR cm_err = RET_OK;

    DO_JSON(json_object_set_string(joResult, "id", keyInfo.id.c_str()));
    DO_JSON(json_object_set_string(joResult, "mechanismId", keyInfo.mechanismId.c_str()));
    DO_JSON(json_object_set_string(joResult, "parameterId", keyInfo.parameterId.c_str()));

    DO_JSON(json_object_set_value(joResult, "signAlgo", json_value_init_array()));
    cm_err = CmPkcs12::signAlgoByMechanismId(keyInfo.mechanismId.c_str(), json_object_get_array(joResult, "signAlgo"), keyInfo.parameterId.c_str());
    if (cm_err != RET_OK) return cm_err;

    DO_JSON(json_object_set_string(joResult, "publicKey", keyInfo.publicKey.c_str()));
    if (!keyInfo.label.empty()) {
        DO_JSON(json_object_set_string(joResult, "label", keyInfo.label.c_str()));
    }

cleanup:
    return cm_err;
}

CM_ERROR CmPkcs12::listMechanisms (
        JSON_Array* jaMechanisms
)
{
    CM_ERROR cm_err = RET_OK;
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU4145_PARAM_PB_LE));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU7624_WRAP));
    DO_JSON(json_array_append_string(jaMechanisms, OID_GOST28147_WRAP));
    DO_JSON(json_array_append_string(jaMechanisms, OID_EC_KEY));
    DO_JSON(json_array_append_string(jaMechanisms, OID_RSA));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ML_DSA_44));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ML_DSA_65));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ML_DSA_87));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHA2_128S));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHA2_128F));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHA2_192S));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHA2_192F));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHA2_256S));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHA2_256F));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHAKE_128S));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHAKE_128F));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHAKE_192S));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHAKE_192F));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHAKE_256S));
    DO_JSON(json_array_append_string(jaMechanisms, OID_SLH_DSA_SHAKE_256F));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ED25519));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ED448));
    DO_JSON(json_array_append_string(jaMechanisms, OID_X25519));
    DO_JSON(json_array_append_string(jaMechanisms, OID_X448));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU9212_128_64));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU9212_256_128));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU9212_384_192));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU9212_512_256));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ML_KEM_512));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ML_KEM_768));
    DO_JSON(json_array_append_string(jaMechanisms, OID_ML_KEM_1024));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU8961_256_128));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU8961_384_192));
    DO_JSON(json_array_append_string(jaMechanisms, OID_DSTU8961_512_256));

cleanup:
    return cm_err;
}

CM_ERROR CmPkcs12::mechanismParamsToJson (
        const char* mechanismId,
        CM_JSON_PCHAR* jsonResult
)
{
    ParsonHelper json;
    if (!json.create()) return RET_CM_GENERAL_ERROR;

    CM_ERROR cm_err = RET_CM_INVALID_MECHANISM;
    if (oid_is_equal(OID_DSTU4145_PARAM_PB_LE, mechanismId)) {
        cm_err = build_dstu_parameters(json);
    }
    else if (oid_is_equal(OID_EC_KEY, mechanismId)) {
        cm_err = build_ecdsa_parameters(json);
    }
    else if (oid_is_equal(OID_RSA, mechanismId)) {
        cm_err = build_rsa_parameters(json);
    }
    else if (oid_is_equal(OID_DSTU7624_WRAP, mechanismId) || oid_is_equal(OID_GOST28147_WRAP, mechanismId)) {
        cm_err = build_dstu_keywrap_parameters(mechanismId, json);
    }
    else if (mldsa_name(mechanismId)) {
        cm_err = build_mldsa_parameters(mechanismId, json);
    }
    else if (recipient_key_name(mechanismId)) {
        cm_err = build_recipient_key_parameters(mechanismId, json);
    }
    if (cm_err != RET_OK) return cm_err;

    CHECK_JSON(json.serialize((char**)jsonResult));

cleanup:
    return cm_err;
}

CM_ERROR CmPkcs12::sessionInfoToJson (
        const string& filename,
        CM_JSON_PCHAR* jsonResult
)
{
    ParsonHelper json;
    if (!json.create()) return RET_CM_GENERAL_ERROR;

    CM_ERROR cm_err = RET_OK;
    CHECK_JSON(json.setString("id", !filename.empty() ? filename.c_str() : FILENAME_ON_MEMORY));
    CHECK_JSON(json.setString("description", CM_SESSION_DESCRIPTION));
    CHECK_JSON(json.setString("manufacturer", CM_SESSION_MANUFACTURER));
    CHECK_JSON(json.setString("label", ""));
    CHECK_JSON(json.setString("model", ""));
    CHECK_JSON(json.setString("serial", ""));
    cm_err = listMechanisms(json.setArray("mechanisms"));
    if (cm_err != RET_OK) return cm_err;

    CHECK_JSON(json.serialize((char**)jsonResult));

cleanup:
    return cm_err;
}

CM_ERROR CmPkcs12::signAlgoByMechanismId (
        const char* oid,
        JSON_Array* jaSignAlgos,
        const char* parameterId
)
{
    size_t cnt = 0;
    const char** sign_algos = nullptr;
    if (oid_is_equal(OID_EC_KEY, oid) && parameterId && oid_is_equal(OID_SM2DSA_P256, parameterId)) {
        return (json_array_append_string(jaSignAlgos, OID_SM2_WITH_SM3) == JSONSuccess) ? RET_OK : RET_CM_JSON_FAILURE;
    }
    if (
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, oid) ||
        oid_is_parent(OID_DSTU4145_WITH_GOST3411, oid)
    ) {
        cnt = SIGN_ALGO_DSTU_NUMBER;
        sign_algos = SIGN_ALGO_DSTU;
    }
    else if (oid_is_equal(OID_EC_KEY, oid)) {
        cnt = SIGN_ALGO_ECDSA_NUMBER;
        sign_algos = SIGN_ALGOS_ECDSA;
    }
    else if (oid_is_equal(OID_RSA, oid)) {
        cnt = SIGN_ALGO_RSA_NUMBER;
        sign_algos = SIGN_ALGOS_RSA;
    }

    CM_ERROR cm_err = RET_OK;
    //  ECDSA: the algorithm with the hash of the size of the curve goes first (RFC 5753, 8)
    const char* first = (sign_algos == SIGN_ALGOS_ECDSA) ? ecdsa_signalgo_by_curve(parameterId) : nullptr;
    if (mldsa_name(oid)) {
        DO_JSON(json_array_append_string(jaSignAlgos, oid));
    }
    if (first) {
        DO_JSON(json_array_append_string(jaSignAlgos, first));
    }
    for (size_t i = 0; i < cnt; i++) {
        if (first && oid_is_equal(first, sign_algos[i])) continue;
        DO_JSON(json_array_append_string(jaSignAlgos, sign_algos[i]));
    }

cleanup:
    return cm_err;
}

