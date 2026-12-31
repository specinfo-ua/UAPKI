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

#define FILE_MARKER "common/pkix/private-key.c"

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <string.h>
#include "private-key.h"
#include "key-trans.h"
#include "aid.h"
#include "cm-errors.h"
#include "dstu4145-params.h"
#include "ecdsa-params.h"
#include "macros-internal.h"
#include "oids.h"
#include "oid-utils.h"
#include "uapkif.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
    #include "ba-utils.h"
    #define DEBUG_OUTCON(expression) expression
#endif


static const char* HEX_DKE_BY_DEFAULT = "A9D6EB45F13C708280C4967B231F5EADF658EBA4C037291D38D96BF025CA4E17"
                                        "F8E9720DC615B43A28975F0BC1DEA36438B564EA2C179FD0123E6DB8FAC57904";


static int private_key_generate_dstu(const char* alg, const char* curve, ByteArray** key)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    AlgorithmIdentifier_t* aid = NULL;
    EcCtx* ec_ctx = NULL;
    ByteArray* d = NULL;
    EcParamsId ec_id;

    CHECK_PARAM(alg != NULL);
    CHECK_PARAM(key != NULL);

    if (curve == NULL) {
        curve = OID_DSTU4145_PARAM_M257_PB;
    }

    ec_id = ecid_from_oid(curve);
    if (ec_id == EC_PARAMS_ID_UNDEFINED) {
        SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
    }

    CHECK_NOT_NULL(ec_ctx = ec_alloc_default(ec_id));

    ASN_ALLOC(privkey);
    DO(asn_long2INTEGER(&privkey->version, 0));

    DO(aid_create_dstu4145_default(alg, curve, &aid));

    DO(asn_copy(get_AlgorithmIdentifier_desc(), aid, &privkey->privateKeyAlgorithm));

    DO(dstu4145_generate_privkey(ec_ctx, &d));
    DO(asn_ba2OCTSTRING(d, &privkey->privateKey));
    DO(asn_encode_ba(get_PrivateKeyInfo_desc(), privkey, key));

cleanup:
    ba_free_private(d);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    ec_free(ec_ctx);
    asn_free(get_AlgorithmIdentifier_desc(), aid);
    return ret;
}

static int private_key_generate_ec(const char* alg, const char* curve, ByteArray** key)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    AlgorithmIdentifier_t* aid = NULL;
    ECPrivateKey_t *ec_key = NULL;
    ByteArray* ec_key_encoded = NULL;
    EcCtx* ec_ctx = NULL;
    ByteArray* d = NULL;
    EcParamsId ec_id;

    CHECK_PARAM(alg != NULL);
    CHECK_PARAM(key != NULL);

    ec_id = ecid_from_oid(curve);
    if (ec_id == EC_PARAMS_ID_UNDEFINED) {
        SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
    }

    CHECK_NOT_NULL(ec_ctx = ec_alloc_default(ec_id));

    ASN_ALLOC(privkey);
    DO(asn_long2INTEGER(&privkey->version, 0));

    DO(aid_create_ec_default(alg, curve, &aid));

    DO(asn_copy(get_AlgorithmIdentifier_desc(), aid, &privkey->privateKeyAlgorithm));

    if (oid_is_equal(alg, OID_EC_KEY)) {
        DO(ecdsa_generate_privkey(ec_ctx, &d));
    }

    ASN_ALLOC(ec_key);
    DO(asn_long2INTEGER(&ec_key->version, 1));
    DO(asn_ba2OCTSTRING(d, &ec_key->privateKey));
    DO(asn_encode_ba(get_ECPrivateKey_desc(), ec_key, &ec_key_encoded));

    DO(asn_ba2OCTSTRING(ec_key_encoded, &privkey->privateKey));
    DO(asn_encode_ba(get_PrivateKeyInfo_desc(), privkey, key));

cleanup:
    ba_free_private(d);
    ba_free_private(ec_key_encoded);
    asn_free(get_ECPrivateKey_desc(), ec_key);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    ec_free(ec_ctx);
    asn_free(get_AlgorithmIdentifier_desc(), aid);
    return ret;
}

static int private_key_generate_rsa(const char* bits, ByteArray** key)
{
    int ret = RET_OK;
    AlgorithmIdentifier_t* aid = NULL;
    PrivateKeyInfo_t* privkey = NULL;
    RSAPrivateKey_t* rsaprivkey = NULL;
    ByteArray* encoded = NULL;
    ByteArray* e = NULL;
    ByteArray* n = NULL;
    ByteArray* d = NULL;
    ByteArray* p = NULL;
    ByteArray* q = NULL;
    ByteArray* dmp1 = NULL;
    ByteArray* dmq1 = NULL;
    ByteArray* iqmp = NULL;
    static const uint8_t _e[] = {0x01, 0x00, 0x01};
    unsigned long rsabits = 0;

    CHECK_PARAM(key != NULL);

    if (bits == NULL) {
        bits = "2048";
    }

    //  Shorter keys are not generated (FIPS 186-5, 5.1)
    if (strcmp("2048", bits) == 0) rsabits = 2048;
    else if (strcmp("3072", bits) == 0) rsabits = 3072;
    else if (strcmp("4096", bits) == 0) rsabits = 4096;
    else if (strcmp("8192", bits) == 0) rsabits = 8192;

    if (rsabits == 0) {
        SET_ERROR(RET_CM_UNSUPPORTED_RSA_LEN);
    }

    CHECK_NOT_NULL(e = ba_alloc_from_uint8(_e, 3));
    DO(rsa_generate_privkey_ext(rsabits, e, &n, &d, &p, &q, &dmp1, &dmq1, &iqmp));

    ASN_ALLOC(rsaprivkey);
    DO(asn_long2INTEGER(&rsaprivkey->version, 0));

    DO(asn_ba2INTEGER(n, &rsaprivkey->modulus));
    DO(asn_ba2INTEGER(d, &rsaprivkey->privateExponent));
    DO(asn_ba2INTEGER(e, &rsaprivkey->publicExponent));
    DO(asn_ba2INTEGER(p, &rsaprivkey->prime1));
    DO(asn_ba2INTEGER(q, &rsaprivkey->prime2));
    DO(asn_ba2INTEGER(dmp1, &rsaprivkey->exponent1));
    DO(asn_ba2INTEGER(dmq1, &rsaprivkey->exponent2));
    DO(asn_ba2INTEGER(iqmp, &rsaprivkey->coefficient));

    DO(asn_encode_ba(get_RSAPrivateKey_desc(), rsaprivkey, &encoded));

    DO(aid_create_rsa(&aid));

    ASN_ALLOC(privkey);
    DO(asn_long2INTEGER(&privkey->version, 0));
    DO(asn_copy(get_AlgorithmIdentifier_desc(), aid, &privkey->privateKeyAlgorithm));
    DO(asn_ba2OCTSTRING(encoded, &privkey->privateKey));
    DO(asn_encode_ba(get_PrivateKeyInfo_desc(), privkey, key));

cleanup:

    ba_free(e);
    ba_free(n);
    ba_free_private(d);
    ba_free_private(p);
    ba_free_private(q);
    ba_free_private(dmq1);
    ba_free_private(dmp1);
    ba_free_private(iqmp);
    ba_free_private(encoded);

    asn_free(get_PrivateKeyInfo_desc(), privkey);
    asn_free(get_RSAPrivateKey_desc(), rsaprivkey);
    asn_free(get_AlgorithmIdentifier_desc(), aid);

    return ret;
}

//  ML-DSA (RFC 9881): the identifier of the key names the parameter set, 0 for another identifier
static int mldsa_params_from_oid(const char* oid)
{
    if (oid_is_equal(OID_ML_DSA_44, oid)) return MLDSA_44;
    if (oid_is_equal(OID_ML_DSA_65, oid)) return MLDSA_65;
    if (oid_is_equal(OID_ML_DSA_87, oid)) return MLDSA_87;
    return 0;
}

//  DSTU 9212 "Vershyna": the mode, 0 for another identifier
static int dstu9212_params_from_oid(const char* oid)
{
    if (oid_is_equal(OID_DSTU9212_128_64, oid)) return DSTU9212_128_64;
    if (oid_is_equal(OID_DSTU9212_256_128, oid)) return DSTU9212_256_128;
    if (oid_is_equal(OID_DSTU9212_384_192, oid)) return DSTU9212_384_192;
    if (oid_is_equal(OID_DSTU9212_512_256, oid)) return DSTU9212_512_256;
    return 0;
}

//  ML-KEM (RFC 9935): the identifier of the key names the parameter set, 0 for another identifier
static int mlkem_params_from_oid(const char* oid)
{
    if (oid_is_equal(OID_ML_KEM_512, oid)) return MLKEM_512;
    if (oid_is_equal(OID_ML_KEM_768, oid)) return MLKEM_768;
    if (oid_is_equal(OID_ML_KEM_1024, oid)) return MLKEM_1024;
    return 0;
}

//  DSTU 8961 "Skelya": the mode, 0 for another identifier
static int dstu8961_params_from_oid(const char* oid)
{
    if (oid_is_equal(OID_DSTU8961_256_128, oid)) return DSTU8961_256_128;
    if (oid_is_equal(OID_DSTU8961_384_192, oid)) return DSTU8961_384_192;
    if (oid_is_equal(OID_DSTU8961_512_256, oid)) return DSTU8961_512_256;
    return 0;
}

//  The keys that are their own signature algorithm and sign a message representative: ML-DSA and DSTU 9212.
//  The national algorithm is carried in the formats of the international one (RFC 9881)
static bool is_mu_key(const char* oid)
{
    return (mldsa_params_from_oid(oid) != 0) || (dstu9212_params_from_oid(oid) != 0);
}

//  The keys of key encapsulation: ML-KEM and DSTU 8961. The national algorithm is carried in the formats of the
//  international one (RFC 9935)
static bool is_kem_key(const char* oid)
{
    return (mlkem_params_from_oid(oid) != 0) || (dstu8961_params_from_oid(oid) != 0);
}

//  The keys of the lattice algorithms, kept by their seed or as the full key of the standard
static bool is_lattice_key(const char* oid)
{
    return is_mu_key(oid) || is_kem_key(oid);
}

static size_t lattice_key_seed_size(const char* oid)
{
    if (mldsa_params_from_oid(oid) != 0) return MLDSA_SEED_SIZE;
    if (mlkem_params_from_oid(oid) != 0) return MLKEM_SEED_SIZE;
    if (dstu9212_params_from_oid(oid) != 0) return dstu9212_seed_size((Dstu9212Params)dstu9212_params_from_oid(oid));
    return dstu8961_seed_size((Dstu8961Params)dstu8961_params_from_oid(oid));
}

static size_t lattice_key_privkey_size(const char* oid)
{
    if (mldsa_params_from_oid(oid) != 0) return mldsa_privkey_size((MldsaParams)mldsa_params_from_oid(oid));
    if (mlkem_params_from_oid(oid) != 0) return mlkem_privkey_size((MlkemParams)mlkem_params_from_oid(oid));
    if (dstu9212_params_from_oid(oid) != 0) return dstu9212_privkey_size((Dstu9212Params)dstu9212_params_from_oid(oid));
    return dstu8961_privkey_size((Dstu8961Params)dstu8961_params_from_oid(oid));
}

static int lattice_key_generate_seed(const char* oid, ByteArray** seed)
{
    if (mldsa_params_from_oid(oid) != 0) return mldsa_generate_seed(seed);
    if (mlkem_params_from_oid(oid) != 0) return mlkem_generate_seed(seed);
    if (dstu9212_params_from_oid(oid) != 0) return dstu9212_generate_seed((Dstu9212Params)dstu9212_params_from_oid(oid), seed);
    return dstu8961_generate_seed((Dstu8961Params)dstu8961_params_from_oid(oid), seed);
}

static int lattice_key_from_seed(const char* oid, const ByteArray* seed, ByteArray** sk, ByteArray** pk)
{
    if (mldsa_params_from_oid(oid) != 0) return mldsa_keypair_from_seed((MldsaParams)mldsa_params_from_oid(oid), seed, sk, pk);
    if (mlkem_params_from_oid(oid) != 0) return mlkem_keypair_from_seed((MlkemParams)mlkem_params_from_oid(oid), seed, sk, pk);
    if (dstu9212_params_from_oid(oid) != 0) return dstu9212_keypair_from_seed((Dstu9212Params)dstu9212_params_from_oid(oid), seed, sk, pk);
    return dstu8961_keypair_from_seed((Dstu8961Params)dstu8961_params_from_oid(oid), seed, sk, pk);
}

static int lattice_key_get_pubkey(const char* oid, const ByteArray* sk, ByteArray** pk)
{
    if (mldsa_params_from_oid(oid) != 0) return mldsa_get_pubkey((MldsaParams)mldsa_params_from_oid(oid), sk, pk);
    if (mlkem_params_from_oid(oid) != 0) return mlkem_get_pubkey((MlkemParams)mlkem_params_from_oid(oid), sk, pk);
    if (dstu9212_params_from_oid(oid) != 0) return dstu9212_get_pubkey((Dstu9212Params)dstu9212_params_from_oid(oid), sk, pk);
    return dstu8961_get_pubkey((Dstu8961Params)dstu8961_params_from_oid(oid), sk, pk);
}

//  EdDSA, X25519, X448 (RFC 8410): the identifier of the key names the curve; the key size, 0 for another identifier
static size_t edwards_key_size(const char* oid)
{
    if (oid_is_equal(OID_ED25519, oid) || oid_is_equal(OID_X25519, oid)) return 32;
    if (oid_is_equal(OID_ED448, oid)) return 57;
    if (oid_is_equal(OID_X448, oid)) return 56;
    return 0;
}

static EdwardsCurve edwards_curve(const char* oid)
{
    return (oid_is_equal(OID_ED25519, oid) || oid_is_equal(OID_X25519, oid)) ? EDWARDS_25519 : EDWARDS_448;
}

static bool is_eddsa_key(const char* oid)
{
    return oid_is_equal(OID_ED25519, oid) || oid_is_equal(OID_ED448, oid);
}

//  The private key (RFC 8410, 7): privateKey is the DER of OCTET STRING with the key, the parameters are absent
static int private_key_generate_edwards(const char* alg, ByteArray** key)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    ByteArray* inner = NULL;
    ByteArray* random = NULL;
    const size_t size = edwards_key_size(alg);

    CHECK_NOT_NULL(random = ba_alloc_by_len(size));
    DO(drbg_random(random));
    CHECK_NOT_NULL(inner = ba_alloc_by_len(2 + size));
    DO(ba_set_byte(inner, 0, 0x04));
    DO(ba_set_byte(inner, 1, (uint8_t)size));
    DO(ba_copy(random, 0, size, inner, 2));

    ASN_ALLOC(privkey);
    DO(asn_long2INTEGER(&privkey->version, 0));
    DO(asn_set_oid_from_text(alg, &privkey->privateKeyAlgorithm.algorithm));
    DO(asn_ba2OCTSTRING(inner, &privkey->privateKey));
    DO(asn_encode_ba(get_PrivateKeyInfo_desc(), privkey, key));

cleanup:
    ba_free_private(random);
    ba_free_private(inner);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

static int edwards_key_material(const PrivateKeyInfo_t* privkey, const char* algo, ByteArray** sk, ByteArray** pk)
{
    int ret = RET_OK;
    const uint8_t* buf = privkey->privateKey.buf;
    const size_t size = edwards_key_size(algo);
    ByteArray* my_sk = NULL;

    if ((privkey->privateKeyAlgorithm.parameters != NULL) || ((size_t)privkey->privateKey.size != 2 + size)
        || (buf[0] != 0x04) || (buf[1] != size)) {
        SET_ERROR(RET_CM_INVALID_KEY);
    }
    CHECK_NOT_NULL(my_sk = ba_alloc_from_uint8(buf + 2, size));
    if (pk) {
        DO(is_eddsa_key(algo) ? eddsa_get_pubkey(edwards_curve(algo), my_sk, pk) : xdh(edwards_curve(algo), my_sk, NULL, pk));
    }
    if (sk) {
        *sk = my_sk;
        my_sk = NULL;
    }

cleanup:
    ba_free_private(my_sk);
    return ret;
}

//  The private key of ML-DSA in the seed format (RFC 9881, 6): privateKey is the DER of [0] IMPLICIT OCTET STRING (32),
//  the parameters of the algorithm are absent. A key of DSTU 9212 is made the same way: its seed is rho || rho1 || key.
//  So are the keys of ML-KEM (RFC 9935, 6: the seed is d || z, 64 bytes) and of DSTU 8961 (the key and the
//  synchronization vector of the generator)
static int private_key_generate_lattice(const char* alg, ByteArray** key)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    ByteArray* seed = NULL;
    ByteArray* inner = NULL;
    const size_t seed_size = lattice_key_seed_size(alg);
    const size_t header = (seed_size < 0x80) ? 2 : 3;

    DO(lattice_key_generate_seed(alg, &seed));
    if ((ba_get_len(seed) != seed_size) || (seed_size > 0xFF)) {
        SET_ERROR(RET_CM_GENERAL_ERROR);
    }
    CHECK_NOT_NULL(inner = ba_alloc_by_len(header + seed_size));
    DO(ba_set_byte(inner, 0, 0x80));
    if (header == 2) {
        DO(ba_set_byte(inner, 1, (uint8_t)seed_size));
    }
    else {
        DO(ba_set_byte(inner, 1, 0x81));
        DO(ba_set_byte(inner, 2, (uint8_t)seed_size));
    }
    DO(ba_copy(seed, 0, seed_size, inner, header));

    ASN_ALLOC(privkey);
    DO(asn_long2INTEGER(&privkey->version, 0));
    DO(asn_set_oid_from_text(alg, &privkey->privateKeyAlgorithm.algorithm));
    DO(asn_ba2OCTSTRING(inner, &privkey->privateKey));
    DO(asn_encode_ba(get_PrivateKeyInfo_desc(), privkey, key));

cleanup:
    ba_free_private(seed);
    ba_free_private(inner);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

//  The length of a DER element at buf: the header in *header, the content in *content; false for a bad encoding
static bool der_element(const uint8_t* buf, size_t len, size_t* header, size_t* content)
{
    size_t n, i, value = 0;

    if (len < 2) return false;
    if (buf[1] < 0x80) {
        *header = 2;
        *content = buf[1];
    }
    else {
        n = buf[1] & 0x7F;
        if ((n == 0) || (n > 3) || (len < 2 + n)) return false;
        for (i = 0; i < n; i++) {
            value = (value << 8) | buf[2 + i];
        }
        *header = 2 + n;
        *content = value;
    }
    return (*header + *content) <= len;
}

//  The expanded private key and the public key of ML-DSA (and of DSTU 9212) from the three formats of RFC 9881, 6:
//  seed [0] OCTET STRING, expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } (they must agree).
//  The keys of ML-KEM have the same three formats (RFC 9935, 6), and so do the keys of DSTU 8961
static int lattice_key_material(const PrivateKeyInfo_t* privkey, const char* algo, ByteArray** sk, ByteArray** pk)
{
    int ret = RET_OK;
    const uint8_t* buf = privkey->privateKey.buf;
    const size_t len = (size_t)privkey->privateKey.size;
    const size_t sk_size = lattice_key_privkey_size(algo);
    const size_t seed_size = lattice_key_seed_size(algo);
    size_t header = 0, content = 0, h2 = 0, c2 = 0;
    ByteArray* seed = NULL;
    ByteArray* expanded = NULL;
    ByteArray* my_sk = NULL;
    ByteArray* my_pk = NULL;

    if ((sk_size == 0) || (privkey->privateKeyAlgorithm.parameters != NULL) || !der_element(buf, len, &header, &content)
        || (header + content != len)) {
        SET_ERROR(RET_CM_INVALID_KEY);
    }

    if ((buf[0] == 0x80) && (content == seed_size)) {
        CHECK_NOT_NULL(seed = ba_alloc_from_uint8(buf + header, content));
    }
    else if ((buf[0] == 0x04) && (content == sk_size)) {
        CHECK_NOT_NULL(expanded = ba_alloc_from_uint8(buf + header, content));
    }
    else if (buf[0] == 0x30) {
        const uint8_t* p = buf + header;
        if (!der_element(p, content, &h2, &c2) || (p[0] != 0x04) || (c2 != seed_size)) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
        CHECK_NOT_NULL(seed = ba_alloc_from_uint8(p + h2, c2));
        p += h2 + c2;
        content -= h2 + c2;
        if (!der_element(p, content, &h2, &c2) || (p[0] != 0x04) || (c2 != sk_size) || (h2 + c2 != content)) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
        CHECK_NOT_NULL(expanded = ba_alloc_from_uint8(p + h2, c2));
    }
    else {
        SET_ERROR(RET_CM_INVALID_KEY);
    }

    if (seed) {
        DO(lattice_key_from_seed(algo, seed, &my_sk, &my_pk));
        if (expanded && (ba_cmp(expanded, my_sk) != 0)) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
    }
    else {
        DO(lattice_key_get_pubkey(algo, expanded, &my_pk));
        my_sk = expanded;
        expanded = NULL;
    }

    if (sk) {
        *sk = my_sk;
        my_sk = NULL;
    }
    if (pk) {
        *pk = my_pk;
        my_pk = NULL;
    }

cleanup:
    ba_free_private(seed);
    ba_free_private(expanded);
    ba_free_private(my_sk);
    ba_free(my_pk);
    return ret;
}

//  SLH-DSA (RFC 9909, 7): privateKey is the private key of FIPS 205 as it is, the parameters are absent
static int private_key_generate_slhdsa(const char* alg, ByteArray** key)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    ByteArray* sk = NULL;

    DO(slhdsa_generate_keypair((SlhdsaParams)slhdsa_params_from_oid(alg), &sk, NULL));

    ASN_ALLOC(privkey);
    DO(asn_long2INTEGER(&privkey->version, 0));
    DO(asn_set_oid_from_text(alg, &privkey->privateKeyAlgorithm.algorithm));
    DO(asn_ba2OCTSTRING(sk, &privkey->privateKey));
    DO(asn_encode_ba(get_PrivateKeyInfo_desc(), privkey, key));

cleanup:
    ba_free_private(sk);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

static int slhdsa_key_material(const PrivateKeyInfo_t* privkey, const char* algo, ByteArray** sk, ByteArray** pk)
{
    int ret = RET_OK;
    const SlhdsaParams params = (SlhdsaParams)slhdsa_params_from_oid(algo);
    ByteArray* my_sk = NULL;

    if ((privkey->privateKeyAlgorithm.parameters != NULL) || ((size_t)privkey->privateKey.size != slhdsa_privkey_size(params))) {
        SET_ERROR(RET_CM_INVALID_KEY);
    }
    DO(asn_OCTSTRING2ba(&privkey->privateKey, &my_sk));
    if (pk) {
        DO(slhdsa_get_pubkey(params, my_sk, pk));
    }
    if (sk) {
        *sk = my_sk;
        my_sk = NULL;
    }

cleanup:
    ba_free_private(my_sk);
    return ret;
}

//  The keys whose identifier names the parameter set: AlgorithmIdentifier has no parameters
//  (RFC 9881, 2; RFC 9909, 3; RFC 9935, 3; RFC 8410, 3)
static bool is_key_without_params(const char* oid)
{
    return is_lattice_key(oid) || (edwards_key_size(oid) != 0) || (slhdsa_params_from_oid(oid) != 0);
}

static int key_without_params_material(const PrivateKeyInfo_t* privkey, const char* algo, ByteArray** sk, ByteArray** pk)
{
    if (is_lattice_key(algo)) return lattice_key_material(privkey, algo, sk, pk);
    if (edwards_key_size(algo) != 0) return edwards_key_material(privkey, algo, sk, pk);
    return slhdsa_key_material(privkey, algo, sk, pk);
}

int private_key_generate(const char *alg, const char* param, ByteArray** key)
{
    if (is_lattice_key(alg)) {
        return private_key_generate_lattice(alg, key);
    }
    if (edwards_key_size(alg) != 0) {
        return private_key_generate_edwards(alg, key);
    }
    if (slhdsa_params_from_oid(alg) != 0) {
        return private_key_generate_slhdsa(alg, key);
    }

    if (
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, alg) || 
        oid_is_parent(OID_DSTU4145_WITH_GOST3411, alg)
    ) {
        return private_key_generate_dstu(
            !oid_is_equal(alg, OID_DSTU4145_WITH_GOST3411) ? alg : OID_DSTU4145_PARAM_PB_LE,
            param,
            key
        );
    }

    if (oid_is_equal(OID_EC_KEY, alg)) {
        if (param == NULL) {
            param = OID_NIST_P256;
        }

        return private_key_generate_ec(OID_EC_KEY, param, key);
    }

    if (oid_is_equal(OID_SM2, alg)) {
        if (param == NULL) {
            param = OID_SM2DSA_P256;
        }

        return private_key_generate_ec(OID_EC_KEY, param, key);
    }

    if (oid_is_equal(OID_RSA, alg)) {
        return private_key_generate_rsa(param, key);
    }

    return RET_CM_UNSUPPORTED_ALG;
}

static int private_key_get_param_dstu(const AlgorithmIdentifier_t* aid, char** param)
{
    int ret = RET_OK;
    DSTU4145Params_t* dstu4145_params = NULL;

    CHECK_NOT_NULL(dstu4145_params = asn_any2type(aid->parameters, get_DSTU4145Params_desc()));
    DO(dstu4145_params_get_std_oid(&aid->algorithm, &dstu4145_params->ellipticCurve, param));

cleanup:
    asn_free(get_DSTU4145Params_desc(), dstu4145_params);
    return ret;
}

static int private_key_get_param_ec(ANY_t* params, char** param)
{
    int ret = RET_OK;
    uint32_t ecid;

    CHECK_PARAM(params != NULL);

    *param = NULL;

    ecid = ecdsa_ecparams_get_ecid(params->buf, params->size);
    if (ecid == EC_PARAMS_ID_UNDEFINED) {
        SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
    }
    const char* s_oid = ecid_to_oid((EcParamsId)ecid);
    if (!s_oid) {
        SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
    }

    *param = strdup(s_oid);

cleanup:
    return ret;
}

static int private_key_get_param_rsa(OCTET_STRING_t* key, char** param)
{
    int ret = RET_OK;
    ByteArray* encoded_priv_key = NULL;
    RSAPrivateKey_t* rsaprivkey = NULL;
    ByteArray* n = NULL;
    int r;

    DO(asn_OCTSTRING2ba(key, &encoded_priv_key));
    CHECK_NOT_NULL(rsaprivkey = asn_decode_ba_with_alloc(get_RSAPrivateKey_desc(), encoded_priv_key));
    DO(asn_INTEGER2ba(&rsaprivkey->modulus, &n));
    MALLOC_CHECKED(*param, 8);
    r = snprintf(*param, 8, "%d", (int)(ba_get_len(n) * 8));
    if ((r < 0) || (r > 7)) {
        free(*param);
        *param = NULL;
    }

cleanup:
    ba_free(n);
    ba_free_private(encoded_priv_key);
    asn_free(get_RSAPrivateKey_desc(), rsaprivkey);
    return ret;
}

static int spki_get_param_rsa(ANY_t* params, char** param)
{
    int ret = RET_OK;
    RSAPublicKey_t* rsa_pubkey = NULL;
    ByteArray* n = NULL;
    int r;

    CHECK_NOT_NULL(rsa_pubkey = asn_any2type(params, get_RSAPublicKey_desc()));
    DO(asn_INTEGER2ba(&rsa_pubkey->modulus, &n));
    MALLOC_CHECKED(*param, 8);
    r = snprintf(*param, 8, "%d", (int)(ba_get_len(n) * 8));
    if ((r < 0) || (r > 7)) {
        free(*param);
        *param = NULL;
    }

cleanup:
    ba_free(n);
    asn_free(get_RSAPublicKey_desc(), rsa_pubkey);
    return ret;
}

int private_key_get_info(const ByteArray* key, char** alg, char** param)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    char* algo = NULL;
    char* params = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(alg != NULL || param != NULL);

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &algo));

    if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, algo) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, algo)) {
        DO(private_key_get_param_dstu(&privkey->privateKeyAlgorithm, &params));
    }
    else if (oid_is_equal(OID_EC_KEY, algo) ||
        oid_is_equal(OID_SM2, algo)) {
        DO(private_key_get_param_ec(privkey->privateKeyAlgorithm.parameters, &params));
    }
    else if (oid_is_equal(OID_RSA, algo)) {
        DO(private_key_get_param_rsa(&privkey->privateKey, &params));
    }
    else if (is_key_without_params(algo)) {
        //  The identifier of the key names the parameter set: there is no separate parameter
        CHECK_NOT_NULL(params = strdup(""));
    }
    else {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

    if (alg) {
        *alg = algo;
        algo = NULL;
    }

    if (param) {
        *param = params;
        params = NULL;
    }

cleanup:
    free(algo);
    free(params);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

static int spki_create(const AlgorithmIdentifier_t* aid, const BIT_STRING_t* pubkey, ByteArray **out)
{
    int ret = RET_OK;
    SubjectPublicKeyInfo_t* spki = NULL;

    ASN_ALLOC(spki);
    DO(asn_copy(get_AlgorithmIdentifier_desc(), aid, &spki->algorithm));
    DO(asn_copy(get_BIT_STRING_desc(), pubkey, &spki->subjectPublicKey));
    DO(asn_encode_ba(get_SubjectPublicKeyInfo_desc(), spki, out));

cleanup:
    asn_free(get_SubjectPublicKeyInfo_desc(), spki);
    return ret;
}

static int private_key_get_spki_ec(PrivateKeyInfo_t* privkey, const char* algo, ByteArray** spki)
{
    int ret = RET_OK;
    EcCtx* ec_ctx = NULL;
    ByteArray* qx = NULL;
    ByteArray* qy = NULL;
    ByteArray* d = NULL;
    ByteArray* pubkey = NULL;
    ByteArray* encoded_pubkey = NULL;
    BIT_STRING_t* pubkey_bs = NULL;
    OCTET_STRING_t* pubkey_os = NULL;
    ECPrivateKey_t* ec_key = NULL;
    ByteArray* ec_key_encoded = NULL;
    char* curve_oid = NULL;

    if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, algo) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, algo)) {
        DO(dstu4145_params_get_ec(&privkey->privateKeyAlgorithm, &ec_ctx));
        DO(asn_OCTSTRING2ba(&privkey->privateKey, &d));
        DO(dstu4145_get_pubkey(ec_ctx, d, &qx, &qy));
        DO(dstu4145_compress_pubkey(ec_ctx, qx, qy, &pubkey));
        ASN_ALLOC(pubkey_os);
        DO(asn_ba2OCTSTRING(pubkey, pubkey_os));
        DO(asn_encode_ba(get_OCTET_STRING_desc(), pubkey_os, &encoded_pubkey));
        DO(asn_create_bitstring_from_ba(encoded_pubkey, &pubkey_bs));
    }
    else {
        EcParamsId ec_id;
        DO(private_key_get_param_ec(privkey->privateKeyAlgorithm.parameters, &curve_oid));
        if (curve_oid == NULL) {
            SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
        }

        DO(asn_OCTSTRING2ba(&privkey->privateKey, &ec_key_encoded));
        CHECK_NOT_NULL(ec_key = asn_decode_ba_with_alloc(get_ECPrivateKey_desc(), ec_key_encoded));
        DO(asn_OCTSTRING2ba(&ec_key->privateKey, &d));

        if ((ec_id = ecid_from_oid(curve_oid)) == EC_PARAMS_ID_UNDEFINED) {
            SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
        }
        CHECK_NOT_NULL(ec_ctx = ec_alloc_default(ec_id));
        if (oid_is_equal(OID_EC_KEY, algo) || 
            oid_is_equal(OID_SM2, algo)) {
            DO(ecdsa_get_pubkey(ec_ctx, d, &qx, &qy));
        }
        else { 
            SET_ERROR(RET_CM_UNSUPPORTED_ALG); 
        }
        
        CHECK_NOT_NULL(encoded_pubkey = ba_alloc_by_len(1));
        DO(ba_set(encoded_pubkey, 0x04));
        DO(ba_append(qx, 0, 0, encoded_pubkey));
        DO(ba_append(qy, 0, 0, encoded_pubkey));
        DO(asn_create_bitstring_from_ba(encoded_pubkey, &pubkey_bs));
    }

    DO(spki_create(&privkey->privateKeyAlgorithm, pubkey_bs, spki));

cleanup:
    free(curve_oid);
    ba_free(qx);
    ba_free(qy);
    ba_free(pubkey);
    ba_free(encoded_pubkey);
    ba_free_private(ec_key_encoded);
    ba_free_private(d);
    asn_free(get_ECPrivateKey_desc(), ec_key);
    asn_free(get_OCTET_STRING_desc(), pubkey_os);
    asn_free(get_BIT_STRING_desc(), pubkey_bs);
    ec_free(ec_ctx);
    if (ret == RET_UNSUPPORTED) ret = RET_CM_UNSUPPORTED_ELLIPTIC_CURVE;
    if (ret == RET_INVALID_EC_PARAMS) ret = RET_CM_INVALID_ELLIPTIC_CURVE;
    return ret;
}

static int private_key_get_spki_rsa(PrivateKeyInfo_t* rsaprivkey, ByteArray** spki)
{
    int ret = RET_OK;
    ByteArray* encoded_privkey = NULL;
    RSAPrivateKey_t* privkey = NULL;
    RSAPublicKey_t* pubkey = NULL;
    ByteArray* encoded_pubkey = NULL;
    BIT_STRING_t* pubkey_bs = NULL;

    DO(asn_OCTSTRING2ba(&rsaprivkey->privateKey, &encoded_privkey));
    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_RSAPrivateKey_desc(), encoded_privkey));
    ASN_ALLOC(pubkey);
    DO(asn_copy(get_INTEGER_desc(), &privkey->publicExponent, &pubkey->publicExponent));
    DO(asn_copy(get_INTEGER_desc(), &privkey->modulus, &pubkey->modulus));
    DO(asn_encode_ba(get_RSAPublicKey_desc(), pubkey, &encoded_pubkey));
    DO(asn_create_bitstring_from_ba(encoded_pubkey, &pubkey_bs));
    DO(spki_create(&rsaprivkey->privateKeyAlgorithm, pubkey_bs, spki));

cleanup:
    ba_free(encoded_pubkey);
    ba_free_private(encoded_privkey);
    asn_free(get_RSAPrivateKey_desc(), privkey);
    asn_free(get_RSAPublicKey_desc(), pubkey);
    asn_free(get_BIT_STRING_desc(), pubkey_bs);
    return ret;
}

//  A big-endian unsigned integer of at least min_len bytes: leading zeros are dropped, then it is padded on the left
static ByteArray* be_integer(const uint8_t* buf, size_t len, size_t min_len)
{
    ByteArray* ba = NULL;
    uint8_t* tmp;
    size_t n;

    while ((len > 1) && (buf[0] == 0)) {
        buf++;
        len--;
    }
    n = (len < min_len) ? min_len : len;
    if ((tmp = (uint8_t*)calloc(1, n)) == NULL) return NULL;
    memcpy(tmp + (n - len), buf, len);
    ba = ba_alloc_from_uint8(tmp, n);
    {
        //  Not memset(): a call the compiler may drop before free()
        volatile uint8_t* wipe = tmp;
        size_t i;
        for (i = 0; i < n; i++) wipe[i] = 0;
    }
    free(tmp);
    return ba;
}

//  The length in bytes of the order of the base point: the scalar of a private key is given at this length
static int ec_order_len(const EcCtx* ec_ctx, size_t* len)
{
    int ret = RET_OK;
    EcFieldType field_type;
    ByteArray *p = NULL, *a = NULL, *b = NULL, *n = NULL, *px = NULL, *py = NULL;
    int* f = NULL;
    const uint8_t* buf;
    size_t first = 0, last;

    DO(ec_get_params(ec_ctx, &field_type, &p, &f, &a, &b, &n, &px, &py));
    buf = ba_get_buf_const(n);
    last = ba_get_len(n);
    while ((last > 0) && (buf[last - 1] == 0)) last--;
    while ((first < last) && (buf[first] == 0)) first++;
    *len = last - first;

cleanup:
    ba_free(p);
    ba_free(a);
    ba_free(b);
    ba_free(n);
    ba_free(px);
    ba_free(py);
    free(f);
    return ret;
}

int private_key_get_integers(const ByteArray* key, ByteArray** values, size_t* count)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    ECPrivateKey_t* ec_key = NULL;
    RSAPrivateKey_t* rsa_key = NULL;
    ByteArray* encoded = NULL;
    ByteArray* d = NULL;
    EcCtx* ec_ctx = NULL;
    char* algo = NULL;
    char* curve_oid = NULL;
    size_t i, n = 0, order_len = 0;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(values != NULL);
    CHECK_PARAM(count != NULL);

    for (i = 0; i < PRIVATE_KEY_INTEGERS_MAX; i++) {
        values[i] = NULL;
    }
    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &algo));

    if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, algo) || oid_is_parent(OID_DSTU4145_WITH_DSTU7564, algo)) {
        //  The scalar of a DSTU 4145 key is kept with the least significant byte first
        uint8_t* buf;
        size_t len;

        DO(dstu4145_params_get_ec(&privkey->privateKeyAlgorithm, &ec_ctx));
        DO(ec_order_len(ec_ctx, &order_len));
        DO(asn_OCTSTRING2ba(&privkey->privateKey, &d));
        len = ba_get_len(d);
        if (len == 0) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
        DO(ba_swap(d));
        buf = (uint8_t*)ba_get_buf_const(d);
        CHECK_NOT_NULL(values[0] = be_integer(buf, len, order_len));
        n = 1;
    }
    else if (oid_is_equal(OID_EC_KEY, algo)) {
        EcParamsId ec_id;

        DO(private_key_get_param_ec(privkey->privateKeyAlgorithm.parameters, &curve_oid));
        if ((curve_oid == NULL) || ((ec_id = ecid_from_oid(curve_oid)) == EC_PARAMS_ID_UNDEFINED)) {
            SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
        }
        CHECK_NOT_NULL(ec_ctx = ec_alloc_default(ec_id));
        DO(ec_order_len(ec_ctx, &order_len));
        DO(asn_OCTSTRING2ba(&privkey->privateKey, &encoded));
        CHECK_NOT_NULL(ec_key = asn_decode_ba_with_alloc(get_ECPrivateKey_desc(), encoded));
        if (ec_key->privateKey.size <= 0) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
        CHECK_NOT_NULL(values[0] = be_integer(ec_key->privateKey.buf, (size_t)ec_key->privateKey.size, order_len));
        n = 1;
    }
    else if (oid_is_equal(OID_RSA, algo)) {
        const INTEGER_t* parts[PRIVATE_KEY_INTEGERS_MAX];

        DO(asn_OCTSTRING2ba(&privkey->privateKey, &encoded));
        CHECK_NOT_NULL(rsa_key = asn_decode_ba_with_alloc(get_RSAPrivateKey_desc(), encoded));
        parts[0] = &rsa_key->modulus;
        parts[1] = &rsa_key->publicExponent;
        parts[2] = &rsa_key->privateExponent;
        parts[3] = &rsa_key->prime1;
        parts[4] = &rsa_key->prime2;
        parts[5] = &rsa_key->exponent1;
        parts[6] = &rsa_key->exponent2;
        parts[7] = &rsa_key->coefficient;
        for (i = 0; i < PRIVATE_KEY_INTEGERS_MAX; i++) {
            if (parts[i]->size <= 0) {
                SET_ERROR(RET_CM_INVALID_KEY);
            }
            CHECK_NOT_NULL(values[i] = be_integer(parts[i]->buf, (size_t)parts[i]->size, 0));
        }
        n = PRIVATE_KEY_INTEGERS_MAX;
    }
    else {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }
    *count = n;

cleanup:
    if (ret != RET_OK) {
        for (i = 0; i < PRIVATE_KEY_INTEGERS_MAX; i++) {
            ba_free_private(values[i]);
            values[i] = NULL;
        }
    }
    free(algo);
    free(curve_oid);
    ba_free_private(encoded);
    ba_free_private(d);
    ec_free(ec_ctx);
    asn_free(get_ECPrivateKey_desc(), ec_key);
    asn_free(get_RSAPrivateKey_desc(), rsa_key);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

int private_key_get_spki(const ByteArray* key, ByteArray** spki)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    char* algo = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(spki != NULL);

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &algo));

    if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, algo) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, algo) ||
        oid_is_equal(OID_EC_KEY, algo) ||
        oid_is_equal(OID_SM2, algo)) {
        DO(private_key_get_spki_ec(privkey, algo, spki));
    }
    else if (oid_is_equal(OID_RSA, algo)) {
        DO(private_key_get_spki_rsa(privkey, spki));
    }
    else if (is_key_without_params(algo)) {
        ByteArray* pk = NULL;
        BIT_STRING_t* pubkey_bs = NULL;
        ret = key_without_params_material(privkey, algo, NULL, &pk);
        if (ret == RET_OK) ret = asn_create_bitstring_from_ba(pk, &pubkey_bs);
        if (ret == RET_OK) ret = spki_create(&privkey->privateKeyAlgorithm, pubkey_bs, spki);
        ba_free(pk);
        asn_free(get_BIT_STRING_desc(), pubkey_bs);
        if (ret != RET_OK) {
            SET_ERROR(ret);
        }
    }
    else {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

cleanup:
    free(algo);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

int spki_get_key_id(const ByteArray* baSpki, ByteArray** baKeyId)
{
    int ret = RET_OK;
    SubjectPublicKeyInfo_t* spki = NULL;
    ByteArray* pubkey = NULL;
    char* alg_oid = NULL;
    HashAlg hash_alg = HASH_ALG_SHA1;

    CHECK_PARAM(baSpki != NULL);
    CHECK_PARAM(baKeyId != NULL);

    CHECK_NOT_NULL(spki = asn_decode_ba_with_alloc(get_SubjectPublicKeyInfo_desc(), baSpki));

    DO(asn_BITSTRING2ba(&spki->subjectPublicKey, &pubkey));
    DO(asn_oid_to_text(&spki->algorithm.algorithm, &alg_oid));

    if (oid_is_parent(OID_DSTU4145_WITH_DSTU7564, alg_oid)
    ||  oid_is_parent(OID_DSTU4145_WITH_GOST3411, alg_oid)) {
        hash_alg = HASH_ALG_GOST34311;
    }

    DO(hash(hash_alg, pubkey, baKeyId));

cleanup:
    asn_free(get_SubjectPublicKeyInfo_desc(), spki);
    ba_free(pubkey);
    free(alg_oid);
    return ret;
}

//  DSTU 4145: the identifiers of an originator key in the polynomial basis and in the optimal normal basis
//  (z1273-20, clause 3, subclause 1)
static bool is_dstu4145_pb(const char* oid)
{
    return oid_is_equal(OID_DSTU4145_PARAM_PB_LE, oid) || oid_is_equal(OID_DSTU4145_WITH_DSTU7564_256_PB, oid);
}

static bool is_dstu4145_onb(const char* oid)
{
    return oid_is_equal(OID_DSTU4145_PARAM_ONB_LE, oid) || oid_is_equal(OID_DSTU4145_WITH_DSTU7564_256_ONB, oid);
}

//  DSTU 4145: the basis of a private key by its identifier, in either octet order
static bool is_dstu4145_key_pb(const char* oid)
{
    return oid_is_equal(OID_DSTU4145_PARAM_PB_LE, oid) || oid_is_equal(OID_DSTU4145_PARAM_PB_BE, oid);
}

static bool is_dstu4145_key_onb(const char* oid)
{
    return oid_is_equal(OID_DSTU4145_PARAM_ONB_LE, oid) || oid_is_equal(OID_DSTU4145_PARAM_ONB_BE, oid);
}

int spki_get_algo_param(const ByteArray* baSpki, char** algo, char** algoParam)
{
    int ret = RET_OK;
    SubjectPublicKeyInfo_t* spki = NULL;
    char* s_algo = NULL;
    char* s_param = NULL;

    CHECK_PARAM(baSpki != NULL);
    CHECK_PARAM((algo != NULL) && (algoParam != NULL));

    CHECK_NOT_NULL(spki = asn_decode_ba_with_alloc(get_SubjectPublicKeyInfo_desc(), baSpki));
    DO(asn_oid_to_text(&spki->algorithm.algorithm, &s_algo));

    if ((is_dstu4145_pb(s_algo) || is_dstu4145_onb(s_algo) || oid_is_equal(OID_EC_KEY, s_algo)) &&
        (!spki->algorithm.parameters || ((spki->algorithm.parameters->size == 2) && (spki->algorithm.parameters->buf[0] == 0x05)))) {
        //  The parameters of an originator key may be absent or NULL (RFC 5753, 3.1.1; z1273-20, clause 3, subclause 2):
        //  no curve is named
    }
    else if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, s_algo) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, s_algo)) {
        DO(private_key_get_param_dstu(&spki->algorithm, &s_param));
    }
    else if (oid_is_equal(OID_EC_KEY, s_algo) ||
        oid_is_equal(OID_SM2, s_algo)) {
        DO(private_key_get_param_ec(spki->algorithm.parameters, &s_param));
    }
    else if (oid_is_equal(OID_RSA, s_algo)) {
        DO(spki_get_param_rsa(spki->algorithm.parameters, &s_param));
    }
    else if (is_key_without_params(s_algo)) {
    }
    else {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

    if (s_algo) {
        *algo = s_algo;
        s_algo = NULL;
    }

    if (s_param) {
        *algoParam = s_param;
        s_param = NULL;
    }

cleanup:
    asn_free(get_SubjectPublicKeyInfo_desc(), spki);
    free(s_algo);
    free(s_param);
    return ret;
}

int spki_get_pubkey(const ByteArray* baSpki, ByteArray** baPubkey)
{
    int ret = RET_OK;
    SubjectPublicKeyInfo_t* spki = NULL;
    OCTET_STRING_t* os_pubkey = NULL;
    char* s_algo = NULL;
    ByteArray* ba_pubkey = NULL;

    CHECK_PARAM(baSpki != NULL);
    CHECK_PARAM(baPubkey != NULL);

    CHECK_NOT_NULL(spki = asn_decode_ba_with_alloc(get_SubjectPublicKeyInfo_desc(), baSpki));
    DO(asn_BITSTRING2ba(&spki->subjectPublicKey, &ba_pubkey));

    DO(asn_oid_to_text(&spki->algorithm.algorithm, &s_algo));
    if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, s_algo) || oid_is_parent(OID_DSTU4145_WITH_DSTU7564, s_algo)) {
        CHECK_NOT_NULL(os_pubkey = asn_decode_ba_with_alloc(get_OCTET_STRING_desc(), ba_pubkey));
        DO(asn_OCTSTRING2ba(os_pubkey, baPubkey));
    }
    else {
        *baPubkey = ba_pubkey;
        ba_pubkey = NULL;
    }

cleanup:
    asn_free(get_SubjectPublicKeyInfo_desc(), spki);
    asn_free(get_OCTET_STRING_desc(), os_pubkey);
    free(s_algo);
    ba_free(ba_pubkey);
    return ret;
}

int spki_get_subject_publickey(const ByteArray* baSpki, ByteArray** baPubkey)
{
    int ret = RET_OK;
    SubjectPublicKeyInfo_t* spki = NULL;

    CHECK_PARAM(baSpki != NULL);
    CHECK_PARAM(baPubkey != NULL);

    CHECK_NOT_NULL(spki = asn_decode_ba_with_alloc(get_SubjectPublicKeyInfo_desc(), baSpki));
    DO(asn_BITSTRING2ba(&spki->subjectPublicKey, baPubkey));

cleanup:
    asn_free(get_SubjectPublicKeyInfo_desc(), spki);
    return ret;
}

int spki_get_dstu_dke(const ByteArray* baSpki, ByteArray** baDKE)
{
    int ret = RET_OK;
    SubjectPublicKeyInfo_t* spki = NULL;
    DSTU4145Params_t* dstu_params = NULL;
    ByteArray* ba_dke = NULL;
    char* s_algo = NULL;

    CHECK_PARAM(baSpki != NULL);
    CHECK_PARAM(baDKE != NULL);

    CHECK_NOT_NULL(spki = asn_decode_ba_with_alloc(get_SubjectPublicKeyInfo_desc(), baSpki));
    DO(asn_oid_to_text(&spki->algorithm.algorithm, &s_algo));
    if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, s_algo)) {
        CHECK_NOT_NULL(dstu_params = asn_any2type(spki->algorithm.parameters, get_DSTU4145Params_desc()));
        if (dstu_params->dke) {
            DO(asn_OCTSTRING2ba(dstu_params->dke, &ba_dke));
        }
        else {
            ba_dke = ba_alloc_from_hex(HEX_DKE_BY_DEFAULT);
        }

        *baDKE = ba_dke;
        ba_dke = NULL;
    }

cleanup:
    asn_free(get_SubjectPublicKeyInfo_desc(), spki);
    asn_free(get_DSTU4145Params_desc(), dstu_params);
    ba_free(ba_dke);
    free(s_algo);
    return ret;
}

static int pack_ec_signature(const ByteArray* r, const ByteArray* s, ByteArray** signature)
{
    int ret = RET_OK;
    ECDSA_Sig_Value_t *ec_sig = NULL;

    ASN_ALLOC(ec_sig);
    DO(asn_ba2INTEGER(r, &ec_sig->r));
    DO(asn_ba2INTEGER(s, &ec_sig->s));

    DO(asn_encode_ba(get_ECDSA_Sig_Value_desc(), ec_sig, signature));

cleanup:
    
    ASN_FREE(get_ECDSA_Sig_Value_desc(), ec_sig);
    return ret;
}

static int private_key_sign_ec(const PrivateKeyInfo_t* privkey, SignAlg sign_alg,
        const ByteArray** hashes, size_t hashes_count, ByteArray** signatures)
{
    int ret = RET_OK;
    EcCtx* ec_ctx = NULL;
    ByteArray* r = NULL;
    ByteArray* s = NULL;
    ByteArray* d = NULL;
    ECPrivateKey_t* ec_key = NULL;
    ByteArray* ec_key_encoded = NULL;
    char* curve_oid = NULL;
    size_t i;

    if (SIGN_DSTU4145 == sign_alg) {
        DO(dstu4145_params_get_ec(&privkey->privateKeyAlgorithm, &ec_ctx));
        DO(asn_OCTSTRING2ba(&privkey->privateKey, &d));
        DO(ba_swap(d));
        DO(ec_init_sign(ec_ctx, d));
        for (i = 0; i < hashes_count; i++) {
            DO(dstu4145_sign(ec_ctx, hashes[i], &r, &s));
            CHECK_NOT_NULL(signatures[i] = ba_join(r, s));
            ba_free(r);
            r = NULL;
            ba_free(s);
            s = NULL;
        }
    }
    else {
        EcParamsId ec_id;
        DO(private_key_get_param_ec(privkey->privateKeyAlgorithm.parameters, &curve_oid));
        if (curve_oid == NULL) {
            SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
        }

        DO(asn_OCTSTRING2ba(&privkey->privateKey, &ec_key_encoded));
        CHECK_NOT_NULL(ec_key = asn_decode_ba_with_alloc(get_ECPrivateKey_desc(), ec_key_encoded));
        DO(asn_OCTSTRING2ba(&ec_key->privateKey, &d));

        if ((ec_id = ecid_from_oid(curve_oid)) == EC_PARAMS_ID_UNDEFINED) {
            SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
        }
        CHECK_NOT_NULL(ec_ctx = ec_alloc_default(ec_id));
        DO(ec_init_sign(ec_ctx, d));

        for (i = 0; i < hashes_count; i++) {
            switch(sign_alg) {
            case SIGN_ECDSA:
                DO(ecdsa_sign(ec_ctx, hashes[i], &r, &s));
                DO(pack_ec_signature(r, s, &signatures[i]));
                break;
            case SIGN_SM2DSA:
                DO(sm2dsa_sign(ec_ctx, hashes[i], &r, &s));
                DO(pack_ec_signature(r, s, &signatures[i]));
                break;
            default:
                SET_ERROR(RET_CM_UNSUPPORTED_ALG);
            }

            ba_free(r);
            r = NULL;
            ba_free(s);
            s = NULL;
        }
    }

cleanup:
    free(curve_oid);
    ba_free(r);
    ba_free(s);
    ba_free_private(ec_key_encoded);
    ba_free_private(d);
    asn_free(get_ECPrivateKey_desc(), ec_key);
    ec_free(ec_ctx);
    if (ret != RET_OK) {
        for (i = 0; i < hashes_count; i++) {
            ba_free(signatures[i]);
            signatures[i] = NULL;
        }

        if (ret == RET_UNSUPPORTED) ret = RET_CM_UNSUPPORTED_ELLIPTIC_CURVE;
        if (ret == RET_INVALID_EC_PARAMS) ret = RET_CM_INVALID_ELLIPTIC_CURVE;
    }
    return ret;
}

static int private_key_sign_rsa(const PrivateKeyInfo_t* rsaprivkey, SignAlg sign_alg, HashAlg hash_alg,
        const ByteArray** hashes, size_t hashes_count, ByteArray** signatures)
{
    int ret = RET_OK;
    ByteArray* encoded_privkey = NULL;
    RSAPrivateKey_t* privkey = NULL;
    ByteArray* ba_d = NULL;
    ByteArray* ba_n = NULL;
    RsaCtx *rsa_ctx = NULL;
    size_t i;

    DO(asn_OCTSTRING2ba(&rsaprivkey->privateKey, &encoded_privkey));
    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_RSAPrivateKey_desc(), encoded_privkey));
    DO(asn_INTEGER2ba(&privkey->privateExponent, &ba_d));
    DO(asn_INTEGER2ba(&privkey->modulus, &ba_n));
    CHECK_NOT_NULL(rsa_ctx = rsa_alloc());
    
    if (SIGN_RSA_PSS == sign_alg) {
        //  The salt has the length of the hash (as in RSASSA-PSS-params of the signature): the modulus
        //  is not less than 2 * hash length + 2 bytes (RFC 8017, 9.1.1)
        //  The modulus is odd: a zero byte is only the leading one, whatever the byte order
        size_t modulus_len = ba_get_len(ba_n);
        const uint8_t* modulus_buf = ba_get_buf_const(ba_n);
        if ((modulus_len > 0) && ((modulus_buf[0] == 0) || (modulus_buf[modulus_len - 1] == 0))) {
            modulus_len--;
        }
        if (modulus_len < 2 * hash_get_size(hash_alg) + 2) {
            SET_ERROR(RET_CM_UNSUPPORTED_ALG);
        }
        DO(rsa_init_sign_pss(rsa_ctx, hash_alg, ba_n, ba_d));
    } 
    else {
        DO(rsa_init_sign_pkcs1_v1_5(rsa_ctx, hash_alg, ba_n, ba_d));
    }

    //  The factors of the modulus, when the key has them: the signing goes by the Chinese remainder theorem.
    //  A key without them (or with unusual ones) signs with the private exponent
    {
        ByteArray* crt[6] = { NULL, NULL, NULL, NULL, NULL, NULL };
        const INTEGER_t* parts[6] = { &privkey->publicExponent, &privkey->prime1, &privkey->prime2,
            &privkey->exponent1, &privkey->exponent2, &privkey->coefficient };
        bool has_all = true;
        for (i = 0; i < 6; i++) {
            if ((asn_INTEGER2ba(parts[i], &crt[i]) != RET_OK) || (ba_get_len(crt[i]) == 0)) {
                has_all = false;
            }
        }
        if (has_all) {
            (void)rsa_set_crt(rsa_ctx, crt[0], crt[1], crt[2], crt[3], crt[4], crt[5]);
        }
        for (i = 0; i < 6; i++) {
            ba_free_private(crt[i]);
        }
    }

    for (i = 0; i < hashes_count; i++) {
        DEBUG_OUTCON(ba_print(stdout, ba_n));
        DO(rsa_sign(rsa_ctx, hashes[i], &signatures[i]));
        DEBUG_OUTCON(ba_print(stdout, signatures[i]);printf("\n");)
    }

cleanup:
    ba_free(ba_n);
    ba_free_private(ba_d);
    ba_free_private(encoded_privkey);
    rsa_free(rsa_ctx);
    asn_free(get_RSAPrivateKey_desc(), privkey);
    if (ret != RET_OK) {
        for (i = 0; i < hashes_count; i++) {
            ba_free(signatures[i]);
            signatures[i] = NULL;
        }
    }
    return ret;
}

static bool private_key_check_algo(const char* key_algo, SignAlg sign_alg)
{
    switch (sign_alg) {
    case SIGN_DSTU4145:
        return oid_is_parent(OID_DSTU4145_WITH_GOST3411, key_algo) ||
            oid_is_parent(OID_DSTU4145_WITH_DSTU7564, key_algo);
    case SIGN_SM2DSA:
    case SIGN_ECDSA:
        return oid_is_equal(OID_EC_KEY, key_algo);
    case SIGN_RSA_PKCS_1_5:
    case SIGN_RSA_PSS:
        return oid_is_equal(OID_RSA, key_algo);
    case SIGN_ML_DSA:
        return mldsa_params_from_oid(key_algo) != 0;
    case SIGN_DSTU9212:
        return dstu9212_params_from_oid(key_algo) != 0;
    case SIGN_EDDSA:
        return is_eddsa_key(key_algo);
    case SIGN_SLH_DSA:
        return slhdsa_params_from_oid(key_algo) != 0;
    default:
        return false;
    }
}

static int hash_from_rsa_pss (const ByteArray* encodedHash, HashAlg* hashAlgo)
{
    //  rfc8017, A.2.3. RSASSA-PSS
    int ret = RET_OK;
    OBJECT_IDENTIFIER_t* oid = NULL;
    char* s_oid = NULL;

    if (encodedHash) {
        //  RSASSA-PSS-params (RFC 4055, 3.1): SEQUENCE { [0] { SEQUENCE { OID hash, ... } } DEFAULT sha1, ... },
        //  or the OID of the hash alone
        const uint8_t* buf = ba_get_buf_const(encodedHash);
        const size_t len = ba_get_len(encodedHash);
        ByteArray* ba_oid = NULL;
        if ((len >= 2) && (buf[0] == 0x30)) {
            size_t pos = 1;
            pos += (buf[pos] & 0x80) ? (size_t)(buf[pos] & 0x7F) + 1 : 1;
            if ((pos >= len) || (buf[pos] != 0xA0)) {
                *hashAlgo = HASH_ALG_SHA1;
                return RET_OK;
            }
            //  [0], then SEQUENCE of AlgorithmIdentifier: the lengths are short (an OID and NULL)
            if ((pos + 6 > len) || (buf[pos + 1] & 0x80) || (buf[pos + 2] != 0x30) || (buf[pos + 3] & 0x80)
                || (buf[pos + 4] != 0x06) || (pos + 6 + buf[pos + 5] > len)) {
                SET_ERROR(RET_CM_UNSUPPORTED_ALG);
            }
            CHECK_NOT_NULL(ba_oid = ba_alloc_from_uint8(buf + pos + 4, (size_t)buf[pos + 5] + 2));
            oid = asn_decode_ba_with_alloc(get_OBJECT_IDENTIFIER_desc(), ba_oid);
            ba_free(ba_oid);
            CHECK_NOT_NULL(oid);
        }
        else {
            CHECK_NOT_NULL(oid = asn_decode_ba_with_alloc(get_OBJECT_IDENTIFIER_desc(), encodedHash));
        }
        DO(asn_oid_to_text(oid, &s_oid));
        *hashAlgo = hash_from_oid(s_oid);
    }
    else {
        //  rfc8017, A.2.3. RSASSA-PSS: DEFAULT sha1
        *hashAlgo = HASH_ALG_SHA1;
    }

cleanup:
    asn_free(get_OBJECT_IDENTIFIER_desc(), oid);
    free(s_oid);
    return ret;
}

int sm2_za(const ByteArray* baPoint, ByteArray** baZa)
{
    static const uint8_t DEFAULT_ID[16] = { '1', '2', '3', '4', '5', '6', '7', '8', '1', '2', '3', '4', '5', '6', '7', '8' };
    int ret = RET_OK;
    EcCtx* ec_ctx = NULL;
    ByteArray* qx = NULL;
    ByteArray* qy = NULL;
    ByteArray* id = NULL;
    const uint8_t* buf = ba_get_buf_const(baPoint);

    CHECK_PARAM(baPoint != NULL);
    CHECK_PARAM(baZa != NULL);
    if ((ba_get_len(baPoint) != 65) || (buf[0] != 0x04)) {
        SET_ERROR(RET_CM_INVALID_KEY);
    }

    CHECK_NOT_NULL(qx = ba_alloc_from_uint8(&buf[1], 32));
    CHECK_NOT_NULL(qy = ba_alloc_from_uint8(&buf[33], 32));
    CHECK_NOT_NULL(id = ba_alloc_from_uint8(DEFAULT_ID, sizeof(DEFAULT_ID)));
    CHECK_NOT_NULL(ec_ctx = ec_alloc_default(EC_PARAMS_ID_SM2_P256));
    DO(sm2dsa_za(ec_ctx, HASH_ALG_SM3, id, qx, qy, baZa));

cleanup:
    ec_free(ec_ctx);
    ba_free(qx);
    ba_free(qy);
    ba_free(id);
    return ret;
}

int private_key_sign_check(const ByteArray* key, const char* signAlgo, const ByteArray* signAlgoParams, HashAlg* hashAlgo)
{
    int ret = RET_OK;
    SignAlg sign_alg = SIGN_UNDEFINED;
    PrivateKeyInfo_t* privkey = NULL;
    char* key_algo = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(signAlgo != NULL);
    CHECK_PARAM(hashAlgo != NULL);

    if ((sign_alg = signature_from_oid(signAlgo)) == SIGN_UNDEFINED) {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

    if (signature_signs_message(signAlgo)) {
        //  The message is signed, there is no hash; the identifier of the signature is that of the key
        *hashAlgo = HASH_ALG_UNDEFINED;
    }
    else if (SIGN_RSA_PSS != sign_alg) {
        if ((*hashAlgo = hash_from_oid(signAlgo)) == HASH_ALG_UNDEFINED) {
            SET_ERROR(RET_CM_UNSUPPORTED_ALG);
        }
    }
    else {
        DO(hash_from_rsa_pss(signAlgoParams, hashAlgo));
        if (*hashAlgo == HASH_ALG_UNDEFINED) {
            SET_ERROR(RET_CM_UNSUPPORTED_ALG);
        }
    }

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &key_algo));

    //  SM2 signs with a key of an elliptic curve, the others that sign a message - with a key of their own
    if (!private_key_check_algo(key_algo, sign_alg) || (signature_signs_message(signAlgo) && (sign_alg != SIGN_SM2DSA) && !oid_is_equal(signAlgo, key_algo))) {
        SET_ERROR(RET_CM_INVALID_KEY);
    }

cleanup:
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    free(key_algo);
    return ret;
}

int private_key_sign_data(const ByteArray* key, const char* signAlgo, const ByteArray* data, ByteArray** signature)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    char* key_algo = NULL;
    ByteArray* sk = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(signAlgo != NULL);
    CHECK_PARAM(data != NULL);
    CHECK_PARAM(signature != NULL);

    if (signature_from_oid(signAlgo) == SIGN_SM2DSA) {
        //  SM2: the key signs SM3(Z_A || M), Z_A is of its public key
        ByteArray* spki = NULL;
        ByteArray* point = NULL;
        ByteArray* za = NULL;
        ByteArray* e = NULL;
        HashCtx* hash_ctx = hash_alloc(HASH_ALG_SM3);

        ret = private_key_get_spki(key, &spki);
        if (ret == RET_OK) ret = spki_get_pubkey(spki, &point);
        if (ret == RET_OK) ret = sm2_za(point, &za);
        if (ret == RET_OK) ret = hash_update(hash_ctx, za);
        if (ret == RET_OK) ret = hash_update(hash_ctx, data);
        if (ret == RET_OK) ret = hash_final(hash_ctx, &e);
        if (ret == RET_OK) ret = private_key_sign_single(key, signAlgo, NULL, e, signature);
        ba_free(spki);
        ba_free(point);
        ba_free(za);
        ba_free(e);
        hash_free(hash_ctx);
        return ret;
    }

    if (!signature_signs_message(signAlgo)) {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }
    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &key_algo));
    if (!oid_is_equal(signAlgo, key_algo)) {
        SET_ERROR(RET_CM_INVALID_KEY);
    }

    DO(key_without_params_material(privkey, key_algo, &sk, NULL));
    if (is_eddsa_key(key_algo)) {
        DO(eddsa_sign(edwards_curve(key_algo), sk, NULL, false, data, signature));
    }
    else if (slhdsa_params_from_oid(key_algo) != 0) {
        DO(slhdsa_sign((SlhdsaParams)slhdsa_params_from_oid(key_algo), sk, data, NULL, NULL, signature));
    }
    else if (mldsa_params_from_oid(key_algo) != 0) {
        DO(mldsa_sign((MldsaParams)mldsa_params_from_oid(key_algo), sk, data, NULL, NULL, signature));
    }
    else {
        DO(dstu9212_sign((Dstu9212Params)dstu9212_params_from_oid(key_algo), sk, data, NULL, signature));
    }

cleanup:
    ba_free_private(sk);
    free(key_algo);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

int private_key_sign_messages(const ByteArray* key, const ByteArray** messages, size_t messages_count,
        const char* signAlgo, ByteArray*** signatures)
{
    int ret = RET_OK;
    ByteArray** result = NULL;
    size_t i;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(messages != NULL);
    CHECK_PARAM(messages_count > 0);
    CHECK_PARAM(signAlgo != NULL);
    CHECK_PARAM(signatures != NULL);

    CALLOC_CHECKED(result, sizeof(ByteArray*) * messages_count);
    for (i = 0; i < messages_count; i++) {
        DO(private_key_sign_data(key, signAlgo, messages[i], &result[i]));
    }

    *signatures = result;
    result = NULL;

cleanup:
    if (result) {
        for (i = 0; i < messages_count; i++) {
            ba_free(result[i]);
        }
        free(result);
    }
    return ret;
}

int private_key_sign_single(const ByteArray* key, const char* signAlgo, const ByteArray* signAlgoParams,
        const ByteArray* hash, ByteArray** signature)
{
    int ret = RET_OK;
    ByteArray** signatures = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(signAlgo != NULL);
    CHECK_PARAM(ba_get_len(hash) > 0);
    CHECK_PARAM(signature != NULL);

    DO(private_key_sign(key, &hash, 1, signAlgo, signAlgoParams, &signatures));
    *signature = signatures[0];

cleanup:
    free(signatures);   //  Note: private_key_sign() return array[1] of signature
    return ret;
}

int private_key_sign(const ByteArray* key, const ByteArray** hashes, size_t hashes_count,
        const char* signAlgo, const ByteArray* signAlgoParams, ByteArray*** signatures)
{
    int ret = RET_OK;
    HashAlg hash_alg = HASH_ALG_UNDEFINED;
    SignAlg sign_alg = SIGN_UNDEFINED;
    size_t i, hash_size;
    PrivateKeyInfo_t* privkey = NULL;
    char* key_algo = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(hashes != NULL);
    CHECK_PARAM(hashes_count > 0);
    CHECK_PARAM(signAlgo != NULL);
    CHECK_PARAM(signatures != NULL);

    if ((sign_alg = signature_from_oid(signAlgo)) == SIGN_UNDEFINED) {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

    if ((sign_alg == SIGN_EDDSA) || (sign_alg == SIGN_SLH_DSA)) {
        //  EdDSA and SLH-DSA have no message representative: in place of the hashes - the messages themselves
        ret = private_key_sign_messages(key, hashes, hashes_count, signAlgo, signatures);
        goto cleanup;
    }

    if ((sign_alg == SIGN_ML_DSA) || (sign_alg == SIGN_DSTU9212)) {
        //  In place of the hashes - the message representatives mu: 64 bytes for ML-DSA (FIPS 204, external mu),
        //  the hash length of the mode for DSTU 9212
        ByteArray* sk = NULL;
        const size_t mu_size = (sign_alg == SIGN_ML_DSA) ? MLDSA_MU_SIZE
                                                         : dstu9212_mu_size((Dstu9212Params)dstu9212_params_from_oid(signAlgo));

        for (i = 0; i < hashes_count; i++) {
            if (ba_get_len(hashes[i]) != mu_size) {
                SET_ERROR(RET_CM_INVALID_HASH);
            }
        }
        CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
        DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &key_algo));
        if (!oid_is_equal(signAlgo, key_algo)) {
            SET_ERROR(RET_CM_INVALID_KEY);
        }
        CALLOC_CHECKED((*signatures), sizeof(ByteArray*) * hashes_count);
        ret = lattice_key_material(privkey, key_algo, &sk, NULL);
        for (i = 0; (ret == RET_OK) && (i < hashes_count); i++) {
            ret = (sign_alg == SIGN_ML_DSA)
                ? mldsa_sign_mu((MldsaParams)mldsa_params_from_oid(key_algo), sk, hashes[i], NULL, &(*signatures)[i])
                : dstu9212_sign_mu((Dstu9212Params)dstu9212_params_from_oid(key_algo), sk, hashes[i], NULL, &(*signatures)[i]);
        }
        ba_free_private(sk);
        if (ret != RET_OK) {
            for (i = 0; i < hashes_count; i++) {
                ba_free((*signatures)[i]);
            }
        }
        goto cleanup;
    }

    if (SIGN_RSA_PSS != sign_alg) {
        if ((hash_alg = hash_from_oid(signAlgo)) == HASH_ALG_UNDEFINED) {
            SET_ERROR(RET_CM_UNSUPPORTED_ALG);
        }
    }
    else {
        DO(hash_from_rsa_pss(signAlgoParams, &hash_alg));
        if (hash_alg == HASH_ALG_UNDEFINED) {
            SET_ERROR(RET_CM_UNSUPPORTED_ALG);
        }
    }

    hash_size = hash_get_size(hash_alg);

    for (i = 0; i < hashes_count; i++) {
        if (ba_get_len(hashes[i]) != hash_size) {
            SET_ERROR(RET_CM_INVALID_HASH);
        }
    }

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &key_algo));

    if (!private_key_check_algo(key_algo, sign_alg)) {
        SET_ERROR(RET_CM_INVALID_KEY);
    }

    CALLOC_CHECKED((*signatures), sizeof(ByteArray*) * hashes_count);

    if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, key_algo) ||
        oid_is_parent(OID_DSTU4145_WITH_DSTU7564, key_algo) ||
        oid_is_equal(OID_EC_KEY, key_algo) ||
        oid_is_equal(OID_SM2, key_algo)) {
        ret = private_key_sign_ec(privkey, sign_alg, hashes, hashes_count, *signatures);
    }
    else if (oid_is_equal(OID_RSA, key_algo)) {
        ret = private_key_sign_rsa(privkey, sign_alg, hash_alg, hashes, hashes_count, *signatures);
    }
    else {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

cleanup:
    if (ret != RET_OK) {
        free(*signatures);
        *signatures = NULL;
    }
    free(key_algo);
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    return ret;
}

int private_key_decapsulate(const ByteArray* key, const ByteArray* baAlgorithmIdentifier,
        const ByteArray* baKemCt, ByteArray** baSecret)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    ByteArray* ba_params = NULL;
    ByteArray* ba_sk = NULL;
    char* key_algo = NULL;
    char* s_oid = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(baAlgorithmIdentifier != NULL);
    CHECK_PARAM(baKemCt != NULL);
    CHECK_PARAM(baSecret != NULL);

    DO(key_trans_decode_algid(baAlgorithmIdentifier, &s_oid, &ba_params));

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &key_algo));
    if (!is_kem_key(key_algo) || !oid_is_equal(s_oid, key_algo)) {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

    DO(lattice_key_material(privkey, key_algo, &ba_sk, NULL));
    if (mlkem_params_from_oid(key_algo) != 0) {
        DO(mlkem_decapsulate((MlkemParams)mlkem_params_from_oid(key_algo), ba_sk, baKemCt, baSecret));
    }
    else {
        const Dstu8961Params params = (Dstu8961Params)dstu8961_params_from_oid(key_algo);
        DO(dstu8961_decapsulate(params, NULL, ba_sk, baKemCt, dstu8961_rnd_size(params), baSecret));
    }

cleanup:
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    ba_free(ba_params);
    ba_free_private(ba_sk);
    free(key_algo);
    free(s_oid);
    return ret;
}

int private_key_decrypt(const ByteArray* key, const ByteArray* baAlgorithmIdentifier,
        const ByteArray* baEncryptedKey, ByteArray** baDecryptedKey)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    RSAPrivateKey_t* rsa_privkey = NULL;
    ByteArray* ba_encoded = NULL;
    ByteArray* ba_d = NULL;
    ByteArray* ba_n = NULL;
    ByteArray* ba_params = NULL;
    char* key_algo = NULL;
    char* s_oid = NULL;

    CHECK_PARAM(key != NULL);
    CHECK_PARAM(baAlgorithmIdentifier != NULL);
    CHECK_PARAM(baEncryptedKey != NULL);
    CHECK_PARAM(baDecryptedKey != NULL);

    DO(key_trans_decode_algid(baAlgorithmIdentifier, &s_oid, &ba_params));

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), key));
    DO(asn_oid_to_text(&privkey->privateKeyAlgorithm.algorithm, &key_algo));
    if (!oid_is_equal(OID_RSA, key_algo)) {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

    DO(asn_OCTSTRING2ba(&privkey->privateKey, &ba_encoded));
    CHECK_NOT_NULL(rsa_privkey = asn_decode_ba_with_alloc(get_RSAPrivateKey_desc(), ba_encoded));
    DO(asn_INTEGER2ba(&rsa_privkey->privateExponent, &ba_d));
    DO(asn_INTEGER2ba(&rsa_privkey->modulus, &ba_n));

    DO(key_trans_decrypt(ba_n, ba_d, s_oid, ba_params, baEncryptedKey, baDecryptedKey));

cleanup:
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    asn_free(get_RSAPrivateKey_desc(), rsa_privkey);
    ba_free_private(ba_encoded);
    ba_free_private(ba_d);
    ba_free(ba_n);
    ba_free(ba_params);
    free(key_algo);
    free(s_oid);
    return ret;
}

//  X25519, X448 (RFC 7748; RFC 8418, 2): the cofactor is a part of the function, xdh refuses a shared secret of zeros
static int private_key_xdh(const bool withCofactor, const ByteArray* baSenderKey, const char* senderAlgo,
        const ByteArray* baRecipientSpki, const char* recipientAlgo, ByteArray** baCommonSecret)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    ByteArray* ba_sk = NULL;
    ByteArray* ba_pubkey = NULL;

    if (withCofactor || !oid_is_equal(senderAlgo, recipientAlgo)) {
        SET_ERROR(RET_CM_INVALID_PARAM_DH);
    }

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), baSenderKey));
    DO(edwards_key_material(privkey, senderAlgo, &ba_sk, NULL));
    DO(spki_get_subject_publickey(baRecipientSpki, &ba_pubkey));
    DO(xdh(edwards_curve(senderAlgo), ba_sk, ba_pubkey, baCommonSecret));

cleanup:
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    ba_free_private(ba_sk);
    ba_free(ba_pubkey);
    return ret;
}

int private_key_ecdh(const bool withCofactor, const ByteArray* baSenderKey,
        const ByteArray* baRecipientSpki, ByteArray** baCommonSecret)
{
    int ret = RET_OK;
    PrivateKeyInfo_t* privkey = NULL;
    ECPrivateKey_t* ec_privkey = NULL;
    EcCtx* ec_ctx = NULL;
    char* s_algo1 = NULL;
    char* s_param1 = NULL;
    char* s_algo2 = NULL;
    char* s_param2 = NULL;
    EcParamsId ec_paramid;
    bool is_dstu = false;
    bool same_dstu = false;
    ByteArray* d = NULL;
    ByteArray* pubkey = NULL;
    ByteArray* qx = NULL;
    ByteArray* qy = NULL;
    ByteArray* zx = NULL;
    ByteArray* zy = NULL;

    CHECK_PARAM(baSenderKey != NULL);
    CHECK_PARAM(baRecipientSpki != NULL);
    CHECK_PARAM(baCommonSecret != NULL);

    DEBUG_OUTCON( printf("private_key_ecdh()\n\t baRecipientSpki: "); ba_print(stdout, baRecipientSpki); )

    DO(private_key_get_info(baSenderKey, &s_algo1, &s_param1));
    DEBUG_OUTCON( printf("\t algo1: '%s',  param1: '%s'\n", s_algo1, s_param1); );

    DO(spki_get_algo_param(baRecipientSpki, &s_algo2, &s_param2));
    DEBUG_OUTCON( printf("\t algo2: '%s',  param2: '%s'\n", s_algo2, s_param2); );

    if (key_is_xdh(s_algo1)) {
        DO(private_key_xdh(withCofactor, baSenderKey, s_algo1, baRecipientSpki, s_algo2, baCommonSecret));
        goto cleanup;
    }

    //  DSTU 4145: the public key has either identifier of the basis of the private key (z1273-20, clause 3, subclause 1)
    same_dstu = s_algo1 && s_algo2 && ((is_dstu4145_key_pb(s_algo1) && is_dstu4145_pb(s_algo2))
        || (is_dstu4145_key_onb(s_algo1) && is_dstu4145_onb(s_algo2)));
    if (s_algo1 && s_algo2 && s_param1 && !s_param2
        && (same_dstu || (oid_is_equal(OID_EC_KEY, s_algo1) && oid_is_equal(OID_EC_KEY, s_algo2)))) {
        //  The public key without parameters is on the curve of the private key
        CHECK_NOT_NULL(s_param2 = strdup(s_param1));
    }
    if (!s_algo1 || !s_algo2 || !s_param1 || !s_param2) {
        SET_ERROR(RET_CM_INVALID_PARAM_DH);
    }
    if ((!same_dstu && (strcmp(s_algo1, s_algo2) != 0)) || (strcmp(s_param1, s_param2) != 0) || oid_is_equal(OID_RSA, s_algo1)) {
        SET_ERROR(RET_CM_INVALID_PARAM_DH);
    }

    ec_paramid = ecid_from_oid(s_param2);
    if (ec_paramid == EC_PARAMS_ID_UNDEFINED) {
        SET_ERROR(RET_CM_UNSUPPORTED_ELLIPTIC_CURVE);
    }
    is_dstu = (ec_paramid <= EC_PARAMS_ID_DSTU4145_M431_ONB);

    CHECK_NOT_NULL(privkey = asn_decode_ba_with_alloc(get_PrivateKeyInfo_desc(), baSenderKey));
    DO(asn_OCTSTRING2ba(&privkey->privateKey, &d));
    if (is_dstu) {
        DO(ba_swap(d));
    }
    else {
        CHECK_NOT_NULL(ec_privkey = asn_decode_ba_with_alloc(get_ECPrivateKey_desc(), d));
        ba_free_private(d);
        d = NULL;
        DO(asn_OCTSTRING2ba(&ec_privkey->privateKey, &d));
    }
    DEBUG_OUTCON( printf("\t d: ");ba_print(stdout, d) );

    DO(spki_get_pubkey(baRecipientSpki, &pubkey));
    DEBUG_OUTCON( printf("\t pubkey: ");ba_print(stdout, pubkey) );
    if (ba_get_len(pubkey) == 0) {
        SET_ERROR(RET_CM_UNSUPPORTED_FORMAT);
    }

    ec_ctx = ec_alloc_default(ec_paramid);
    if (is_dstu) {
        //  Note: DSTU-key specific impl
        DO(dstu4145_decompress_pubkey(ec_ctx, pubkey, &qx, &qy));
        DEBUG_OUTCON( printf("\t qx(before swap): ");ba_print(stdout, qx);printf("\t qy(before swap): ");ba_print(stdout, qy); )
        DO(ba_swap(qx));
        DO(ba_swap(qy));
    }
    else {
        //  The format of the point: 0x04 - both coordinates; 0x02, 0x03 - compressed, the last bit is 0 or 1
        size_t len = 0;
        if (ba_get_buf(pubkey)[0] == 0x04) {
            len = (ba_get_len(pubkey) - 1) / 2;
            CHECK_NOT_NULL(qx = ba_copy_with_alloc(pubkey, 1, len));
            CHECK_NOT_NULL(qy = ba_copy_with_alloc(pubkey, len + 1, 0));
        } else if (ba_get_buf(pubkey)[0] == 0x02) {
            CHECK_NOT_NULL(qx = ba_copy_with_alloc(pubkey, 1, len));
            DO(ec_point_decompress(ec_ctx, qx, 0, &qy));

        } else if (ba_get_buf(pubkey)[0] == 0x03) {
            CHECK_NOT_NULL(qx = ba_copy_with_alloc(pubkey, 1, len));
            DO(ec_point_decompress(ec_ctx, qx, 1, &qy));

        } else {
            SET_ERROR(RET_CM_UNSUPPORTED_FORMAT);
        }
    }
    DEBUG_OUTCON( printf("\t qx: ");ba_print(stdout, qx);printf("\t qy: ");ba_print(stdout, qy); )

    DO(ec_dh(ec_ctx, withCofactor, d, qx, qy, &zx, &zy));
    DEBUG_OUTCON( printf("\t zx: ");ba_print(stdout, zx); printf("\t zy: ");ba_print(stdout, zy); )

    *baCommonSecret = zx;
    zx = NULL;

cleanup:
    asn_free(get_PrivateKeyInfo_desc(), privkey);
    asn_free(get_ECPrivateKey_desc(), ec_privkey);
    ec_free(ec_ctx);
    free(s_algo1);
    free(s_param1);
    free(s_algo2);
    free(s_param2);
    ba_free_private(d);
    ba_free(pubkey);
    ba_free(qx);
    ba_free(qy);
    ba_free_private(zx);
    ba_free_private(zy);
    return ret;
}

int spki_encapsulate(const ByteArray* baSpki, ByteArray** baKemCt, ByteArray** baSecret)
{
    int ret = RET_OK;
    char* algo = NULL;
    char* param = NULL;
    ByteArray* pubkey = NULL;

    CHECK_PARAM(baKemCt != NULL);
    CHECK_PARAM(baSecret != NULL);

    DO(spki_get_algo_param(baSpki, &algo, &param));
    DO(spki_get_subject_publickey(baSpki, &pubkey));
    if (mlkem_params_from_oid(algo) != 0) {
        DO(mlkem_check_pubkey((MlkemParams)mlkem_params_from_oid(algo), pubkey));
        DO(mlkem_encapsulate((MlkemParams)mlkem_params_from_oid(algo), pubkey, NULL, baKemCt, baSecret));
    }
    else if (dstu8961_params_from_oid(algo) != 0) {
        const Dstu8961Params params = (Dstu8961Params)dstu8961_params_from_oid(algo);
        DO(dstu8961_encapsulate(params, NULL, pubkey, NULL, dstu8961_rnd_size(params), baKemCt, baSecret));
    }
    else {
        SET_ERROR(RET_CM_UNSUPPORTED_ALG);
    }

cleanup:
    free(algo);
    free(param);
    ba_free(pubkey);
    return ret;
}

int keyid_by_cert (const ByteArray * baCert, ByteArray ** baKeyId)
{
    int ret = RET_OK;
    Certificate_t *cert = NULL;
    ByteArray* ba_spki = NULL;

    CHECK_NOT_NULL(cert = asn_decode_ba_with_alloc(get_Certificate_desc(), baCert));
    DO(asn_encode_ba(get_SubjectPublicKeyInfo_desc(), &cert->tbsCertificate.subjectPublicKeyInfo, &ba_spki));
    DO(spki_get_key_id(ba_spki, baKeyId));

cleanup:
    ba_free(ba_spki);
    asn_free(get_Certificate_desc(), cert);
    return ret;
}

int keyid_by_privkeyinfo (const ByteArray * baPrivateKeyInfo, ByteArray ** baKeyId)
{
    int ret = RET_OK;
    ByteArray *ba_spki = NULL;

    DO(private_key_get_spki(baPrivateKeyInfo, &ba_spki));
    DO(spki_get_key_id(ba_spki, baKeyId));

cleanup:
    ba_free(ba_spki);
    return ret;
}

int spki_by_privkeyinfo (const ByteArray * baPrivateKeyInfo, ByteArray ** baAlgoId, ByteArray ** baPubkey)
{
    int ret = RET_OK;
    ByteArray *ba_spki = NULL;
    ByteArray *ba_tmp = NULL;
    SubjectPublicKeyInfo_t* spki = NULL;
    OCTET_STRING_t* os_pubkey = NULL;
    char *algo = NULL;

    DO(private_key_get_spki(baPrivateKeyInfo, &ba_spki));
    CHECK_NOT_NULL(spki = asn_decode_ba_with_alloc(get_SubjectPublicKeyInfo_desc(), ba_spki));

    if (baAlgoId != NULL) {
        DO(asn_encode_ba(get_AlgorithmIdentifier_desc(), &spki->algorithm, baAlgoId));
    }

    if (baPubkey != NULL) {
        DO(asn_oid_to_text(&spki->algorithm.algorithm, &algo));
        if (oid_is_parent(OID_DSTU4145_WITH_GOST3411, algo) || oid_is_parent(OID_DSTU4145_WITH_DSTU7564, algo)) {
            DO(asn_BITSTRING2ba(&spki->subjectPublicKey, &ba_tmp));
            CHECK_NOT_NULL(os_pubkey = asn_decode_ba_with_alloc(get_OCTET_STRING_desc(), ba_tmp));
            DO(asn_OCTSTRING2ba(os_pubkey, baPubkey));
        }
        else {
            DO(asn_BITSTRING2ba(&spki->subjectPublicKey, baPubkey));
        }
    }

cleanup:
    ba_free(ba_spki);
    ba_free(ba_tmp);
    asn_free(get_SubjectPublicKeyInfo_desc(), spki);
    asn_free(get_OCTET_STRING_desc(), os_pubkey);
    free(algo);
    return ret;
}

