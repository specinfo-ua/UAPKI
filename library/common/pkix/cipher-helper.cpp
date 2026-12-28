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

#define FILE_MARKER "common/pkix/cipher-helper.cpp"

#include "cipher-helper.h"
#include "aes.h"
#include "cm-api.h"
#include "dstu7624.h"
#include "oids.h"
#include "gost28147.h"
#include "macros-internal.h"
#include "uapki-errors.h"
#include "uapki-ns.h"
#include <algorithm>


using namespace std;
using namespace UapkiNS;


static const char* SHEX_GOST28147_SBOX_ID_1 = "A9D6EB45F13C708280C4967B231F5EADF658EBA4C037291D38D96BF025CA4E17F8E9720DC615B43A28975F0BC1DEA36438B564EA2C179FD0123E6DB8FAC57904";


size_t Cipher::Aes::keySize (const string& algo)
{
    if (algo == string(OID_AES128_CBC_PAD)) return 16;
    if (algo == string(OID_AES192_CBC_PAD)) return 24;
    if (algo == string(OID_AES256_CBC_PAD)) return 32;
    return 0;
}

int Cipher::Aes::decodeParams (const ByteArray* baEncoded, ByteArray** baIV)
{
    //  AES-IV ::= OCTET STRING (SIZE(16))
    const uint8_t* buf = ba_get_buf_const(baEncoded);
    if ((ba_get_len(baEncoded) != SIZE_IV + 2) || (buf[0] != 0x04) || (buf[1] != SIZE_IV)) return RET_UAPKI_INVALID_STRUCT;

    *baIV = ba_alloc_from_uint8(buf + 2, SIZE_IV);
    return (*baIV) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

int Cipher::Aes::encodeParams (const ByteArray* baIV, ByteArray** baEncoded)
{
    if (ba_get_len(baIV) != SIZE_IV) return RET_UAPKI_INVALID_PARAMETER;

    uint8_t buf[SIZE_IV + 2] = { 0x04, (uint8_t)SIZE_IV };
    memcpy(buf + 2, ba_get_buf_const(baIV), SIZE_IV);
    *baEncoded = ba_alloc_from_uint8(buf, sizeof(buf));
    return (*baEncoded) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

int Cipher::Aes::generateKey (const size_t keyLen, ByteArray** baKey)
{
    return aes_generate_key(keyLen, baKey);
}

int Cipher::Aes::generateIV (ByteArray** baIV)
{
    int ret = RET_OK;
    ByteArray* ba_iv = nullptr;

    CHECK_NOT_NULL(ba_iv = ba_alloc_by_len(SIZE_IV));
    DO(drbg_random(ba_iv));

    *baIV = ba_iv;
    ba_iv = nullptr;

cleanup:
    ba_free(ba_iv);
    return ret;
}


int Cipher::Dstu7624::decodeParams (const ByteArray* baEncoded, ByteArray** baIV)
{
    int ret = RET_OK;
    //  Dstu7624Parameters_t is missed - use GOST28147ParamsOptionalDke_t without DKE instead it
    GOST28147ParamsOptionalDke_t* dstu7624_params = nullptr;

    CHECK_NOT_NULL(dstu7624_params = (GOST28147ParamsOptionalDke_t*)asn_decode_ba_with_alloc(get_GOST28147ParamsOptionalDke_desc(), baEncoded));
    if (dstu7624_params->dke) {
        //  Must be absent: use GOST28147ParamsOptionalDke_t without DKE
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    DO(asn_OCTSTRING2ba(&dstu7624_params->iv, baIV));

cleanup:
    asn_free(get_GOST28147ParamsOptionalDke_desc(), dstu7624_params);
    return ret;
}

int Cipher::Dstu7624::encodeParams (const ByteArray* baIV, ByteArray** baEncoded)
{
    int ret = RET_OK;
    //  Dstu7624Parameters_t is missed - use GOST28147ParamsOptionalDke_t without DKE instead it
    GOST28147ParamsOptionalDke_t* dstu7624_params = nullptr;

    ASN_ALLOC_TYPE(dstu7624_params, GOST28147ParamsOptionalDke_t);
    DO(asn_ba2OCTSTRING(baIV, &dstu7624_params->iv));

    DO(asn_encode_ba(get_GOST28147ParamsOptionalDke_desc(), dstu7624_params, baEncoded));

cleanup:
    asn_free(get_GOST28147ParamsOptionalDke_desc(), dstu7624_params);
    return ret;
}

int Cipher::Dstu7624::generateKey (const size_t keyLen, ByteArray** baKey)
{
    return dstu7624_generate_key(keyLen, baKey);
}

int Cipher::Dstu7624::generateIV (ByteArray** baIV)
{
    int ret = RET_OK;
    ByteArray* ba_iv = nullptr;

    CHECK_NOT_NULL(ba_iv = ba_alloc_by_len(SIZE_IV));
    DO(drbg_random(ba_iv));

    *baIV = ba_iv;
    ba_iv = nullptr;

cleanup:
    ba_free(ba_iv);
    return ret;
}


int Cipher::Gost28147::decodeParams (const ByteArray* baEncoded, ByteArray** baIV, ByteArray** baDKE, const bool compressed)
{
    int ret = RET_OK;
    GOST28147ParamsOptionalDke_t* gost28147_params = nullptr;
    SmartBA sba_sbox;

    CHECK_NOT_NULL(gost28147_params = (GOST28147ParamsOptionalDke_t*)asn_decode_ba_with_alloc(get_GOST28147ParamsOptionalDke_desc(), baEncoded));
    DO(asn_OCTSTRING2ba(&gost28147_params->iv, baIV));
    if (gost28147_params->dke) {
        if (compressed) {
            DO(asn_OCTSTRING2ba(gost28147_params->dke, baDKE));
        }
        else {
            const uint8_t* buf = gost28147_params->dke->buf;
            const size_t len = (size_t)gost28147_params->dke->size;
            if (!sba_sbox.set(ba_alloc_by_len(2 * len))) {
                SET_ERROR(RET_UAPKI_GENERAL_ERROR);
            }
            for (size_t i = 0, j = 0; i < len; i++) {
                const uint8_t byte = buf[i];
                //  Fast set - previous checked range
                ba_set_byte(sba_sbox.get(), j++, (uint8_t)(byte >> 4));
                ba_set_byte(sba_sbox.get(), j++, (uint8_t)(byte & 0x0F));
            }
            *baDKE = sba_sbox.get();
            sba_sbox.set(nullptr);
        }
    }

cleanup:
    asn_free(get_GOST28147ParamsOptionalDke_desc(), gost28147_params);
    return ret;
}

int Cipher::Gost28147::encodeParams (const ByteArray* baIV, const ByteArray* baDKE, ByteArray** baEncoded)
{
    int ret = RET_OK;
    GOST28147ParamsOptionalDke_t* gost28147_params = nullptr;

    ASN_ALLOC_TYPE(gost28147_params, GOST28147ParamsOptionalDke_t);
    DO(asn_ba2OCTSTRING(baIV, &gost28147_params->iv));
    if (baDKE) {
        ASN_ALLOC_TYPE(gost28147_params->dke, OCTET_STRING_t);
        DO(asn_ba2OCTSTRING(baDKE, gost28147_params->dke));
    }

    DO(asn_encode_ba(get_GOST28147ParamsOptionalDke_desc(), gost28147_params, baEncoded));

cleanup:
    asn_free(get_GOST28147ParamsOptionalDke_desc(), gost28147_params);
    return ret;
}

int Cipher::Gost28147::generateKey (ByteArray** baKey)
{
    return gost28147_generate_key(baKey);
}

int Cipher::Gost28147::generateIV (ByteArray** baIV)
{
    int ret = RET_OK;
    ByteArray* ba_iv = nullptr;

    CHECK_NOT_NULL(ba_iv = ba_alloc_by_len(SIZE_IV));
    DO(drbg_random(ba_iv));

    *baIV = ba_iv;
    ba_iv = nullptr;

cleanup:
    ba_free(ba_iv);
    return ret;
}

int Cipher::Gost28147::getDKE (const Gost28147SboxId sboxId, ByteArray** baCompressedDKE)
{
    const char* s_hex = nullptr;

    switch (sboxId) {
    case GOST28147_SBOX_DEFAULT:
    case GOST28147_SBOX_ID_1:
        s_hex = SHEX_GOST28147_SBOX_ID_1;
        break;
    default:
        return RET_INVALID_PARAM;
    }

    *baCompressedDKE = ba_alloc_from_hex(s_hex);
    return (*baCompressedDKE != nullptr) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}


//  A multiple of the block of every cipher
static const size_t PORTION_SIZE = 1024 * 1024;


Cipher::Content::Content (const Direction direction, const Writer& writer)
    : m_Direction(direction)
    , m_Writer(writer)
    , m_Aes(nullptr)
    , m_Dstu7624(nullptr)
    , m_Gost28147(nullptr)
{
}

Cipher::Content::~Content (void)
{
    aes_free(m_Aes);
    dstu7624_free(m_Dstu7624);
    gost28147_free(m_Gost28147);
}

int Cipher::Content::init (const AlgorithmIdentifier& algoId, const ByteArray* baKey)
{
    int ret = RET_OK;
    SmartBA sba_iv, sba_sbox;

    if (Aes::keySize(algoId.algorithm) > 0) {
        if (ba_get_len(baKey) != Aes::keySize(algoId.algorithm)) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        DO(Aes::decodeParams(algoId.baParameters, &sba_iv));
        CHECK_NOT_NULL(m_Aes = aes_alloc());
        DO(aes_init_cbc(m_Aes, baKey, sba_iv.get()));
    }
    else if (algoId.algorithm == string(OID_DSTU7624_256_CFB)) {
        DO(Dstu7624::decodeParams(algoId.baParameters, &sba_iv));
        //  Support only DSTU7624_SBOX_1
        CHECK_NOT_NULL(m_Dstu7624 = dstu7624_alloc(DSTU7624_SBOX_1));
        DO(dstu7624_init_cfb(m_Dstu7624, baKey, sba_iv.get(), 32));
    }
    else if (algoId.algorithm == string(OID_GOST28147_CFB)) {
        DO(Gost28147::decodeParams(algoId.baParameters, &sba_iv, &sba_sbox, false));
        if (sba_sbox.size() > 0) {
            CHECK_NOT_NULL(m_Gost28147 = gost28147_alloc_user_sbox(sba_sbox.get()));
        }
        else {
            CHECK_NOT_NULL(m_Gost28147 = gost28147_alloc(GOST28147_SBOX_DEFAULT));
        }
        DO(gost28147_init_cfb(m_Gost28147, baKey, sba_iv.get()));
    }
    else {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }

    m_Portion.reserve(PORTION_SIZE);

cleanup:
    return ret;
}

int Cipher::Content::update (const uint8_t* data, const size_t len)
{
    int ret = RET_OK;

    for (size_t pos = 0; pos < len; ) {
        //  A full portion is processed when there is something after it: the last one is left for final()
        if (m_Portion.size() == PORTION_SIZE) {
            SmartBA sba_out;
            DO(processPortion(&sba_out));
            DO(m_Writer(sba_out.buf(), sba_out.size()));
        }
        const size_t n = min(len - pos, PORTION_SIZE - m_Portion.size());
        m_Portion.insert(m_Portion.end(), data + pos, data + pos + n);
        pos += n;
    }

cleanup:
    return ret;
}

int Cipher::Content::final (void)
{
    int ret = RET_OK;
    SmartBA sba_out;
    size_t len_out = 0;

    if (m_Aes && (m_Direction == Direction::ENCRYPT)) {
        //  The padding: 1..16 bytes with the value of their number
        const size_t len_pad = Aes::SIZE_IV - (m_Portion.size() % Aes::SIZE_IV);
        m_Portion.insert(m_Portion.end(), len_pad, (uint8_t)len_pad);
    }
    if (m_Aes && (m_Portion.empty() || (m_Portion.size() % Aes::SIZE_IV != 0))) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }
    if (m_Portion.empty()) return RET_OK;

    DO(processPortion(&sba_out));
    len_out = sba_out.size();
    if (m_Aes && (m_Direction == Direction::DECRYPT)) {
        const uint8_t* out = sba_out.buf();
        const size_t len_pad = out[len_out - 1];
        if ((len_pad == 0) || (len_pad > Aes::SIZE_IV)) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
        for (size_t i = len_out - len_pad; i < len_out; i++) {
            if (out[i] != (uint8_t)len_pad) {
                SET_ERROR(RET_UAPKI_INVALID_STRUCT);
            }
        }
        len_out -= len_pad;
    }
    DO(m_Writer(sba_out.buf(), len_out));

cleanup:
    return ret;
}

size_t Cipher::Content::encryptedSize (const string& algo, const size_t len)
{
    return (Aes::keySize(algo) > 0) ? (len + Aes::SIZE_IV - (len % Aes::SIZE_IV)) : len;
}

int Cipher::Content::processPortion (ByteArray** baOut)
{
    const CM_BYTEARRAY portion = { m_Portion.data(), m_Portion.size() };
    const ByteArray* ba_in = (const ByteArray*)&portion;
    const bool is_encrypt = (m_Direction == Direction::ENCRYPT);
    int ret = RET_OK;

    if (m_Aes) {
        ret = is_encrypt ? aes_encrypt(m_Aes, ba_in, baOut) : aes_decrypt(m_Aes, ba_in, baOut);
    }
    else if (m_Dstu7624) {
        ret = is_encrypt ? dstu7624_encrypt(m_Dstu7624, ba_in, baOut) : dstu7624_decrypt(m_Dstu7624, ba_in, baOut);
    }
    else {
        ret = is_encrypt ? gost28147_encrypt(m_Gost28147, ba_in, baOut) : gost28147_decrypt(m_Gost28147, ba_in, baOut);
    }
    m_Portion.clear();
    return ret;
}
