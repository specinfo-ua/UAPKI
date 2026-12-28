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

#include "tls-keys.h"
#include "ecdsa.h"
#include "hkdf.h"
#include <algorithm>
#include <string.h>


using namespace std;


namespace UapkiNS {

namespace Net {


static const HashAlg HASH_ALG = HASH_ALG_SHA256;
static const size_t HASH_SIZE = 32;
static const size_t KEY_SIZE = 16;
static const size_t IV_SIZE = 12;
static const size_t TAG_SIZE = 16;
static const size_t COORDINATE_SIZE = 32;
static const uint8_t UNCOMPRESSED_POINT = 0x04;
static const uint8_t APPLICATION_DATA = 23;


static void check (
        const int ret
)
{
    if (ret != RET_OK) throw Failure(Error::INTERNAL);
}   //  check

static ByteArray* to_ba (
        const uint8_t* data,
        const size_t size
)
{
    //  The data of an empty vector may be a null pointer
    ByteArray* rv = (size > 0) ? ba_alloc_from_uint8(data, size) : ba_alloc();
    if (!rv) throw Failure(Error::INTERNAL);
    return rv;
}   //  to_ba

static ByteArray* to_ba (
        const Bytes& bytes
)
{
    return to_ba(bytes.data(), bytes.size());
}   //  to_ba

static void append (
        Bytes& bytes,
        const ByteArray* baData
)
{
    const uint8_t* buf = ba_get_buf_const(baData);
    bytes.insert(bytes.end(), buf, buf + ba_get_len(baData));
}   //  append


Bytes sha256 (
        const Bytes& data
)
{
    SmartBA sba_data, sba_hash;
    (void)sba_data.set(to_ba(data));
    check(::hash(HASH_ALG, sba_data.get(), &sba_hash));

    Bytes rv;
    append(rv, sba_hash.get());
    return rv;
}   //  sha256

void expandLabel (
        const ByteArray* baSecret,
        const char* label,
        const Bytes& context,
        const size_t len,
        ByteArray** baResult
)
{
    //  HkdfLabel: uint16 length, opaque label<7..255> = "tls13 " + label, opaque context<0..255>
    const string full_label = string("tls13 ") + label;
    Bytes info = { (uint8_t)(len >> 8), (uint8_t)len, (uint8_t)full_label.size() };
    info.insert(info.end(), full_label.begin(), full_label.end());
    info.push_back((uint8_t)context.size());
    info.insert(info.end(), context.begin(), context.end());

    SmartBA sba_info;
    (void)sba_info.set(to_ba(info));
    check(hkdf_expand(HASH_ALG, baSecret, sba_info.get(), len, baResult));
}   //  expandLabel


KeySchedule::KeySchedule (void)
{
    //  Early Secret = HKDF-Extract(0, 0)
    SmartBA sba_zeros;
    (void)sba_zeros.set(to_ba(Bytes(HASH_SIZE, 0)));
    check(hkdf_extract(HASH_ALG, sba_zeros.get(), sba_zeros.get(), m_Secret.renew()));
}

void KeySchedule::next (const ByteArray* baInput)
{
    SecretBA salt, secret;
    deriveSecret("derived", sha256(Bytes()), salt);
    check(hkdf_extract(HASH_ALG, salt.get(), baInput, secret.renew()));
    m_Secret.swap(secret);
}

void KeySchedule::toHandshakeSecret (const ByteArray* baSharedSecret)
{
    next(baSharedSecret);
}

void KeySchedule::toMainSecret (void)
{
    SmartBA sba_zeros;
    (void)sba_zeros.set(to_ba(Bytes(HASH_SIZE, 0)));
    next(sba_zeros.get());
}

void KeySchedule::deriveSecret (const char* label, const Bytes& transcriptHash, SecretBA& secret) const
{
    expandLabel(m_Secret.get(), label, transcriptHash, HASH_SIZE, secret.renew());
}


EcdhKey::EcdhKey (void)
    : m_Ec(ec_alloc_default(EC_PARAMS_ID_NIST_P256), ec_free)
{
    SmartBA sba_x, sba_y;
    check(ecdsa_generate_privkey(m_Ec.get(), m_PrivateKey.renew()));
    check(ecdsa_get_pubkey(m_Ec.get(), m_PrivateKey.get(), &sba_x, &sba_y));
    m_PublicKey.push_back(UNCOMPRESSED_POINT);
    append(m_PublicKey, sba_x.get());
    append(m_PublicKey, sba_y.get());
}

bool EcdhKey::agree (const Bytes& serverPublicKey, SecretBA& sharedSecret) const
{
    if ((serverPublicKey.size() != 1 + 2 * COORDINATE_SIZE) || (serverPublicKey[0] != UNCOMPRESSED_POINT)) return false;

    //  ec_dh() checks that it is a point of the curve, as 4.3.8.2 requires
    SmartBA sba_x, sba_y;
    (void)sba_x.set(to_ba(&serverPublicKey[1], COORDINATE_SIZE));
    (void)sba_y.set(to_ba(&serverPublicKey[1 + COORDINATE_SIZE], COORDINATE_SIZE));
    return (ec_dh(m_Ec.get(), false, m_PrivateKey.get(), sba_x.get(), sba_y.get(), sharedSecret.renew(), nullptr) == RET_OK);
}


RecordProtection::RecordProtection (void)
    : m_Aes(aes_alloc(), aes_free)
    , m_SequenceNumber(0)
{
}

void RecordProtection::setSecret (SecretBA& trafficSecret)
{
    m_TrafficSecret.swap(trafficSecret);
    deriveKeys();
}

void RecordProtection::update (void)
{
    SecretBA next_secret;
    expandLabel(m_TrafficSecret.get(), "traffic upd", Bytes(), HASH_SIZE, next_secret.renew());
    setSecret(next_secret);
}

void RecordProtection::deriveKeys (void)
{
    expandLabel(m_TrafficSecret.get(), "key", Bytes(), KEY_SIZE, m_Key.renew());
    expandLabel(m_TrafficSecret.get(), "iv", Bytes(), IV_SIZE, m_Iv.renew());
    m_SequenceNumber = 0;
}

void RecordProtection::startRecord (void)
{
    //  The nonce is the IV with the number of the record added to its last octets by XOR (5.3)
    SmartBA sba_nonce;
    (void)sba_nonce.set(to_ba(ba_get_buf_const(m_Iv.get()), IV_SIZE));
    for (size_t i = 0; i < sizeof(m_SequenceNumber); i++) {
        sba_nonce.buf()[IV_SIZE - 1 - i] ^= (uint8_t)(m_SequenceNumber >> (8 * i));
    }
    m_SequenceNumber++;
    check(aes_init_gcm(m_Aes.get(), m_Key.get(), sba_nonce.get(), TAG_SIZE));
}

Bytes RecordProtection::verifyData (const Bytes& transcriptHash) const
{
    SecretBA finished_key;
    expandLabel(m_TrafficSecret.get(), "finished", Bytes(), HASH_SIZE, finished_key.renew());

    //  HKDF-Extract is HMAC (RFC 5869, 2.2)
    SmartBA sba_hash, sba_mac;
    (void)sba_hash.set(to_ba(transcriptHash));
    check(hkdf_extract(HASH_ALG, finished_key.get(), sba_hash.get(), &sba_mac));

    Bytes rv;
    append(rv, sba_mac.get());
    return rv;
}

Bytes RecordProtection::seal (const uint8_t type, const uint8_t* content, const size_t size)
{
    //  TLSInnerPlaintext without padding
    Bytes plaintext(content, content + size);
    plaintext.push_back(type);

    const size_t encrypted_size = plaintext.size() + TAG_SIZE;
    Bytes rv = { APPLICATION_DATA, 0x03, 0x03, (uint8_t)(encrypted_size >> 8), (uint8_t)encrypted_size };

    SmartBA sba_header, sba_plaintext, sba_encrypted, sba_tag;
    (void)sba_header.set(to_ba(rv));
    (void)sba_plaintext.set(to_ba(plaintext));
    startRecord();
    check(aes_encrypt_mac(m_Aes.get(), sba_header.get(), sba_plaintext.get(), &sba_tag, &sba_encrypted));
    append(rv, sba_encrypted.get());
    append(rv, sba_tag.get());
    return rv;
}

bool RecordProtection::open (const Bytes& header, const Bytes& encryptedRecord, Record& record)
{
    if (encryptedRecord.size() <= TAG_SIZE) return false;

    const size_t size = encryptedRecord.size() - TAG_SIZE;
    SmartBA sba_header, sba_encrypted, sba_tag, sba_plaintext;
    (void)sba_header.set(to_ba(header));
    (void)sba_encrypted.set(to_ba(encryptedRecord.data(), size));
    (void)sba_tag.set(to_ba(encryptedRecord.data() + size, TAG_SIZE));
    startRecord();
    if (aes_decrypt_mac(m_Aes.get(), sba_header.get(), sba_encrypted.get(), sba_tag.get(), &sba_plaintext) != RET_OK) return false;

    //  The type is the last octet that is not zero, the padding is after it (5.4)
    const uint8_t* buf = sba_plaintext.buf();
    size_t type_at = size;
    while ((type_at > 0) && (buf[type_at - 1] == 0)) {
        type_at--;
    }
    record.type = (type_at > 0) ? buf[type_at - 1] : 0;
    record.content.assign(buf, buf + ((type_at > 0) ? type_at - 1 : 0));
    return true;
}


void prf12 (
        const ByteArray* baSecret,
        const char* label,
        const Bytes& seed,
        const size_t len,
        SecretBA& result
)
{
    Bytes label_and_seed(label, label + strlen(label));
    label_and_seed.insert(label_and_seed.end(), seed.begin(), seed.end());
    SmartBA sba_seed;
    (void)sba_seed.set(to_ba(label_and_seed));

    //  P_SHA256: HMAC(secret, A(1) + seed) + HMAC(secret, A(2) + seed)..., A(i) = HMAC(secret, A(i - 1)), A(0) = seed
    //  HKDF-Extract is HMAC (RFC 5869, 2.2)
    SecretBA rv, a, next_a, a_and_seed, block;
    if (!(*rv.renew() = ba_alloc_by_len(len))) throw Failure(Error::INTERNAL);
    check(hkdf_extract(HASH_ALG, baSecret, sba_seed.get(), a.renew()));
    for (size_t offset = 0; offset < len; offset += HASH_SIZE) {
        if (!(*a_and_seed.renew() = ba_join(a.get(), sba_seed.get()))) throw Failure(Error::INTERNAL);
        check(hkdf_extract(HASH_ALG, baSecret, a_and_seed.get(), block.renew()));
        memcpy(ba_get_buf(rv.get()) + offset, ba_get_buf_const(block.get()), min(HASH_SIZE, len - offset));
        check(hkdf_extract(HASH_ALG, baSecret, a.get(), next_a.renew()));
        a.swap(next_a);
    }
    result.swap(rv);
}   //  prf12


static const size_t EXPLICIT_NONCE_SIZE = 8;

static Bytes number_of (
        const uint64_t value
)
{
    Bytes rv;
    for (int shift = 56; shift >= 0; shift -= 8) {
        rv.push_back((uint8_t)(value >> shift));
    }
    return rv;
}   //  number_of

RecordProtection12::RecordProtection12 (void)
    : m_Aes(aes_alloc(), aes_free)
    , m_SequenceNumber(0)
{
}

void RecordProtection12::setKeys (const uint8_t* key, const uint8_t* salt)
{
    *m_Key.renew() = to_ba(key, KEY_SIZE);
    *m_Salt.renew() = to_ba(salt, SALT_SIZE);
    m_SequenceNumber = 0;
}

void RecordProtection12::startRecord (const Bytes& explicitNonce)
{
    SmartBA sba_explicit, sba_nonce;
    (void)sba_explicit.set(to_ba(explicitNonce));
    if (!sba_nonce.set(ba_join(m_Salt.get(), sba_explicit.get()))) throw Failure(Error::INTERNAL);
    check(aes_init_gcm(m_Aes.get(), m_Key.get(), sba_nonce.get(), TAG_SIZE));
    m_SequenceNumber++;
}

Bytes RecordProtection12::additionalData (const uint8_t type, const size_t size) const
{
    Bytes rv = number_of(m_SequenceNumber);
    rv.insert(rv.end(), { type, 0x03, 0x03, (uint8_t)(size >> 8), (uint8_t)size });
    return rv;
}

Bytes RecordProtection12::seal (const uint8_t type, const uint8_t* content, const size_t size)
{
    //  RFC 5288, 3: the explicit part must not repeat under one key and may be the number of the record
    const Bytes explicit_nonce = number_of(m_SequenceNumber);
    const size_t encrypted_size = size + OVERHEAD;
    Bytes rv = { type, 0x03, 0x03, (uint8_t)(encrypted_size >> 8), (uint8_t)encrypted_size };
    rv.insert(rv.end(), explicit_nonce.begin(), explicit_nonce.end());

    SmartBA sba_additional, sba_content, sba_encrypted, sba_tag;
    (void)sba_additional.set(to_ba(additionalData(type, size)));
    (void)sba_content.set(to_ba(content, size));
    startRecord(explicit_nonce);
    check(aes_encrypt_mac(m_Aes.get(), sba_additional.get(), sba_content.get(), &sba_tag, &sba_encrypted));
    append(rv, sba_encrypted.get());
    append(rv, sba_tag.get());
    return rv;
}

bool RecordProtection12::open (const Bytes& header, const Bytes& encryptedRecord, Record& record)
{
    if (encryptedRecord.size() < OVERHEAD) return false;

    const uint8_t* buf = encryptedRecord.data();
    const size_t size = encryptedRecord.size() - OVERHEAD;
    SmartBA sba_additional, sba_encrypted, sba_tag, sba_content;
    (void)sba_additional.set(to_ba(additionalData(header[0], size)));
    (void)sba_encrypted.set(to_ba(buf + EXPLICIT_NONCE_SIZE, size));
    (void)sba_tag.set(to_ba(buf + EXPLICIT_NONCE_SIZE + size, TAG_SIZE));
    startRecord(Bytes(buf, buf + EXPLICIT_NONCE_SIZE));
    if (aes_decrypt_mac(m_Aes.get(), sba_additional.get(), sba_encrypted.get(), sba_tag.get(), &sba_content) != RET_OK) return false;

    record.type = header[0];
    record.content.assign(sba_content.buf(), sba_content.buf() + sba_content.size());
    return true;
}


}   //  end namespace Net

}   //  end namespace UapkiNS
