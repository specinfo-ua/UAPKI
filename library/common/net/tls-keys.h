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

#ifndef UAPKI_NET_TLS_KEYS_H
#define UAPKI_NET_TLS_KEYS_H


#include "net-common.h"
#include "uapkic.h"
#include "uapki-ns.h"
#include <memory>


//  The keys of TLS 1.3 (RFC 9846) and TLS 1.2 (RFC 5246) for the only set of algorithms of this client: AES-128-GCM, SHA-256 and secp256r1

namespace UapkiNS {

namespace Net {


//  A secret: erased before its memory is freed
class SecretBA {
    ByteArray*  m_Ba;

    SecretBA (const SecretBA&) = delete;
    SecretBA& operator= (const SecretBA&) = delete;

public:
    SecretBA (void) : m_Ba(nullptr) {}
    ~SecretBA (void) { ba_free_private(m_Ba); }

    ByteArray* get (void) const { return m_Ba; }
    void swap (SecretBA& other) { std::swap(m_Ba, other.m_Ba); }
    //  For a function that gives a new array: the previous one is erased
    ByteArray** renew (void) {
        ba_free_private(m_Ba);
        m_Ba = nullptr;
        return &m_Ba;
    }
};

Bytes sha256 (
    const Bytes& data
);

//  HKDF-Expand-Label (7.1)
void expandLabel (
    const ByteArray* baSecret,
    const char* label,
    const Bytes& context,
    const size_t len,
    ByteArray** baResult
);

//  Early Secret -> Handshake Secret -> Main Secret (7.1), without PSK
class KeySchedule {
    SecretBA    m_Secret;

    void next (const ByteArray* baInput);

public:
    KeySchedule (void);

    void toHandshakeSecret (const ByteArray* baSharedSecret);
    void toMainSecret (void);
    void deriveSecret (const char* label, const Bytes& transcriptHash, SecretBA& secret) const;
};

//  A key pair for one connection (4.3.8.2)
class EcdhKey {
    std::unique_ptr<EcCtx, void (*)(EcCtx*)>
                m_Ec;
    SecretBA    m_PrivateKey;
    Bytes       m_PublicKey;    //  UncompressedPointRepresentation

public:
    EcdhKey (void);

    const Bytes& publicKey (void) const { return m_PublicKey; }
    //  false - it is not a public key: a wrong format or not a point of the curve
    bool agree (const Bytes& serverPublicKey, SecretBA& sharedSecret) const;
};

struct Record {
    uint8_t type;
    Bytes   content;
};

//  The protection of the records of one direction (5.2, 5.3, 7.3)
class RecordProtection {
    std::unique_ptr<AesCtx, void (*)(AesCtx*)>
                m_Aes;
    SecretBA    m_TrafficSecret;
    SecretBA    m_Key;
    SecretBA    m_Iv;
    uint64_t    m_SequenceNumber;

    void deriveKeys (void);
    void startRecord (void);    //  the key and the nonce of the next record

public:
    RecordProtection (void);

    bool isOn (void) const { return (m_TrafficSecret.get() != nullptr); }
    //  The secret is moved into the object
    void setSecret (SecretBA& trafficSecret);
    //  The next generation of the keys (7.2)
    void update (void);

    //  The content of the message Finished under the current handshake secret (4.5.3)
    Bytes verifyData (const Bytes& transcriptHash) const;

    //  A whole record with its header
    Bytes seal (const uint8_t type, const uint8_t* content, const size_t size);
    //  false - the record is forged or damaged. The type is 0 if the record consists of padding only
    bool open (const Bytes& header, const Bytes& encryptedRecord, Record& record);
};


//  TLS 1.2: the pseudorandom function with SHA-256 (RFC 5246, 5)
void prf12 (
    const ByteArray* baSecret,
    const char* label,
    const Bytes& seed,
    const size_t len,
    SecretBA& result
);

//  TLS 1.2: the protection of the records of one direction (RFC 5246, 6.2.3.3; RFC 5288, 3)
class RecordProtection12 {
public:
    static const size_t KEY_SIZE = 16;
    static const size_t SALT_SIZE = 4;
    static const size_t OVERHEAD = 8 + 16;      //  the explicit part of the nonce and the tag

private:
    std::unique_ptr<AesCtx, void (*)(AesCtx*)>
                m_Aes;
    SecretBA    m_Key;
    SecretBA    m_Salt;
    uint64_t    m_SequenceNumber;

    void startRecord (const Bytes& explicitNonce);
    Bytes additionalData (const uint8_t type, const size_t size) const;

public:
    RecordProtection12 (void);

    bool isOn (void) const { return (m_Key.get() != nullptr); }
    //  The key and the salt (the implicit part of the nonce) of the direction
    void setKeys (const uint8_t* key, const uint8_t* salt);

    Bytes seal (const uint8_t type, const uint8_t* content, const size_t size);
    //  false - the record is forged or damaged
    bool open (const Bytes& header, const Bytes& encryptedRecord, Record& record);
};


}   //  end namespace Net

}   //  end namespace UapkiNS


#endif
