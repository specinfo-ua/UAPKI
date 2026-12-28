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

#ifndef UAPKI_NET_TLS_CLIENT_H
#define UAPKI_NET_TLS_CLIENT_H


#include "tls-keys.h"
#include <functional>


namespace UapkiNS {

namespace Net {


//  What the server has sent to prove who it is
struct ServerProof {
    std::string         host;               //  the name or the address the client has asked for
    std::vector<Bytes>  certificates;       //  DER, the first one is the certificate of the server
    uint16_t            signatureScheme;    //  RFC 9846, 4.3.3, also for TLS 1.2
    Bytes               signature;
    Bytes               signedData;         //  TLS 1.3: RFC 9846, 4.5.2; TLS 1.2: RFC 8422, 5.4
};

struct ClientHello;
struct ServerHello;

//  The place for a check of the server: the chain of its certificates, its name and the signature. false - the
//  connection is refused. The client itself checks nothing of it, therefore the check has no default value: a connection
//  without it is allowed only to an application that decides so (RFC 9846, C.5)
typedef std::function<bool(const ServerProof&)> ServerCheck;

//  TLS 1.3 (RFC 9846), only what is needed to ask a server: secp256r1, TLS_AES_128_GCM_SHA256, no PSK and no early data,
//  no certificate of the client. A server without TLS 1.3 may choose TLS 1.2 (RFC 5246) with the same algorithms:
//  TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256; no resumption and no renegotiation
class TlsClient : public Stream {
    Stream&     m_Transport;
    RecordProtection
                m_ReadProtection;
    RecordProtection
                m_WriteProtection;
    bool        m_IsTls12;
    RecordProtection12
                m_ReadProtection12;
    RecordProtection12
                m_WriteProtection12;
    Bytes       m_Transcript;       //  the messages of the handshake
    Bytes       m_Messages;         //  received parts of messages that are not read yet
    Bytes       m_Data;             //  received application data
    size_t      m_DataOffset;
    bool        m_IsHandshakeDone;
    bool        m_IsKeyUpdateAsked;
    bool        m_IsServerFinished; //  its close_notify is received
    bool        m_IsWriteClosed;    //  an alert is sent or received, nothing goes after it

    void shakeHands (const std::string& host, const bool isName, const ServerCheck& checkServer, const Waiting& waiting);
    void shakeHands12 (const std::string& host, const ClientHello& hello, const ServerHello& serverHello,
        const ServerCheck& checkServer, const Waiting& waiting);
    void receiveChangeCipherSpec12 (const Waiting& waiting);
    void sendRecords (const uint8_t type, const uint8_t* content, const size_t size, const Waiting& waiting);
    void sendRecords (const uint8_t type, const Bytes& content, const Waiting& waiting);
    void sendChangeCipherSpec (const Waiting& waiting);
    void sendAlert (const uint8_t alert);
    Bytes receiveExactly (const size_t size, const Waiting& waiting);
    Record receiveRecord (const Waiting& waiting);
    void processAlert (const Bytes& content);
    bool takeMessage (Bytes& message);
    Bytes receiveMessage (const Waiting& waiting);
    void requireEndOfRecord (void) const;
    void processPostHandshake (const Bytes& message, const Waiting& waiting);
    void receiveData (const Waiting& waiting);

public:
    explicit TlsClient (Stream& transport);
    ~TlsClient (void) override;

    //  isName: false - the host is an address in digits, the server is not told of it (RFC 6066, 3)
    void handshake (const std::string& host, const bool isName, const ServerCheck& checkServer, const Waiting& waiting);

    void send (const uint8_t* data, const size_t size, const Waiting& waiting) override;
    size_t receive (uint8_t* buffer, const size_t size, const Waiting& waiting) override;
};


}   //  end namespace Net

}   //  end namespace UapkiNS


#endif
