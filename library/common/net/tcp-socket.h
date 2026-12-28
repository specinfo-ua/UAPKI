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

#ifndef UAPKI_NET_TCP_SOCKET_H
#define UAPKI_NET_TCP_SOCKET_H


#include "name-resolver.h"


namespace UapkiNS {

namespace Net {


#ifdef _WIN32
typedef uintptr_t SocketHandle;     //  SOCKET
#else
typedef int SocketHandle;
#endif

//  The sockets of the system: Windows needs it before the first socket, the calls are counted
bool startSockets (void);
void stopSockets (void);

class TcpSocket : public Stream {
    SocketHandle
            m_Handle;

    TcpSocket (const TcpSocket&) = delete;
    TcpSocket& operator= (const TcpSocket&) = delete;

public:
    explicit TcpSocket (const SocketHandle handle) : m_Handle(handle) {}
    TcpSocket (TcpSocket&& other);
    TcpSocket& operator= (TcpSocket&& other);
    ~TcpSocket (void) override;

    SocketHandle handle (void) const { return m_Handle; }

    void send (const uint8_t* data, const size_t size, const Waiting& waiting) override;
    size_t receive (uint8_t* buffer, const size_t size, const Waiting& waiting) override;
};

TcpSocket connectTo (
    const std::string& host,
    const uint16_t port,
    const Waiting& waiting
);


}   //  end namespace Net

}   //  end namespace UapkiNS


#endif
