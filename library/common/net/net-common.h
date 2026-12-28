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

#ifndef UAPKI_NET_COMMON_H
#define UAPKI_NET_COMMON_H


#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <vector>


namespace UapkiNS {

namespace Net {


typedef std::vector<uint8_t> Bytes;

enum class Error : int32_t {
    OK = 0,
    STOPPED,            //  another server has already given the answer
    TIMEOUT,
    URL,
    RESOLVE,
    CONNECT,
    CONNECTION_LOST,
    CUT,                //  the connection is closed before the end of the answer
    PROXY,
    TLS_VERSION,
    TLS_ALERT,
    TLS_PROTOCOL,
    TLS_SERVER,
    HTTP_FORMAT,
    TOO_LARGE,
    REDIRECTS,
    INTERNAL
};

const char* errorToStr (
    const Error error
);

//  Of ASCII letters
std::string toLower (
    const std::string& s
);

//  The functions of common/net throw it, requestHttp() catches it and returns the error
struct Failure {
    Error error;

    explicit Failure (const Error iError) : error(iError) {}
};

//  How long a request may wait: until its time is out or until another thread stops it
class Waiting {
    std::chrono::steady_clock::time_point
                m_Deadline;
    const std::atomic<bool>*
                m_Stop;     //  nullptr - nobody stops the request

public:
    explicit Waiting (const int timeoutMs, const std::atomic<bool>* stop = nullptr);

    //  The same request, but not longer than timeoutMs from now
    Waiting notLonger (const int timeoutMs) const;
    //  Milliseconds of one wait: a request waits in short parts to see between them that it is stopped.
    //  Throws when there is nothing to wait for any more
    int partMs (void) const;
};

//  A connection: TCP or TLS over it
class Stream {
public:
    virtual ~Stream (void) {}

    virtual void send (const uint8_t* data, const size_t size, const Waiting& waiting) = 0;
    //  Waits for at least one octet and returns the number of the octets; 0 - the server has sent everything
    virtual size_t receive (uint8_t* buffer, const size_t size, const Waiting& waiting) = 0;
};


}   //  end namespace Net

}   //  end namespace UapkiNS


#endif
