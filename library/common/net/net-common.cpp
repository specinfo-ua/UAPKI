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

#include "net-common.h"
#include <algorithm>


using namespace std;


namespace UapkiNS {

namespace Net {


//  The longest time a stopped request goes on waiting
static const int WAIT_PART_MS = 20;


const char* errorToStr (
        const Error error
)
{
    switch (error) {
    case Error::OK:                 return "OK";
    case Error::STOPPED:            return "the request is stopped";
    case Error::TIMEOUT:            return "the server does not answer in time";
    case Error::URL:                return "the address is wrong or is not supported (http:// and https:// are)";
    case Error::RESOLVE:            return "the name of the server is not resolved";
    case Error::CONNECT:            return "no connection to the server";
    case Error::CONNECTION_LOST:    return "the connection is lost";
    case Error::CUT:                return "the connection is closed before the end of the answer";
    case Error::PROXY:              return "the proxy is not an HTTP one or refuses to connect to the server";
    case Error::TLS_VERSION:        return "the server supports neither TLS 1.3 nor TLS 1.2";
    case Error::TLS_ALERT:          return "the server refuses the TLS connection (the client has TLS 1.3 and TLS 1.2 with secp256r1, AES-128-GCM and SHA-256)";
    case Error::TLS_PROTOCOL:       return "the server breaks the rules of TLS";
    case Error::TLS_SERVER:         return "the certificate or the signature of the server is not accepted";
    case Error::HTTP_FORMAT:        return "the answer is not HTTP/1.1 or has an unsupported transfer coding";
    case Error::TOO_LARGE:          return "the answer is too large";
    case Error::REDIRECTS:          return "too many redirects";
    case Error::INTERNAL:           return "an error of the library";
    }
    return "";
}

string toLower (
        const string& s
)
{
    string rv = s;
    for (auto& it : rv) {
        if ((it >= 'A') && (it <= 'Z')) {
            it = (char)(it + ('a' - 'A'));
        }
    }
    return rv;
}   //  toLower


Waiting::Waiting (const int timeoutMs, const atomic<bool>* stop)
    : m_Deadline(chrono::steady_clock::now() + chrono::milliseconds(timeoutMs))
    , m_Stop(stop)
{
}

Waiting Waiting::notLonger (const int timeoutMs) const
{
    Waiting rv(timeoutMs, m_Stop);
    rv.m_Deadline = min(rv.m_Deadline, m_Deadline);
    return rv;
}

int Waiting::partMs (void) const
{
    if (m_Stop && m_Stop->load()) throw Failure(Error::STOPPED);

    const auto now = chrono::steady_clock::now();
    if (now >= m_Deadline) throw Failure(Error::TIMEOUT);

    const auto left = chrono::duration_cast<chrono::milliseconds>(m_Deadline - now).count() + 1;
    return (int)min<long long>(left, WAIT_PART_MS);
}


}   //  end namespace Net

}   //  end namespace UapkiNS
