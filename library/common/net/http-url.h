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

#ifndef UAPKI_NET_HTTP_URL_H
#define UAPKI_NET_HTTP_URL_H


#include "net-common.h"


namespace UapkiNS {

namespace Net {


struct Url {
    bool        isHttps;
    std::string host;       //  an IPv6 address - without the brackets
    bool        isAddress;  //  the host is an address in digits, not a name
    uint16_t    port;
    uint16_t    defaultPort;
    std::string target;     //  the path with the query, not empty

    //  An address without a scheme is http. httpPort - the port of http if the address has none
    explicit Url (const std::string& address, const uint16_t httpPort = 80);

    //  host:port; the default port is left out
    std::string authority (void) const;
    std::string hostAndPort (void) const;
    //  Without the path: https://host:port
    std::string origin (void) const;
    //  The address of the header Location: a full or a relative one
    Url resolve (const std::string& reference) const;
};


}   //  end namespace Net

}   //  end namespace UapkiNS


#endif
