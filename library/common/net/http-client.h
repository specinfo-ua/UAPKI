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

#ifndef UAPKI_NET_HTTP_CLIENT_H
#define UAPKI_NET_HTTP_CLIENT_H


#include "byte-array.h"
#include "tls-client.h"
#include <map>


namespace UapkiNS {

namespace Net {


struct HttpRequest {
    std::string url;
    std::string proxyUrl;           //  http://; empty - without a proxy
    std::string proxyCredentials;   //  user:password
    std::vector<std::string>
                headers;            //  lines "Name: value"
    //  Only for the server of url, not for another one it redirects to
    std::string credentials;        //  user:password
    std::string authorization;      //  a whole line "Authorization: ..."
    bool        isPost;
    Bytes       body;
    int         timeoutMs;          //  of the whole request with its redirects
    int         headersTimeoutMs;   //  of everything before the body of the answer, with the redirects; 0 - only the limits of the client
    size_t      maxBodySize;        //  of the answer; the client itself takes up to 256 MB
    const std::atomic<bool>*
                stop;               //  another thread may stop the request; nullptr - nobody does

    HttpRequest (void) : isPost(false), timeoutMs(0), headersTimeoutMs(0), maxBodySize(SIZE_MAX), stop(nullptr) {}
};

//  The header fields of an answer; the names are in lower case
typedef std::map<std::string, std::string> HttpFields;

//  One request (HTTP/1.1, RFC 9112) to a server of http or https, with redirects. The answer with any status is OK;
//  answerFields - the header fields of the answer the status is of
Error requestHttp (
    const HttpRequest& request,
    const ServerCheck& checkServer,
    int& status,
    ByteArray* baBody,
    HttpFields* answerFields = nullptr
);

}   //  end namespace Net

}   //  end namespace UapkiNS


#endif
