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

#include "http-client.h"
#include "tcp-socket.h"
#include "http-url.h"
#include <algorithm>
#include <exception>
#include <map>
#include <stdlib.h>


using namespace std;


namespace UapkiNS {

namespace Net {


static const int CONNECT_TIMEOUT_MS = 10000;    //  the name, TCP, the tunnel of a proxy and TLS together
static const int ANSWER_TIMEOUT_MS = 15000;     //  the status and the headers after the request is sent; the body has the time of the whole request
static const int MAX_REDIRECTS = 5;
static const uint16_t PROXY_PORT = 1080;        //  of a proxy without a port in its address, the same as libcurl has
//  The biggest CRLs are tens of megabytes; a server cannot fill the memory
static const size_t MAX_BODY_SIZE = 256 * 1024 * 1024;
static const size_t MAX_HEADERS_SIZE = 64 * 1024;
static const size_t MAX_CHUNK_LINE_SIZE = 1024;
static const size_t BUFFER_SIZE = 16 * 1024;


static string trim (
        const string& s
)
{
    const size_t first = s.find_first_not_of(" \t");
    return (first == string::npos) ? string() : s.substr(first, s.find_last_not_of(" \t") + 1 - first);
}   //  trim

//  A number of octets: decimal or hexadecimal, not greater than the largest body
static size_t parse_size (
        const string& s,
        const int base
)
{
    const string digits = string("0123456789abcdef").substr(0, base);
    if (s.empty()) throw Failure(Error::HTTP_FORMAT);

    uint64_t rv = 0;
    for (const char it : toLower(s)) {
        const size_t digit = digits.find(it);
        if (digit == string::npos) throw Failure(Error::HTTP_FORMAT);
        rv = rv * base + digit;
        if (rv > MAX_BODY_SIZE) throw Failure(Error::TOO_LARGE);
    }
    return (size_t)rv;
}   //  parse_size


//  The octets of the connection by lines and by parts
class AnswerReader {
    Stream&         m_Stream;
    Waiting         m_Waiting;
    Bytes           m_Buffer;
    size_t          m_Offset;
    size_t          m_Size;

    //  false at the end of the connection
    bool fill (void) {
        if (m_Offset == m_Size) {
            m_Offset = 0;
            m_Size = m_Stream.receive(m_Buffer.data(), m_Buffer.size(), m_Waiting);
        }
        return (m_Size > 0);
    }

public:
    AnswerReader (Stream& stream, const Waiting& waiting)
        : m_Stream(stream), m_Waiting(waiting), m_Buffer(BUFFER_SIZE), m_Offset(0), m_Size(0)
    {}

    void setWaiting (const Waiting& waiting) { m_Waiting = waiting; }
    bool isEmpty (void) const { return (m_Offset == m_Size); }
    size_t read (uint8_t* data, const size_t size) {
        if (!fill()) return 0;
        const size_t rv = min(size, m_Size - m_Offset);
        copy_n(m_Buffer.begin() + m_Offset, rv, data);
        m_Offset += rv;
        return rv;
    }
    //  Without the end of the line: CRLF or LF (RFC 9112, 2.2). sizeLeft - how much may be read, one for several lines
    string readLine (size_t& sizeLeft) {
        string rv;
        for (;;) {
            if (!fill()) throw Failure(Error::CUT);
            if (sizeLeft-- == 0) throw Failure(Error::TOO_LARGE);
            const char c = (char)m_Buffer[m_Offset++];
            if (c == '\n') break;
            rv += c;
        }
        if (!rv.empty() && (rv.back() == '\r')) rv.pop_back();
        return rv;
    }
};


struct AnswerHead {
    int     status;
    HttpFields
            fields;

    bool has (const char* name) const { return (fields.count(name) > 0); }
    string field (const char* name) const { return has(name) ? fields.at(name) : string(); }
};

static AnswerHead read_head (
        AnswerReader& reader
)
{
    AnswerHead rv;
    size_t size_left = MAX_HEADERS_SIZE;

    //  HTTP/1.1 200 OK (RFC 9112, 4)
    const string status_line = reader.readLine(size_left);
    if ((status_line.size() < 12) || (status_line.compare(0, 7, "HTTP/1.") != 0) || (status_line[8] != ' ')) {
        throw Failure(Error::HTTP_FORMAT);
    }
    //  status-code = 3DIGIT: a space or the end of the line is after it
    if ((status_line.size() > 12) && (status_line[12] != ' ')) {
        throw Failure(Error::HTTP_FORMAT);
    }
    rv.status = (int)parse_size(status_line.substr(9, 3), 10);

    string name;
    for (;;) {
        const string line = reader.readLine(size_left);
        if (line.empty()) break;

        if ((line[0] == ' ') || (line[0] == '\t')) {
            //  RFC 9112, 5.2: the value goes on in the next line
            if (name.empty()) throw Failure(Error::HTTP_FORMAT);
            rv.fields[name] = trim(rv.fields[name] + " " + trim(line));
            continue;
        }
        const size_t colon = line.find(':');
        if (colon == string::npos) throw Failure(Error::HTTP_FORMAT);
        name = toLower(line.substr(0, colon));
        const string value = trim(line.substr(colon + 1));
        const bool is_repeated = rv.has(name.c_str());
        string& field = rv.fields[name];
        field = is_repeated ? field + ", " + value : value;
    }
    return rv;
}   //  read_head

//  RFC 9110, 15.2: any number of answers 1xx may be before the answer itself
static AnswerHead read_final_head (
        AnswerReader& reader
)
{
    for (;;) {
        const AnswerHead rv = read_head(reader);
        if (rv.status >= 200) return rv;
    }
}   //  read_final_head


//  Collects the body. The memory grows twice at a time: the size a server only tells of is not taken at once
class BodyWriter {
    ByteArray*      m_Ba;
    size_t          m_Size;
    const size_t    m_Limit;

public:
    BodyWriter (ByteArray* baBody, const size_t limit) : m_Ba(baBody), m_Size(0), m_Limit(limit) {}

    //  0 - the end of the connection
    size_t readPart (AnswerReader& reader, const size_t size) {
        if (m_Size == ba_get_len(m_Ba)) {
            if (m_Size == m_Limit) throw Failure(Error::TOO_LARGE);
            const size_t grown = min(max(2 * m_Size, BUFFER_SIZE), m_Limit);
            if (ba_change_len(m_Ba, grown) != RET_OK) throw Failure(Error::INTERNAL);
        }
        const size_t rv = reader.read(ba_get_buf(m_Ba) + m_Size, min(ba_get_len(m_Ba) - m_Size, size));
        m_Size += rv;
        return rv;
    }
    void readExactly (AnswerReader& reader, const size_t size) {
        size_t left = size;
        while (left > 0) {
            const size_t received = readPart(reader, left);
            if (received == 0) throw Failure(Error::CUT);
            left -= received;
        }
    }
    void readToEnd (AnswerReader& reader) {
        while (readPart(reader, m_Limit) > 0) {}
    }
    void finish (void) {
        if (ba_change_len(m_Ba, m_Size) != RET_OK) throw Failure(Error::INTERNAL);
    }
};

//  RFC 9112, 7.1
static void read_chunks (
        AnswerReader& reader,
        BodyWriter& writer
)
{
    for (;;) {
        size_t size_left = MAX_CHUNK_LINE_SIZE;
        const string line = reader.readLine(size_left);
        const size_t size = parse_size(trim(line.substr(0, line.find(';'))), 16);
        if (size == 0) break;

        writer.readExactly(reader, size);
        if (!reader.readLine(size_left).empty()) throw Failure(Error::HTTP_FORMAT);
    }

    //  The fields after the body are not needed
    size_t size_left = MAX_HEADERS_SIZE;
    while (!reader.readLine(size_left).empty()) {}
}   //  read_chunks

//  RFC 9112, 6.3: how the end of the body is known
static void read_body (
        AnswerReader& reader,
        const AnswerHead& head,
        const size_t maxSize,
        ByteArray* baBody
)
{
    if ((head.status == 204) || (head.status == 304)) return;

    if (head.has("transfer-encoding")) {
        if (toLower(head.field("transfer-encoding")) != "chunked") throw Failure(Error::HTTP_FORMAT);
        BodyWriter writer(baBody, maxSize);
        read_chunks(reader, writer);
        writer.finish();
    }
    else if (head.has("content-length")) {
        const size_t size = parse_size(head.field("content-length"), 10);
        if (size > maxSize) throw Failure(Error::TOO_LARGE);
        BodyWriter writer(baBody, size);
        writer.readExactly(reader, size);
    }
    else {
        BodyWriter writer(baBody, maxSize);
        writer.readToEnd(reader);
        writer.finish();
    }
}   //  read_body


static bool is_redirect (
        const AnswerHead& head
)
{
    switch (head.status) {
    case 301:
    case 302:
    case 303:
    case 307:
    case 308:
        return !head.field("location").empty();
    default:
        return false;
    }
}   //  is_redirect

//  A line of the header, empty without credentials (RFC 7617, 2)
static string basic_authorization (
        const char* name,
        const string& userAndPassword
)
{
    if (userAndPassword.empty()) return string();

    SmartBA sba_text;
    char* base64 = nullptr;
    if (!sba_text.set(ba_alloc_from_str(userAndPassword.c_str())) || (ba_to_base64_with_alloc(sba_text.get(), &base64) != RET_OK)) {
        throw Failure(Error::INTERNAL);
    }
    const string rv = string(name) + ": Basic " + base64 + "\r\n";
    free(base64);
    return rv;
}   //  basic_authorization

static void send_text (
        Stream& stream,
        const string& text,
        const Waiting& waiting
)
{
    stream.send((const uint8_t*)text.data(), text.size(), waiting);
}   //  send_text

//  The tunnel to a server of https (RFC 9110, 9.3.6)
static void open_tunnel (
        TcpSocket& socket,
        const HttpRequest& request,
        const Url& url,
        const Waiting& waiting
)
{
    const string server = url.hostAndPort();
    send_text(socket, "CONNECT " + server + " HTTP/1.1\r\nHost: " + server + "\r\n"
        + basic_authorization("Proxy-Authorization", request.proxyCredentials) + "\r\n", waiting);

    AnswerReader reader(socket, waiting);
    const int status = read_final_head(reader).status;
    //  In TLS the client is the first to speak: there is nothing after the answer of the proxy
    if ((status >= 300) || !reader.isEmpty()) throw Failure(Error::PROXY);
}   //  open_tunnel

//  Sends the request over an open connection; the body of a redirect is not read. untilHeaders - the time of everything
//  before the body, waiting - of the whole request
static AnswerHead talk (
        Stream& stream,
        const HttpRequest& request,
        const string& requestHead,
        const Waiting& untilHeaders,
        const Waiting& waiting,
        ByteArray* baBody
)
{
    send_text(stream, requestHead + string(request.body.begin(), request.body.end()), untilHeaders);

    AnswerReader reader(stream, untilHeaders.notLonger(ANSWER_TIMEOUT_MS));
    const AnswerHead rv = read_final_head(reader);
    if (!is_redirect(rv)) {
        reader.setWaiting(waiting);
        read_body(reader, rv, min(request.maxBodySize, MAX_BODY_SIZE), baBody);
    }
    return rv;
}   //  talk

static AnswerHead ask (
        const HttpRequest& request,
        const Url& url,
        const bool isAuthorized,
        const ServerCheck& checkServer,
        const Waiting& untilHeaders,
        const Waiting& waiting,
        ByteArray* baBody
)
{
    const bool is_by_proxy = !request.proxyUrl.empty();
    const Url nearest = is_by_proxy ? Url(request.proxyUrl, PROXY_PORT) : url;
    if (is_by_proxy && nearest.isHttps) throw Failure(Error::PROXY);

    //  RFC 9112, 3.2.1, 3.2.2: only a proxy that sends the request itself needs the full address
    const bool is_sent_by_proxy = is_by_proxy && !url.isHttps;
    string head = string(request.isPost ? "POST " : "GET ") + (is_sent_by_proxy ? url.origin() : string()) + url.target + " HTTP/1.1\r\n";
    head += "Host: " + url.authority() + "\r\nAccept: */*\r\n";
    for (const auto& it : request.headers) {
        head += it + "\r\n";
    }
    if (isAuthorized) {
        head += basic_authorization("Authorization", request.credentials);
        head += request.authorization.empty() ? string() : request.authorization + "\r\n";
    }
    if (is_sent_by_proxy) {
        head += basic_authorization("Proxy-Authorization", request.proxyCredentials);
    }
    if (request.isPost) {
        head += "Content-Length: " + to_string(request.body.size()) + "\r\n";
    }
    //  RFC 9112, 9.3: a connection serves one request
    head += "Connection: close\r\n\r\n";

    const Waiting connecting = untilHeaders.notLonger(CONNECT_TIMEOUT_MS);
    TcpSocket socket = connectTo(nearest.host, nearest.port, connecting);
    if (!url.isHttps) return talk(socket, request, head, untilHeaders, waiting, baBody);

    if (is_by_proxy) {
        open_tunnel(socket, request, url, connecting);
    }
    TlsClient tls(socket);
    tls.handshake(url.host, !url.isAddress, checkServer, connecting);
    return talk(tls, request, head, untilHeaders, waiting, baBody);
}   //  ask

static void request_with_redirects (
        const HttpRequest& request,
        const ServerCheck& checkServer,
        int& status,
        ByteArray* baBody,
        HttpFields* answerFields
)
{
    const Waiting waiting(request.timeoutMs, request.stop);
    //  A server that does not answer is waited for as long as the request allows; one that sends the body - as long as the whole request
    const Waiting until_headers = (request.headersTimeoutMs > 0) ? waiting.notLonger(request.headersTimeoutMs) : waiting;
    const Url first_url(request.url);
    Url url = first_url;
    for (int i = 0; i <= MAX_REDIRECTS; i++) {
        const bool is_authorized = (url.origin() == first_url.origin());
        const AnswerHead head = ask(request, url, is_authorized, checkServer, until_headers, waiting, baBody);
        status = head.status;
        if (!is_redirect(head)) {
            if (answerFields) *answerFields = head.fields;
            return;
        }
        url = url.resolve(head.field("location"));
    }
    throw Failure(Error::REDIRECTS);
}   //  request_with_redirects


Error requestHttp (
        const HttpRequest& request,
        const ServerCheck& checkServer,
        int& status,
        ByteArray* baBody,
        HttpFields* answerFields
)
{
    Error rv = Error::OK;
    try {
        request_with_redirects(request, checkServer, status, baBody, answerFields);
    }
    catch (const Failure& failure) {
        rv = failure.error;
    }
    catch (const exception&) {
        rv = Error::INTERNAL;   //  no memory or no more threads
    }
    if (rv != Error::OK) {
        //  A part of an answer is not an answer
        (void)ba_change_len(baBody, 0);
    }
    return rv;
}   //  requestHttp


}   //  end namespace Net

}   //  end namespace UapkiNS
