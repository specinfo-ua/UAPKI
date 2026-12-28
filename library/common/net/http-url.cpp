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

#include "http-url.h"
#include <algorithm>


using namespace std;


namespace UapkiNS {

namespace Net {


static const char* DIGITS = "0123456789";
static const char* LETTERS = "abcdefghijklmnopqrstuvwxyz";


static uint16_t parse_port (
        const string& s
)
{
    if ((s.size() > 5) || (s.find_first_not_of(DIGITS) != string::npos)) throw Failure(Error::URL);

    const int rv = stoi(s);
    if ((rv == 0) || (rv > 0xFFFF)) throw Failure(Error::URL);
    return (uint16_t)rv;
}   //  parse_port

//  Spaces, control and not ASCII characters are written as %XX: they must not get into a request as they are
static string encode_target (
        const string& s
)
{
    static const char* HEX = "0123456789ABCDEF";
    string rv;
    for (const char it : s) {
        const uint8_t c = (uint8_t)it;
        if ((c > 0x20) && (c < 0x7F)) {
            rv += it;
        }
        else {
            rv += { '%', HEX[c >> 4], HEX[c & 0x0F] };
        }
    }
    return rv;
}   //  encode_target


Url::Url (const string& address, const uint16_t httpPort)
    : isHttps(false)
{
    string rest = address.substr(0, address.find('#'));
    const size_t scheme_end = rest.find("://");
    if (scheme_end != string::npos) {
        const string scheme = toLower(rest.substr(0, scheme_end));
        if ((scheme != "http") && (scheme != "https")) throw Failure(Error::URL);
        isHttps = (scheme == "https");
        rest.erase(0, scheme_end + 3);
    }
    defaultPort = isHttps ? 443 : httpPort;
    port = defaultPort;

    const size_t authority_end = min(rest.find_first_of("/?"), rest.size());
    target = encode_target(rest.substr(authority_end));
    if (target.empty() || (target[0] == '?')) {
        target.insert(0, "/");
    }

    //  An address with a password is not supported: '@' is not a character of a host
    string host_and_port = toLower(rest.substr(0, authority_end));
    const bool is_ipv6 = (host_and_port[0] == '[');
    const size_t host_end = is_ipv6 ? host_and_port.find(']') : min(host_and_port.find(':'), host_and_port.size());
    if (host_end == string::npos) throw Failure(Error::URL);

    host = is_ipv6 ? host_and_port.substr(1, host_end - 1) : host_and_port.substr(0, host_end);
    const string allowed = is_ipv6 ? string(DIGITS) + "abcdef:." : string(DIGITS) + LETTERS + "-._";
    if (host.empty() || (host.find_first_not_of(allowed) != string::npos)) throw Failure(Error::URL);
    isAddress = is_ipv6 || (host.find_first_not_of(string(DIGITS) + ".") == string::npos);

    const string port_part = host_and_port.substr(is_ipv6 ? host_end + 1 : host_end);
    if (!port_part.empty() && (port_part[0] != ':')) throw Failure(Error::URL);
    if (port_part.size() > 1) {
        port = parse_port(port_part.substr(1));
    }
}

string Url::hostAndPort (void) const
{
    const bool is_ipv6 = (host.find(':') != string::npos);
    return (is_ipv6 ? "[" + host + "]" : host) + ":" + to_string(port);
}

string Url::authority (void) const
{
    const string rv = hostAndPort();
    return (port == defaultPort) ? rv.substr(0, rv.rfind(':')) : rv;
}

string Url::origin (void) const
{
    return (isHttps ? "https://" : "http://") + authority();
}

//  RFC 3986, 5.2.4: the segments "." and ".." are removed from the path; the query stays as it is
static Url without_dot_segments (
        Url url
)
{
    const size_t path_end = min(url.target.find('?'), url.target.size());
    string path;
    for (size_t pos = 0; pos < path_end; ) {
        const size_t segment_end = min(url.target.find('/', pos + 1), path_end);
        const string segment = url.target.substr(pos, segment_end - pos);
        const bool is_dot = (segment == "/."), is_up = (segment == "/..");
        if (is_up) {
            path.erase(min(path.rfind('/'), path.size()));
        }
        else if (!is_dot) {
            path += segment;
        }
        //  At the end of the path such a segment leaves "/"
        if ((is_dot || is_up) && (segment_end == path_end)) {
            path += "/";
        }
        pos = segment_end;
    }
    url.target = path + url.target.substr(path_end);
    return url;
}   //  without_dot_segments

Url Url::resolve (const string& reference) const
{
    //  RFC 9112, 2.2: a value with a CR inside is not valid
    if (reference.find('\r') != string::npos) throw Failure(Error::URL);

    //  RFC 3986, 5.2.2
    const size_t scheme_end = reference.find(':');
    if (scheme_end < reference.find_first_of("/?#")) {
        if (reference.compare(scheme_end, 3, "://") != 0) throw Failure(Error::URL);
        return without_dot_segments(Url(reference));
    }

    const string path = target.substr(0, target.find('?'));
    if (reference.compare(0, 2, "//") == 0) return without_dot_segments(Url((isHttps ? "https:" : "http:") + reference));
    if (reference[0] == '/') return without_dot_segments(Url(origin() + reference));
    if (reference[0] == '?') return Url(origin() + path + reference);
    //  Only a fragment: the same address
    if (reference.empty() || (reference[0] == '#')) return *this;
    return without_dot_segments(Url(origin() + path.substr(0, path.rfind('/') + 1) + reference));
}


}   //  end namespace Net

}   //  end namespace UapkiNS
