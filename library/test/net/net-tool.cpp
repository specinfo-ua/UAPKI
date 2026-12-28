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

//  Requests of the HTTP client for test-net.py. The first line of the output is the result as JSON
//
//      net-tool get|post <url> [proxy] [credentials] [milliseconds] [milliseconds before the body]
//                                                                      requestHttp(): the reason of a failure, the status, the header fields
//      net-tool helper-get|helper-post|helper-secret <url>             HttpHelper: the code the library gets
//      net-tool helper-get-if <url> <ETag> <Last-Modified> <size> <milliseconds without an answer>
//                                                                      HttpHelper::getIfModified()
//      net-tool search <url>...                                        HttpHelper::postToAll(): accepts an answer "OK..."
//      net-tool threads <threads> <requests> <url>...                  many requests at once

#include "drbg.h"
#include "hash.h"
#include "http-client.h"
#include "http-helper.h"
#include "tcp-socket.h"
#include "uapki-ns.h"
#include "uapkic.h"
#include <atomic>
#include <chrono>
#include <iostream>
#include <stdlib.h>
#include <string.h>
#include <thread>


using namespace std;
using namespace UapkiNS;


static const string REQUEST = "the request";

static long elapsed_ms (
        const chrono::steady_clock::time_point& start
)
{
    return (long)chrono::duration_cast<chrono::milliseconds>(chrono::steady_clock::now() - start).count();
}

static string digest_of (
        const ByteArray* ba
)
{
    SmartBA sba_hash;
    char* hex = nullptr;
    if ((::hash(HASH_ALG_SHA256, ba, &sba_hash) != RET_OK) || (ba_to_hex_with_alloc(sba_hash.get(), &hex) != RET_OK)) return string();
    const string rv = hex;
    free(hex);
    return rv;
}

static void print_body (
        const ByteArray* ba
)
{
    cout << ", \"size\": " << ba_get_len(ba) << ", \"sha256\": \"" << digest_of(ba) << "\"";
}

//  A string of JSON: a header field may have any octets
static string quoted (
        const string& text
)
{
    static const char* HEX = "0123456789abcdef";
    string rv = "\"";
    for (const char it : text) {
        const uint8_t c = (uint8_t)it;
        if ((c < 0x20) || (c >= 0x7F) || (c == '"') || (c == '\\')) {
            rv += string("\\u00") + HEX[c >> 4] + HEX[c & 0x0F];
        }
        else {
            rv += it;
        }
    }
    return rv + "\"";
}

static int request (
        const vector<string>& args
)
{
    Net::HttpRequest request;
    request.url = args[1];
    request.isPost = (args[0] == "post");
    request.headers = { "User-Agent: test", "Content-Type:text/plain" };
    request.timeoutMs = 60000;
    if (request.isPost) request.body.assign(REQUEST.begin(), REQUEST.end());
    if (args.size() > 2) request.proxyUrl = args[2];
    if (args.size() > 3) request.proxyCredentials = args[3];
    if (args.size() > 4) request.timeoutMs = atoi(args[4].c_str());
    if (args.size() > 5) request.headersTimeoutMs = atoi(args[5].c_str());

    int status = 0, count_servers = 0;
    SmartBA sba_body;
    Net::HttpFields fields;
    sba_body.set(ba_alloc());
    const auto start = chrono::steady_clock::now();
    const Net::Error error = Net::requestHttp(request, [&count_servers](const Net::ServerProof&) { count_servers++; return true; }, status, sba_body.get(), &fields);
    cout << "{\"error\": " << (int)error << ", \"text\": \"" << Net::errorToStr(error) << "\", \"status\": " << status
        << ", \"tls\": " << count_servers << ", \"ms\": " << elapsed_ms(start);
    print_body(sba_body.get());
    cout << ", \"fields\": {";
    for (auto it = fields.begin(); it != fields.end(); ++it) {
        cout << ((it == fields.begin()) ? "" : ", ") << quoted(it->first) << ": " << quoted(it->second);
    }
    cout << "}}" << endl;
    return 0;
}

static int helper_get_if (
        const vector<string>& args
)
{
    HttpHelper::Validators validators;
    validators.etag = args[2];
    validators.lastModified = args[3];
    SmartBA sba_response;
    bool is_notmodified = false;
    const auto start = chrono::steady_clock::now();
    const int ret = HttpHelper::getIfModified(
        HttpHelper::Params(), args[1], (size_t)atol(args[4].c_str()), atoi(args[5].c_str()), validators, is_notmodified, &sba_response
    );
    cout << "{\"ret\": " << ret << ", \"notModified\": " << is_notmodified << ", \"etag\": " << quoted(validators.etag)
        << ", \"lastModified\": " << quoted(validators.lastModified) << ", \"ms\": " << elapsed_ms(start);
    if (sba_response.get()) print_body(sba_response.get());
    cout << "}" << endl;
    return 0;
}

static int helper (
        const vector<string>& args
)
{
    SmartBA sba_request, sba_response;
    sba_request.set(ba_alloc_from_str(REQUEST.c_str()));
    int ret = 0;
    if (args[0] == "helper-get") ret = HttpHelper::get(args[1], &sba_response);
    if (args[0] == "helper-post") ret = HttpHelper::post(args[1], HttpHelper::CONTENT_TYPE_OCSP_REQUEST, sba_request.get(), &sba_response);
    if (args[0] == "helper-secret") {
        ret = HttpHelper::post(args[1], HttpHelper::CONTENT_TYPE_APP_JSON, "user:password", "X-Token: secret", REQUEST, &sba_response);
    }
    cout << "{\"ret\": " << ret;
    if (sba_response.get()) print_body(sba_response.get());
    cout << "}" << endl;
    return 0;
}

static int search (
        const vector<string>& args
)
{
    const vector<string> urls(args.begin() + 1, args.end());
    HttpHelper::Params params;
    SmartBA sba_request;
    sba_request.set(ba_alloc_from_str(REQUEST.c_str()));
    int accepted = -1, count_answers = 0;
    const auto start = chrono::steady_clock::now();
    const thread::id caller = this_thread::get_id();
    bool is_caller = true;
    const int ret = HttpHelper::postToAll(params, urls, HttpHelper::CONTENT_TYPE_CMP_REQUEST, sba_request.get(), [&](const size_t index, const ByteArray* baAnswer) {
        is_caller = is_caller && (this_thread::get_id() == caller);
        count_answers++;
        if ((ba_get_len(baAnswer) < 2) || (memcmp(ba_get_buf_const(baAnswer), "OK", 2) != 0)) return false;
        accepted = (int)index;
        return true;
    });
    cout << "{\"ret\": " << ret << ", \"accepted\": " << accepted << ", \"answers\": " << count_answers
        << ", \"caller\": " << is_caller << ", \"ms\": " << elapsed_ms(start) << "}" << endl;
    return 0;
}

static int threads (
        const vector<string>& args
)
{
    const int count_threads = atoi(args[1].c_str()), count_requests = atoi(args[2].c_str());
    const vector<string> urls(args.begin() + 3, args.end());
    atomic<int> count_ok(0);
    vector<thread> workers;
    const auto start = chrono::steady_clock::now();
    for (int i = 0; i < count_threads; i++) {
        workers.push_back(thread([&, i]() {
            for (int j = 0; j < count_requests; j++) {
                SmartBA sba_response;
                if (HttpHelper::get(urls[(i + j) % urls.size()], &sba_response) == RET_OK) count_ok++;
            }
        }));
    }
    for (auto& it : workers) {
        it.join();
    }
    cout << "{\"ok\": " << count_ok << ", \"ms\": " << elapsed_ms(start) << "}" << endl;
    return 0;
}

int main (int argc, char* argv[])
{
    const vector<string> args(argv + 1, argv + argc);
    if ((args.size() < 2) || (uapkic_init(nullptr, nullptr) != RET_OK) || (HttpHelper::init() != RET_OK)) return 2;

    int ret = 2;
    if ((args[0] == "get") || (args[0] == "post")) ret = request(args);
    else if ((args[0] == "helper-get-if") && (args.size() > 5)) ret = helper_get_if(args);
    else if (args[0].compare(0, 7, "helper-") == 0) ret = helper(args);
    else if (args[0] == "search") ret = search(args);
    else if ((args[0] == "threads") && (args.size() > 3)) ret = threads(args);

    //  As at the end of the work of the library: a resolver may still work
    HttpHelper::deinit();
    uapkic_deinit();
    return ret;
}
