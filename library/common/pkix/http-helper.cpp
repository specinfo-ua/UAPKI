/*
 * Copyright (c) 2021, The UAPKI Project Authors.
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

#include "ba-utils.h"
#include "http-helper.h"
#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#else
#include "http-client.h"
#include "tcp-socket.h"
#endif
#include "uapkic.h"
#include "uapki-errors.h"
#include "uapki-ns.h"
#include <ctype.h>
#include <string.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <queue>
#include <system_error>
#include <thread>
#ifdef __ANDROID__
#include <jni.h>
#include "uapki-export.h"
#endif


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;
using namespace UapkiNS;


const char* HttpHelper::CONTENT_TYPE_APP_JSON       = "Content-Type:application/json";
const char* HttpHelper::CONTENT_TYPE_CMP_REQUEST    = "Content-Type:application/cmp-request";
const char* HttpHelper::CONTENT_TYPE_OCSP_REQUEST   = "Content-Type:application/ocsp-request";
const char* HttpHelper::CONTENT_TYPE_TSP_REQUEST    = "Content-Type:application/timestamp-query";


struct HTTP_HELPER {
    mutex   mtxGlobal;
    size_t  countGlobalRefs;
    HttpHelper::Params
            defaultParams;
    mutex   mtx;
    map<string, mutex>
            mtxByUrl;

    HTTP_HELPER (void)
        : countGlobalRefs(0)
    {}
};  //  end struct HTTP_HELPER

static HTTP_HELPER http_helper;


#ifndef __EMSCRIPTEN__
//  A request cannot be interrupted by the caller, so its time is always limited
static const int HTTP_TIMEOUT_MS = 60000;
static const int HTTP_SEARCH_TIMEOUT_MS = 10000;    //  a request to several servers: the slow ones are not waited for
static const size_t HTTP_MAX_THREADS = HttpHelper::MAX_SERVERS_AT_ONCE;
//  The answers of OCSP, TSP and CMP servers take kilobytes; only a file (a CRL) may be as large as the client allows
static const size_t HTTP_MAX_POST_ANSWER_SIZE = 1024 * 1024;

//  The certificates of the servers are not checked. RFC 9846, C.5 allows it only to an application with a reason, which
//  is here: everything the library asks for (CRL, OCSP, TSP, CMP, trusted lists) is signed and checked by itself, the
//  same is asked over http://, and https:// is needed only because some CAs give their files no other way. Nothing
//  secret may be sent to such a server
static bool accept_any_server (
        const Net::ServerProof& proof
)
{
    (void)proof;
    return true;
}   //  accept_any_server

static Net::HttpRequest make_request (
        const HttpHelper::Params& params,
        const string& uri
)
{
    Net::HttpRequest rv;
    rv.url = uri;
    rv.proxyUrl = params.proxyUrl;
    rv.proxyCredentials = params.proxyCredentials;
    rv.headers.push_back("User-Agent: UAPKI/" UAPKI_VERSION_STRING);
    rv.timeoutMs = HTTP_TIMEOUT_MS;
    return rv;
}   //  make_request

static Net::HttpRequest make_post_request (
        const HttpHelper::Params& params,
        const string& uri,
        const char* contentType,
        const uint8_t* body,
        const size_t bodySize
)
{
    Net::HttpRequest rv = make_request(params, uri);
    rv.headers.push_back(contentType);
    rv.isPost = true;
    rv.body.assign(body, body + bodySize);
    rv.maxBodySize = HTTP_MAX_POST_ANSWER_SIZE;
    return rv;
}   //  make_post_request

static int perform_request (
        const Net::HttpRequest& request,
        ByteArray** baResponse
)
{
    *baResponse = ba_alloc();
    if (!*baResponse) return RET_UAPKI_GENERAL_ERROR;

    int status = 0;
    const Net::Error error = Net::requestHttp(request, accept_any_server, status, *baResponse);
    DEBUG_OUTCON(printf("perform_request(url='%s'), status: %d, error: %s\n", request.url.c_str(), status, Net::errorToStr(error)));
    if (error != Net::Error::OK) return RET_UAPKI_CONNECTION_ERROR;

    return (status == 200) ? RET_OK : RET_UAPKI_HTTP_STATUS_NOT_OK;
}   //  perform_request

//  The value of a validator is kept and sent back as it is: one with a control character (a line break in a file or in a
//  request) is taken as absent
static string validator_value (
        const string& value
)
{
    for (const char it : value) {
        if (((uint8_t)it < 0x20) || (it == 0x7F)) return string();
    }
    return value;
}   //  validator_value

//  Several servers are asked at once, each one in its own thread. The end of the search, with an accepted answer or
//  without it, stops the requests that still work
struct ServerSearch {
    atomic<bool>        isStopped;
    vector<Net::HttpRequest>
                        requests;
    vector<int>         results;
    VectorBA            responses;

    explicit ServerSearch (const size_t count)
        : isStopped(false), results(count), responses(count), m_NextRequest(0)
    {}
    ~ServerSearch (void) {
        isStopped = true;
        for (auto& it : m_Threads) {
            it.join();
        }
    }

    bool start (void);
    //  Waits for a request that has finished with any result
    size_t nextFinished (void);

private:
    mutex               m_Mutex;
    condition_variable  m_Changed;
    size_t              m_NextRequest;
    queue<size_t>       m_Finished;
    vector<thread>      m_Threads;

    void work (void);
};  //  end struct ServerSearch

bool ServerSearch::start (void)
{
    try {
        while (m_Threads.size() < min(requests.size(), HTTP_MAX_THREADS)) {
            m_Threads.push_back(thread(&ServerSearch::work, this));
        }
    }
    catch (const system_error&) {
        //  No more threads: those that have started ask all the servers
    }
    return !m_Threads.empty() || requests.empty();
}

void ServerSearch::work (void)
{
    unique_lock<mutex> lock(m_Mutex);
    while (!isStopped && (m_NextRequest < requests.size())) {
        const size_t index = m_NextRequest++;
        lock.unlock();
        results[index] = perform_request(requests[index], &responses[index]);
        lock.lock();
        m_Finished.push(index);
        m_Changed.notify_one();
    }
}

size_t ServerSearch::nextFinished (void)
{
    unique_lock<mutex> lock(m_Mutex);
    m_Changed.wait(lock, [this]() { return !m_Finished.empty(); });
    const size_t rv = m_Finished.front();
    m_Finished.pop();
    return rv;
}
#else
//  WASM build: there are no sockets in the browser sandbox, so HTTP goes
//  through the browser's fetch(). The library expects synchronous requests -
//  the gap is bridged by Asyncify (-sASYNCIFY, see library/wasm/CMakeLists.txt):
//  EM_ASYNC_JS suspends the WASM stack until the fetch promise settles.
//
//  Note: target servers (TSP/OCSP/CRL) must allow CORS, otherwise the browser
//  blocks the request and RET_UAPKI_CONNECTION_ERROR is reported.
//  Performs one HTTP request via fetch(). Returns a malloc'ed response body
//  (caller frees), *outLen = body size, *outStatus = HTTP status
//  (0 = network/CORS failure, also a request longer than 60 seconds, a body
//  greater than 256 MB or one that has no place in the memory).
//  The cookies of the page are not sent (credentials: "omit").
EM_ASYNC_JS(uint8_t*, em_fetch_request, (
        const char* url,
        const char* method,
        const char* contentType,
        const char* authorization,
        const uint8_t* body,
        int bodyLen,
        int* outLen,
        int* outStatus
), {
    HEAP32[outLen >> 2] = 0;
    HEAP32[outStatus >> 2] = 0;
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), 60000);
    try {
        const opts = { method: UTF8ToString(method), headers: {}, credentials: "omit", signal: stop.signal };
        const contentTypeStr = UTF8ToString(contentType);
        const authorizationStr = UTF8ToString(authorization);
        if (contentTypeStr) opts.headers["Content-Type"] = contentTypeStr;
        if (authorizationStr) opts.headers["Authorization"] = authorizationStr;
        if (bodyLen > 0) opts.body = HEAPU8.slice(body, body + bodyLen);
        const resp = await fetch(UTF8ToString(url), opts);
        const buf = new Uint8Array(await resp.arrayBuffer());
        if (buf.length > 256 * 1024 * 1024) return 0;
        let ptr = 0;
        if (buf.length > 0) {
            ptr = _malloc(buf.length);
            if (!ptr) return 0;
            HEAPU8.set(buf, ptr);
        }
        HEAP32[outLen >> 2] = buf.length;
        HEAP32[outStatus >> 2] = resp.status;
        return ptr;
    } catch (e) {
        return 0;
    } finally {
        clearTimeout(timer);
    }
});

//  "Content-Type:application/json" (header line) -> "application/json"
static string header_value (
        const char* headerLine
)
{
    if (!headerLine) return string();
    const char* p = strchr(headerLine, ':');
    p = (p) ? p + 1 : headerLine;
    while (*p == ' ') p++;
    return string(p);
}   //  header_value

//  Only a full address of http or https: a relative one would be a request to the server of the page itself
static bool is_http_address (
        const string& uri
)
{
    string start = uri.substr(0, 8);
    for (char& it : start) {
        it = (char)tolower((unsigned char)it);
    }
    return (start.compare(0, 7, "http://") == 0) || (start == "https://");
}   //  is_http_address

static int em_http_request (
        const string& uri,
        const char* method,
        const string& contentType,
        const string& authorization,
        const void* body,
        const size_t bodyLen,
        ByteArray** baResponse
)
{
    if (!is_http_address(uri)) return RET_UAPKI_CONNECTION_ERROR;

    int out_len = 0, out_status = 0;
    uint8_t* buf = em_fetch_request(
        uri.c_str(),
        method,
        contentType.c_str(),
        authorization.c_str(),
        (const uint8_t*)body,
        (int)bodyLen,
        &out_len,
        &out_status
    );
    if (out_status == 0) {
        free(buf);
        return RET_UAPKI_CONNECTION_ERROR;
    }

    *baResponse = (buf && (out_len > 0)) ? ba_alloc_from_uint8(buf, (size_t)out_len) : ba_alloc();
    free(buf);
    if (!*baResponse) return RET_UAPKI_GENERAL_ERROR;

    return (out_status == 200) ? RET_OK : RET_UAPKI_HTTP_STATUS_NOT_OK;
}   //  em_http_request
#endif


#ifdef __ANDROID__
//  The library asked servers through a Java class of the application before. Now it does it itself, the function stays
//  for the applications that call it
extern "C" UAPKI_EXPORT int set_jni (
        JNIEnv* env,
        const char* className,
        int sleepMs,
        void* paramPtr
)
{
    (void)env;
    (void)className;
    (void)sleepMs;
    (void)paramPtr;
    return RET_OK;
}   //  set_jni
#endif


int HttpHelper::init (void)
{
    lock_guard<mutex> lock(http_helper.mtxGlobal);

    if (http_helper.countGlobalRefs == 0) {
#ifndef __EMSCRIPTEN__
        if (!Net::startSockets()) return RET_UAPKI_GENERAL_ERROR;
#endif
    }
    http_helper.countGlobalRefs++;
    return RET_OK;
}

int HttpHelper::init (
        const bool offlineMode,
        const char* proxyUrl,
        const char* proxyCredentials
)
{
    const int ret = init();
    if (ret != RET_OK) return ret;

    lock_guard<mutex> lock(http_helper.mtxGlobal);
    Params& params = http_helper.defaultParams;
    params.offline = offlineMode;
    if (proxyUrl) {
        params.proxyUrl = string(proxyUrl);
        if (proxyCredentials && !params.proxyUrl.empty()) {
            params.proxyCredentials = string(proxyCredentials);
        }
    }
    return RET_OK;
}

void HttpHelper::deinit (void)
{
    lock_guard<mutex> lock(http_helper.mtxGlobal);

    if (http_helper.countGlobalRefs == 0) return;

    http_helper.countGlobalRefs--;
    if (http_helper.countGlobalRefs == 0) {
        http_helper.defaultParams = Params();
#ifndef __EMSCRIPTEN__
        Net::stopSockets();
#endif
    }
}

bool HttpHelper::isOfflineMode (void)
{
    return http_helper.defaultParams.offline;
}

const string& HttpHelper::getProxyUrl (void)
{
    return http_helper.defaultParams.proxyUrl;
}

int HttpHelper::get (
        const string& uri,
        ByteArray** baResponse
)
{
    return get(http_helper.defaultParams, uri, baResponse);
}

int HttpHelper::post (
        const string& uri,
        const char* contentType,
        const ByteArray* baRequest,
        ByteArray** baResponse
)
{
    return post(http_helper.defaultParams, uri, contentType, baRequest, baResponse);
}

int HttpHelper::post (
        const string& uri,
        const char* contentType,
        const char* userPwd,
        const string& authorizationBearer,
        const string& request,
        ByteArray** baResponse
)
{
    return post(http_helper.defaultParams, uri, contentType, userPwd, authorizationBearer, request, baResponse);
}

int HttpHelper::get (
        const Params& params,
        const string& uri,
        ByteArray** baResponse
)
{
    DEBUG_OUTCON(printf("HttpHelper::get(uri='%s')\n", uri.c_str()));

    if (params.offline) {
        return RET_UAPKI_OFFLINE_MODE;
    }

    int ret;

#ifndef __EMSCRIPTEN__
    ret = perform_request(make_request(params, uri), baResponse);
#else
    DEBUG_OUTCON(printf("HttpHelper::get(uri='%s'), fetch\n", uri.c_str()));
    ret = em_http_request(
        uri,
        "GET",
        string(),
        string(),
        nullptr,
        0,
        baResponse
    );
#endif

    return ret;
}

int HttpHelper::getIfModified (
        const Params& params,
        const string& uri,
        const size_t maxSize,
        const int noAnswerTimeoutMs,
        Validators& validators,
        bool& isNotModified,
        ByteArray** baResponse
)
{
    isNotModified = false;
    if (params.offline) {
        return RET_UAPKI_OFFLINE_MODE;
    }

#ifndef __EMSCRIPTEN__
    Net::HttpRequest request = make_request(params, uri);
    request.headersTimeoutMs = noAnswerTimeoutMs;
    request.maxBodySize = maxSize;
    const string s_etag = validator_value(validators.etag), s_modified = validator_value(validators.lastModified);
    if (!s_etag.empty()) {
        request.headers.push_back("If-None-Match: " + s_etag);
    }
    if (!s_modified.empty()) {
        request.headers.push_back("If-Modified-Since: " + s_modified);
    }

    *baResponse = ba_alloc();
    if (!*baResponse) return RET_UAPKI_GENERAL_ERROR;

    int status = 0;
    Net::HttpFields fields;
    if (Net::requestHttp(request, accept_any_server, status, *baResponse, &fields) != Net::Error::OK) return RET_UAPKI_CONNECTION_ERROR;

    //  RFC 9110, 15.4.5: 304 is an answer to a conditional request only
    isNotModified = (status == 304) && (!s_etag.empty() || !s_modified.empty());
    if (isNotModified) return RET_OK;
    if (status != 200) return RET_UAPKI_HTTP_STATUS_NOT_OK;

    validators.etag = validator_value(fields["etag"]);
    validators.lastModified = validator_value(fields["last-modified"]);
    return RET_OK;
#else
    //  Header fields of a script make a request to another origin a preflighted one; the cache of the browser sends them itself
    (void)noAnswerTimeoutMs;
    validators = Validators();
    const int ret = em_http_request(uri, "GET", string(), string(), nullptr, 0, baResponse);
    if (ret != RET_OK) return ret;
    return (ba_get_len(*baResponse) <= maxSize) ? RET_OK : RET_UAPKI_CONNECTION_ERROR;
#endif
}

int HttpHelper::post (
        const Params& params,
        const string& uri,
        const char* contentType,
        const ByteArray* baRequest,
        ByteArray** baResponse
)
{
    DEBUG_OUTCON(
        printf("HttpHelper::post(uri='%s', contentType='%s'), Request:\n", uri.c_str(), contentType);
        ba_print(stdout, baRequest);
    )

    if (params.offline) {
        return RET_UAPKI_OFFLINE_MODE;
    }

    int ret;

#ifndef __EMSCRIPTEN__
    ret = perform_request(
        make_post_request(params, uri, contentType, ba_get_buf_const(baRequest), ba_get_len(baRequest)),
        baResponse
    );
#else
    ret = em_http_request(
        uri,
        "POST",
        header_value(contentType),
        string(),
        ba_get_buf_const(baRequest),
        ba_get_len(baRequest),
        baResponse
    );
#endif

    return ret;
}

int HttpHelper::post (
        const Params& params,
        const string& uri,
        const char* contentType,
        const char* userPwd,
        const string& authorizationBearer,
        const string& request,
        ByteArray** baResponse
)
{
    DEBUG_OUTCON(
        printf("HttpHelper::post(uri='%s', contentType='%s', userPwd='%s', authorizationBearer='%s', request='%s')\n",
                uri.c_str(), contentType, userPwd, authorizationBearer.c_str(), request.c_str());
    )

    if (params.offline) {
        return RET_UAPKI_OFFLINE_MODE;
    }

    int ret;

#ifndef __EMSCRIPTEN__
    //  The server is not checked, so a password or a token may get to a stranger
    const bool has_secret = userPwd || !authorizationBearer.empty();
    if (has_secret && (Net::toLower(uri.substr(0, 8)) == "https://")) return RET_UAPKI_NOT_ALLOWED;

    Net::HttpRequest http_request = make_post_request(params, uri, contentType, (const uint8_t*)request.data(), request.size());
    if (userPwd) {
        http_request.credentials = userPwd;
    }
    http_request.authorization = authorizationBearer;
    ret = perform_request(http_request, baResponse);
#else
    //  basic-auth (userPwd) is not supported in the browser build
    (void)userPwd;
    ret = em_http_request(
        uri,
        "POST",
        header_value(contentType),
        header_value(authorizationBearer.c_str()),
        request.data(),
        request.length(),
        baResponse
    );
#endif

    return ret;
}

int HttpHelper::postToAll (
        const Params& params,
        const vector<string>& uris,
        const char* contentType,
        const ByteArray* baRequest,
        const function<bool(const size_t, const ByteArray*)>& accept
)
{
    if (params.offline) return RET_UAPKI_OFFLINE_MODE;

#ifndef __EMSCRIPTEN__
    ServerSearch search(uris.size());
    for (const auto& it : uris) {
        Net::HttpRequest request = make_post_request(params, it, contentType, ba_get_buf_const(baRequest), ba_get_len(baRequest));
        request.timeoutMs = HTTP_SEARCH_TIMEOUT_MS;
        request.stop = &search.isStopped;
        search.requests.push_back(request);
    }
    if (!search.start()) return RET_UAPKI_GENERAL_ERROR;

    for (size_t i = 0; i < uris.size(); i++) {
        const size_t index = search.nextFinished();
        if ((search.results[index] == RET_OK) && accept(index, search.responses[index])) break;
        //  An answer that is not accepted is not kept until the end of the search
        ba_free(search.responses[index]);
        search.responses[index] = nullptr;
    }
#else
    for (size_t i = 0; i < uris.size(); i++) {
        SmartBA sba_response;
        if ((post(params, uris[i], contentType, baRequest, &sba_response) == RET_OK) && accept(i, sba_response.get())) break;
    }
#endif

    return RET_OK;
}

mutex& HttpHelper::lockUri (
        const string& uri
)
{
    lock_guard<mutex> lock(http_helper.mtx);

    return http_helper.mtxByUrl[uri];
}

vector<string> HttpHelper::randomURIs (
        const vector<string>& uris
)
{
    if (uris.size() < 2) return uris;

    SmartBA sba_randoms;
    if (!sba_randoms.set(ba_alloc_by_len(uris.size() - 1))) return uris;

    if (drbg_random(sba_randoms.get()) != RET_OK) return uris;

    vector<string> rv_uris, src = uris;
    const uint8_t* buf = sba_randoms.buf();
    for (size_t i = 0; i < uris.size() - 1; i++) {
        const size_t rnd = buf[i] % src.size();
        rv_uris.push_back(src[rnd]);
        src.erase(src.begin() + rnd);
    }
    rv_uris.push_back(src[0]);
    return rv_uris;
}
