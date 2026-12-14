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

#if !defined(ANDROID) && !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
  #define CURL_STATICLIB
  #include "curl/curl.h"
#else
  #if defined(ANDROID) || defined(__ANDROID__)
    #include <jni.h>
    #include <unistd.h>
    #include "uapki-export.h"
  #elif defined(__EMSCRIPTEN__)
    #include <emscripten.h>
  #endif
#endif

#include "ba-utils.h"
#include "http-helper.h"
#include "uapkic.h"
#include "uapki-errors.h"
#include "uapki-ns.h"
#include <string.h>
#include <map>
#include <mutex>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


const char* HttpHelper::CONTENT_TYPE_APP_JSON       = "Content-Type:application/json";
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


#if !defined(ANDROID) && !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
//  The largest answer that is taken (the biggest CRLs are tens of megabytes): a server cannot fill the memory
static const size_t HTTP_MAX_RESPONSE_SIZE = 256 * 1024 * 1024;

static size_t cb_curlwrite (
        void* dataIn,
        size_t size,
        size_t nmemb,
        void* userp
)
{
    size_t realsize = size * nmemb;
    ByteArray* data = (ByteArray*)userp;
    size_t old_len = ba_get_len(data);
    uint8_t* buf;

    //  Returning another number than realsize stops the transfer with an error
    if (realsize == 0) return 0;
    if ((old_len > HTTP_MAX_RESPONSE_SIZE) || (realsize > HTTP_MAX_RESPONSE_SIZE - old_len)) return 0;
    if (ba_change_len(data, old_len + realsize) != RET_OK) return 0;
    buf = (uint8_t*)ba_get_buf(data);
    if (!buf) return 0;
    memcpy(&(buf[old_len]), dataIn, realsize);

    return realsize;
}   //  cb_curlwrite

//  In-process callers (Go sessions) cannot interrupt a request: bound every transfer and never let
//  libcurl install SIGALRM handlers in a multithreaded process
static const long CURL_CONNECT_TIMEOUT_MS = 10000;
static const long CURL_TOTAL_TIMEOUT_MS = 60000;
static const long CURL_MAX_REDIRECTS = 5;

static bool curl_set_url_and_proxy (
        CURL* curl,
        const HttpHelper::Params& params,
        const string& uri
)
{
    CURLcode rv_ccode = curl_easy_setopt(curl, CURLOPT_URL, uri.c_str());
    if (rv_ccode != CURLE_OK) return false;

    //  Only http and https are requested: a URL comes from a certificate, a CRL, a signature or a parameter
    //  (file://, ftp://, gopher:// and the others of libcurl are not for it)
    if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https") != CURLE_OK) {
        //  A libcurl built without TLS knows no https
        if (curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http") != CURLE_OK) return false;
    }

    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, CURL_CONNECT_TIMEOUT_MS);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, CURL_TOTAL_TIMEOUT_MS);
    //  Redirects are followed (a CA moves its CRLs from http:// to https://), only to http and https and not
    //  endlessly; a POST (OCSP, TSP) stays a POST after 301/302/303
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, CURL_MAX_REDIRECTS);
    if (curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http,https") != CURLE_OK) {
        //  A libcurl built without TLS knows no https: redirects within http only
        curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, "http");
    }
    curl_easy_setopt(curl, CURLOPT_POSTREDIR, (long)CURL_REDIR_POST_ALL);
    //  https (Schannel on Windows): a revoked server certificate is refused, but revocation data that cannot be
    //  obtained (offline, a closed network) does not fail the connection
    curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_REVOKE_BEST_EFFORT);

    if (!params.proxyUrl.empty()) {
        rv_ccode = curl_easy_setopt(curl, CURLOPT_PROXY, params.proxyUrl.c_str());
        if (rv_ccode != CURLE_OK) return false;

        curl_easy_setopt(curl, CURLOPT_PROXYAUTH, CURLAUTH_ANY);

        if (!params.proxyCredentials.empty()) {
            rv_ccode = curl_easy_setopt(curl, CURLOPT_PROXYUSERPWD, params.proxyCredentials.c_str());
            if (rv_ccode != CURLE_OK) return false;
        }
    }

    return true;
}   //  curl_set_url_and_proxy
#elif defined(ANDROID) || defined(__ANDROID__)
struct JniHelper {
    JNIEnv*     env;
    time_t      sleepMs;
    //  assigned class
    jclass      clazz;
    //  assigned methods
    jmethodID   midDoGet;
    jmethodID   midDoPost;
    jmethodID   midIsBusy;
    jmethodID   midGetStatusCode;
    jmethodID   midResponseBytes;
//    jmethodID   midGetMessage;
//    jmethodID   midClear;

public:
    JniHelper ()
        : env(nullptr)
        , sleepMs(0)
        , clazz(nullptr)
        , midDoGet(nullptr)
        , midDoPost(nullptr)
        , midIsBusy(nullptr)
        , midGetStatusCode(nullptr)
        , midResponseBytes(nullptr)
        //, midGetMessage(nullptr)
        //, midClear(nullptr)
    {}

    void Init (const char* className) {
        // if class not found to throw exception
        clazz = env->FindClass(className);

        // if method not found to throw exception
        midDoGet = env->GetStaticMethodID(clazz, "doGet", "(Ljava/lang/String;)Z");
        midDoPost = env->GetStaticMethodID(clazz, "doPost", "(Ljava/lang/String;Ljava/lang/String;[B)Z");
        midIsBusy = env->GetStaticMethodID(clazz, "isBusy", "()Z");
        midGetStatusCode = env->GetStaticMethodID(clazz, "getStatusCode", "()I");
        midResponseBytes = env->GetStaticMethodID(clazz, "getResponseBytes", "()[B");
//        midGetMessage = env->GetStaticMethodID(clazz, "getMessage", "()Ljava/lang/String;");
//        midClear = env->GetStaticMethodID(clazz, "clear", "()V");
    }

    bool DoGet (const std::string& uri) const {
        if (uri.empty()) return false;
        jstring jUri = env->NewStringUTF(uri.c_str());
        return env->CallStaticBooleanMethod(clazz, midDoGet, jUri);
    }

    bool DoPost (const std::string& uri, const char* contentType, const ByteArray* baBody) const {
        if (uri.empty()) return false;
        jstring jUri = env->NewStringUTF(uri.c_str());
        jstring jContentType = env->NewStringUTF((contentType) ? contentType : "");
        jsize len_body = (jsize)ba_get_len(baBody);
        jbyteArray jBody = env->NewByteArray(len_body);
        if ((len_body > 0) && baBody) {
            env->SetByteArrayRegion(jBody, 0, len_body, (const jbyte*)ba_get_buf_const(baBody));
        }
        return env->CallStaticBooleanMethod(clazz, midDoPost, jUri, jContentType, jBody);
    }

    bool IsBusy () const {
        return (env->CallStaticBooleanMethod(clazz, midIsBusy) == JNI_TRUE);
    }

    void Sleep () const {
        if (sleepMs > 0) {
            (void)usleep(sleepMs);
        }
    }

    int StatusCode () const {
        return env->CallStaticIntMethod(clazz, midGetStatusCode);
    }

    size_t ResponseBytes (ByteArray** baBody) const {
        jbyteArray jba_value = (jbyteArray)env->CallStaticObjectMethod(clazz, midResponseBytes);
        jsize len_data = env->GetArrayLength(jba_value);
        jbyte* buf_data = env->GetByteArrayElements(jba_value, nullptr);
        ByteArray* ba_out = ba_alloc_by_len((size_t)len_data);
        if (ba_out && buf_data) {
            memcpy((void* const)ba_get_buf(ba_out), buf_data, ba_get_len(ba_out));
        }
        *baBody = ba_out;
        env->ReleaseByteArrayElements(jba_value, buf_data, 0);
        return ba_get_len(ba_out);
    }

//    std::string Message () const {
//        std::string rv_s;
//        auto js_value = (jstring)env->CallStaticObjectMethod(clazz, midGetMessage);
//        const char* s_message = env->GetStringUTFChars(js_value, nullptr);
//        if (s_message) {
//            rv_s.resize(strlen(s_message) + 1);
//            memcpy((void* const)rv_s.data(), s_message, rv_s.size());
//            rv_s.resize(rv_s.size() - 1);
//        }
//        env->ReleaseStringUTFChars(js_value, s_message);
//        return rv_s;
//    }

//    void Clear () const {
//        env->CallStaticVoidMethod(clazz, midClear);
//    }

};

static JniHelper g_JniHelper = JniHelper();

extern "C" UAPKI_EXPORT int set_jni (
        JNIEnv* env,
        const char* className,
        int sleepMs,
        void* paramPtr
)
{
    (void)paramPtr;
    if (!env) return RET_UAPKI_INVALID_PARAMETER;

    g_JniHelper.env = env;
    g_JniHelper.sleepMs = (sleepMs > 0) ? (time_t)sleepMs : 0;
    g_JniHelper.Init(className);

    return RET_OK;
}
#elif defined(__EMSCRIPTEN__)
//  WASM build: libcurl is not available in the browser sandbox, so HTTP goes
//  through the browser's fetch(). The library expects synchronous requests -
//  the gap is bridged by Asyncify (-sASYNCIFY, see library/wasm/CMakeLists.txt):
//  EM_ASYNC_JS suspends the WASM stack until the fetch promise settles.
//
//  Note: target servers (TSP/OCSP/CRL) must allow CORS, otherwise the browser
//  blocks the request and RET_UAPKI_CONNECTION_ERROR is reported.
//  Performs one HTTP request via fetch(). Returns a malloc'ed response body
//  (caller frees), *outLen = body size, *outStatus = HTTP status
//  (0 = network/CORS failure).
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
    try {
        const opts = { method: UTF8ToString(method), headers: {} };
        const contentTypeStr = UTF8ToString(contentType);
        const authorizationStr = UTF8ToString(authorization);
        if (contentTypeStr) opts.headers["Content-Type"] = contentTypeStr;
        if (authorizationStr) opts.headers["Authorization"] = authorizationStr;
        if (bodyLen > 0) opts.body = HEAPU8.slice(body, body + bodyLen);
        const resp = await fetch(UTF8ToString(url), opts);
        HEAP32[outStatus >> 2] = resp.status;
        const buf = new Uint8Array(await resp.arrayBuffer());
        if (buf.length === 0) return 0;
        const ptr = _malloc(buf.length);
        HEAPU8.set(buf, ptr);
        HEAP32[outLen >> 2] = buf.length;
        return ptr;
    } catch (e) {
        return 0;
    }
});

//  "Content-Type:application/json" (curl header line) -> "application/json"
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


int HttpHelper::init (void)
{
    lock_guard<mutex> lock(http_helper.mtxGlobal);

    if (http_helper.countGlobalRefs == 0) {
#if !defined(ANDROID) && !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
        if (curl_global_init(CURL_GLOBAL_ALL) != CURLE_OK) return RET_UAPKI_GENERAL_ERROR;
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
#if !defined(ANDROID) && !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
        curl_global_cleanup();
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

#if !defined(ANDROID) && !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
    // get a curl handle 
    CURL* curl = nullptr;
    if ((curl = curl_easy_init()) == nullptr) {
        return RET_UAPKI_CONNECTION_ERROR;
    }

    // First set the URL that is about to receive our POST. This URL can
    // just as well be a https:// URL if that is what should receive the data.
    if (!curl_set_url_and_proxy(curl, params, uri)) {
        curl_easy_cleanup(curl);
        return RET_UAPKI_CONNECTION_ERROR;
    }

    // send all data to this function
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cb_curlwrite);

    *baResponse = ba_alloc();
    // we pass our 'chunk' struct to the callback function
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, *baResponse);

    // Perform the request, res will get the return code
    CURLcode curl_code = curl_easy_perform(curl);
    if (curl_code == CURLE_OK) {
        long http_code = 0;
        curl_code = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        ret = (http_code == 200) ? RET_OK : RET_UAPKI_HTTP_STATUS_NOT_OK;
    }
    else {
        ret = RET_UAPKI_CONNECTION_ERROR;
    }

    // always cleanup
    curl_easy_cleanup(curl);
#elif defined(ANDROID) || defined(__ANDROID__)
    if (!g_JniHelper.env) return RET_UAPKI_NOT_INITIALIZED;

    if (!g_JniHelper.DoGet(uri)) return RET_UAPKI_INVALID_PARAMETER;

    while (g_JniHelper.IsBusy()) {
        g_JniHelper.Sleep();
    }

    const int http_code = g_JniHelper.StatusCode();
    if (http_code == 200) {
        (void)g_JniHelper.ResponseBytes(baResponse);
        ret = (*baResponse) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
    }
    else {
        ret = (http_code < 0) ? RET_UAPKI_CONNECTION_ERROR : RET_UAPKI_HTTP_STATUS_NOT_OK;
    }
#elif defined(__EMSCRIPTEN__)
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

#if !defined(ANDROID) && !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
    // get a curl handle 
    CURL* curl = nullptr;
    if ((curl = curl_easy_init()) == nullptr) {
        return RET_UAPKI_CONNECTION_ERROR;
    }

    struct curl_slist* chunk = NULL;

    // Add a custom header 
    chunk = curl_slist_append(chunk, contentType);

    // set our custom set of headers
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, chunk);

    // First set the URL that is about to receive our POST. This URL can
    // just as well be a https:// URL if that is what should receive the data.
    if (!curl_set_url_and_proxy(curl, params, uri)) {
        curl_easy_cleanup(curl);
        curl_slist_free_all(chunk);
        return RET_UAPKI_CONNECTION_ERROR;
    }
    curl_easy_setopt(curl, CURLOPT_POST, 1L);

    // Now specify the POST data
    // binary data
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, ba_get_buf_const(baRequest));
    // size of the POST data
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)ba_get_len(baRequest));

    // send all data to this function
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cb_curlwrite);

    *baResponse = ba_alloc();
    // we pass our 'chunk' struct to the callback function
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, *baResponse);

    // Perform the request, res will get the return code
    CURLcode curl_code = curl_easy_perform(curl);
    if (curl_code == CURLE_OK) {
        long http_code = 0;
        curl_code = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        ret = (http_code == 200) ? RET_OK : RET_UAPKI_HTTP_STATUS_NOT_OK;
    }
    else {
        ret = RET_UAPKI_CONNECTION_ERROR;
    }

    // always cleanup
    curl_easy_cleanup(curl);
    curl_slist_free_all(chunk);
#elif defined(ANDROID) || defined(__ANDROID__)
    if (!g_JniHelper.env) return RET_UAPKI_NOT_INITIALIZED;

    if (!g_JniHelper.DoPost(uri, contentType, baRequest)) return RET_UAPKI_INVALID_PARAMETER;

    while (g_JniHelper.IsBusy()) {
        g_JniHelper.Sleep();
    }

    const int http_code = g_JniHelper.StatusCode();
    if (http_code == 200) {
        (void)g_JniHelper.ResponseBytes(baResponse);
        ret = (*baResponse) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
    }
    else {
        ret = (http_code < 0) ? RET_UAPKI_CONNECTION_ERROR : RET_UAPKI_HTTP_STATUS_NOT_OK;
    }
#elif defined(__EMSCRIPTEN__)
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

#if !defined(ANDROID) && !defined(__ANDROID__) && !defined(__EMSCRIPTEN__)
    // get a curl handle 
    CURL* curl = nullptr;
    if ((curl = curl_easy_init()) == nullptr) {
        return RET_UAPKI_CONNECTION_ERROR;
    }

    if (userPwd) {
        curl_easy_setopt(curl, CURLOPT_USERPWD, userPwd);
    }

#ifdef HTTP_HELPER_DISABLE_VERIFYSSL
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0);
#endif

    struct curl_slist* chunk = NULL;

    // Add a custom header 
    chunk = curl_slist_append(chunk, contentType);
    if (!authorizationBearer.empty()) {
        chunk = curl_slist_append(chunk, authorizationBearer.c_str());
    }

    // set our custom set of headers
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, chunk);

    // First set the URL that is about to receive our POST. This URL can
    // just as well be a https:// URL if that is what should receive the
    // data.
    if (!curl_set_url_and_proxy(curl, params, uri)) {
        curl_easy_cleanup(curl);
        curl_slist_free_all(chunk);
        return RET_UAPKI_CONNECTION_ERROR;
    }
    curl_easy_setopt(curl, CURLOPT_POST, 1L);

    // Now specify the POST data
    // binary data
    if (!request.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, request.c_str());
    }
    // size of the POST data
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)request.length());

    // send all data to this function
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, cb_curlwrite);

    *baResponse = ba_alloc();
    // we pass our 'chunk' struct to the callback function
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, *baResponse);

    // Perform the request, res will get the return code
    CURLcode curl_code = curl_easy_perform(curl);
    if (curl_code == CURLE_OK) {
        long http_code = 0;
        curl_code = curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        ret = (http_code == 200) ? RET_OK : RET_UAPKI_HTTP_STATUS_NOT_OK;
    }
    else {
        ret = RET_UAPKI_CONNECTION_ERROR;
    }

    // always cleanup
    curl_easy_cleanup(curl);
    curl_slist_free_all(chunk);
#elif defined(ANDROID) || defined(__ANDROID__)
    (void)userPwd;
    (void)authorizationBearer;
    if (!g_JniHelper.env) return RET_UAPKI_NOT_INITIALIZED;

    UapkiNS::SmartBA sba_request;
    if (!sba_request.set(ba_alloc_from_str(request.c_str()))) return RET_UAPKI_GENERAL_ERROR;

    if (!g_JniHelper.DoPost(uri, contentType, sba_request.get())) return RET_UAPKI_INVALID_PARAMETER;

    while (g_JniHelper.IsBusy()) {
        g_JniHelper.Sleep();
    }

    const int http_code = g_JniHelper.StatusCode();
    if (http_code == 200) {
        (void)g_JniHelper.ResponseBytes(baResponse);
        ret = (*baResponse) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
    }
    else {
        ret = (http_code < 0) ? RET_UAPKI_CONNECTION_ERROR : RET_UAPKI_HTTP_STATUS_NOT_OK;
    }
#elif defined(__EMSCRIPTEN__)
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

    UapkiNS::SmartBA sba_randoms;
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
