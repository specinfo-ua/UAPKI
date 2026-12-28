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

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <atomic>
#include <chrono>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include "parson-helper.h"
#include "uapki-session-loader.h"

#ifdef _WIN32
 #include <direct.h>
 #include <windows.h>
 #define MAKE_DIR(path) _mkdir(path)
 #define REMOVE_DIR(path) _rmdir(path)
#else
 #include <dirent.h>
 #include <sys/stat.h>
 #include <unistd.h>
 #define MAKE_DIR(path) mkdir(path, 0700)
 #define REMOVE_DIR(path) rmdir(path)
#endif
#if defined(__GLIBC__) && ((__GLIBC__ > 2) || (__GLIBC_MINOR__ >= 33))
 #include <malloc.h>
 #define HAVE_MALLINFO2 1
#endif


using namespace std;


static const char* DATA_TBS_B64 = "VGhlIHF1aWNrIGJyb3duIGZveCBqdW1wcyBvdmVyIHRoZSBsYXp5IGRvZw==";
static const char* OID_RSA_MECHANISM = "1.2.840.113549.1.1.1";
static const char* OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11";
static const char* OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";

//  The issuer of the synthetic CRLs: ADD_CRL accepts a CRL only if it is signed by its issuer, whose
//  certificate is in the store. A test root (ECDSA P-256, CN=UAPKI test CRL root, keyCertSign and cRLSign,
//  valid until 2036-10-09) made once with OpenSSL; its key is in the PKCS#12 container below
//  (password CRL_ISSUER_P12_PASSWORD). The certificate goes to the shared certificate base
static const char* CRL_ISSUER_CERT_B64 =
    "MIIBgDCCASagAwIBAgIUTfjxBzknZxwyzxXB4ZFXSufM5UwwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTVUFQS0kgdGVzdCBDUkwg"
    "cm9vdDAeFw0yNjEwMDkyMDI5NDBaFw0zNjEwMDkyMDI5NDBaMB4xHDAaBgNVBAMME1VBUEtJIHRlc3QgQ1JMIHJvb3QwWTATBgcq"
    "hkjOPQIBBggqhkjOPQMBBwNCAASChM+FDynYfaIkW9GOTZE105sv/NVyxf0MWjHONqFbeAhLt4f14DZXSC5VBq0xjsuAGVnAdD/E"
    "ey3Ms4YFxKXKo0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUjZCvCRkxet79HBdblK37PAe8"
    "zTQwCgYIKoZIzj0EAwIDSAAwRQIgD//7/fVB/oZBfb2w9EmP1oupYRCDKsgmaAqYU5ZLFEcCIQD0eK9jmwizyQfrNDT3dfEppdUO"
    "QNvQTM6qleFaUyGjYg==";
static const char* CRL_ISSUER_P12_B64 =
    "MIIESwIBAzCCBAEGCSqGSIb3DQEHAaCCA/IEggPuMIID6jCCAoIGCSqGSIb3DQEHBqCCAnMwggJvAgEAMIICaAYJKoZIhvcNAQcB"
    "MFcGCSqGSIb3DQEFDTBKMCkGCSqGSIb3DQEFDDAcBAjgHAfeF8xz5QICCAAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEELV4"
    "P2XsuahdVCt1ccdmLl6AggIAqBiSgvpK1FKKMWtJd/S/6D7Pd4q0BX1OFkCggtzcS55B85+3UrPGFCFgXSPu0S8chd/29L6VaXcj"
    "IlBLIPnByChvkO0+bfJ4EQaaNasm1ouCfAxCl6qRjTb1fMRT9sAE/SCo6MkYCvvTbw4CtEbjPu5CJ+9zFzr7hG1xqKISoiRtFbNp"
    "0p2TS/qYO8GFlGCQ2a0JdIzI0Ye+G9mkoVYxsGj+TelfW0WeygKlCS0pd8dkB/pIcbENLErtAHL5LRO7M1WC1vT6AJsLDpSHtX0o"
    "0eFDC807Bq3BjHvULAsNOG0mt1IA+EL7GKk3ZZ63M677ClT/F4LNsCr17yTOw2Khmd097y+FK1umLCl1yASEBBoxZCLpSWq8hgJV"
    "9XnY33nRp95E3NLsbQOcRNq3ndcF0qsunwIlbK/dAUIK+U9ggOX5fCDWSrYieFTzEV6Jg1gp4ipJgqDC8IDEIbUYHffZWlhuoLLI"
    "fpI551JUDcXz1xB4anbHv8x3tmwl+mEDUkR+TiTHSn8fwiua5elIDORpTSGzYZ8XFepHIeLBH90Mmh68oMpgyQpJEXD+NQEJQ6Lf"
    "gAbV+DcJawLp0z+5wZotm9E1aHK+6yeSkqN5c81ZK/dvp9APROXM4Z5ao4CK4yImvNbVLRNOsqC82oOTmNdBWhb+uyTx6STarqP4"
    "yHaswIQwggFgBgkqhkiG9w0BBwGgggFRBIIBTTCCAUkwggFFBgsqhkiG9w0BDAoBAqCB7zCB7DBXBgkqhkiG9w0BBQ0wSjApBgkq"
    "hkiG9w0BBQwwHAQIkQ/A9Sj0leICAggAMAwGCCqGSIb3DQIJBQAwHQYJYIZIAWUDBAEqBBCOWZMmA44I1zRrlQ6y+OoCBIGQct0e"
    "WH/dNQnskyuBktrTseTO2FR8Bi40N+xTPWRBfHnH9lnc8MMmkXBBPr79YWtkOFKULbzpdhGCsq1miTMNZ8/X6RpQDzpm0zcq7qC1"
    "a0ihKAgHb9Bi/km/GB1Zf2Z+H8aMt3GE2HaSnTFafFPg3C8sNAs4R/b6l5xXDPrgR5gC0nc3UCdESSM77dARnoaOMUQwHQYJKoZI"
    "hvcNAQkUMRAeDgBjAHIAbAByAG8AbwB0MCMGCSqGSIb3DQEJFTEWBBTKviwBhUJKXxUHLYJs8Exhi2unhzBBMDEwDQYJYIZIAWUD"
    "BAIBBQAEIKvktDpCOeNk+d4gDh5kioq6oLPVKGnEpwWSr7YT8ljzBAjCTvaRZPpw+AICCAA=";
static const char* CRL_ISSUER_P12_PASSWORD = "testpassword";
static const char* CRL_ISSUER_NAME = "UAPKI test CRL root";
static const uint8_t CRL_ISSUER_KEY_ID[20] = {
    0x8D, 0x90, 0xAF, 0x09, 0x19, 0x31, 0x7A, 0xDE, 0xFD, 0x1C, 0x17, 0x5B, 0x94, 0xAD, 0xFB, 0x3C, 0x07, 0xBC, 0xCD, 0x34
};
static const int ERR_CONNECTION_ERROR = 0x1002;
static const int ERR_INVALID_PARAMETER = 0x1005;
static const int ERR_NOT_INITIALIZED = 0x1009;
static const int ERR_ALREADY_INITIALIZED = 0x100A;
static const int ERR_KEY_NOT_SELECTED = 0x100C;
static const int ERR_NOT_ALLOWED = 0x1017;
static const int ERR_OFFLINE_MODE = 0x1018;
static const int ERR_STORAGE_NOT_OPEN = 0x1019;
static const int ERR_INVALID_SESSION = 0x101D;
static const int ERR_INVALID_SHARED_MEMORY = 0x101E;
static const int ERR_ATTRIBUTE_NOT_PRESENT = 0x1035;
static const int ERR_CERT_NOT_FOUND = 0x1041;
static const int ERR_CERT_STATUS_REVOKED = 0x1045;
static const int ERR_CRL_NOT_FOUND = 0x1053;
static const int ERR_TSP_NOT_RESPONDING = 0x1071;
static const int ERR_TRUST_LIST_INVALID = 0x1078;
static const int ERR_TRUST_LIST_VERIFY_FAILED = 0x1079;
static const int ERR_TRUST_LIST_SIGNER_NOT_TRUSTED = 0x107A;
static const int ERR_TRUST_LIST_OBSOLETE = 0x107B;
static const char* TSP_URL_UNREACHABLE = "http://127.0.0.1:1/";


struct Options {
    string      libName;
    string      storage;
    string      password;
    string      signerCertB64;
    string      providerDir;
    string      workDir;
    string      certDir;        //  the directory of the certificate of --cert, with the trailing separator
    unsigned    countSessions;
    unsigned    countSigns;
    unsigned    rsaBits;
    unsigned    countCrls;
    unsigned    countCrlEntries;
    bool        runBenchmark;
    bool        runTests;

    Options (void)
        : storage("pki/keys/dstu4145-m257.p12")
        , password("testpassword")
        , workDir("test-sessions-work")
        , countSessions(0)
        , countSigns(20)
        , rsaBits(2048)
        , countCrls(200)
        , countCrlEntries(2000)
        , runBenchmark(true)
        , runTests(true)
    {}
};  //  end struct Options


struct Response {
    int         errorCode;
    string      error;
    ParsonHelper
                json;
    JSON_Object*
                result;

    Response (void)
        : errorCode(-1)
        , result(nullptr)
    {}

    bool parse (const char* sJson) {
        errorCode = -1;
        error.clear();
        result = nullptr;
        json.cleanup();
        if (!sJson || !json.parse(sJson)) return false;
        errorCode = json.getInt("errorCode");
        error = ParsonHelper::jsonObjectGetString(json.rootObject(), "error");
        result = json.getObject("result");
        return true;
    }
    bool ok (void) const {
        return (errorCode == 0);
    }
    string resultString (const char* key) const {
        return ParsonHelper::jsonObjectGetString(result, key);
    }
    string signatureBytes (void) const {
        JSON_Array* ja_signatures = json_object_get_array(result, "signatures");
        JSON_Object* jo_signature = json_array_get_object(ja_signatures, 0);
        return ParsonHelper::jsonObjectGetString(jo_signature, "bytes");
    }
};  //  end struct Response


//  Sends requests either through the legacy process() (no session) or through a session
//  Sends requests through the legacy process() (no session), a session (optionally with a shared memory)
//  or directly to a shared memory
class Api {
    UapkiSessionLoader&
                m_Loader;
    UAPKI_SESSION*
                m_Session;
    UAPKI_SESSION_SHARED_MEMORY*
                m_Memory;
    bool        m_UseSession;
    bool        m_UseMemory;

public:
    explicit Api (UapkiSessionLoader& loader)
        : m_Loader(loader), m_Session(nullptr), m_Memory(nullptr), m_UseSession(false), m_UseMemory(false)
    {}
    Api (UapkiSessionLoader& loader, UAPKI_SESSION* session, UAPKI_SESSION_SHARED_MEMORY* memory = nullptr)
        : m_Loader(loader), m_Session(session), m_Memory(memory), m_UseSession(true), m_UseMemory(false)
    {}
    Api (UapkiSessionLoader& loader, UAPKI_SESSION_SHARED_MEMORY* memory)
        : m_Loader(loader), m_Session(nullptr), m_Memory(memory), m_UseSession(false), m_UseMemory(true)
    {}

    bool call (const string& request, Response& response) {
        char* s_result = (m_UseMemory) ? m_Loader.sharedMemoryProcess(m_Memory, request.c_str())
            : (m_UseSession) ? m_Loader.sessionProcess(m_Session, m_Memory, request.c_str())
            : m_Loader.process(request.c_str());
        const bool ok = response.parse(s_result);
        m_Loader.jsonFree(s_result);
        return ok;
    }
    bool call (const string& request) {
        Response response;
        return call(request, response) && response.ok();
    }
    bool callSessionHandle (UAPKI_SESSION* session, const string& request, Response& response) {
        char* s_result = m_Loader.sessionProcess(session, nullptr, request.c_str());
        const bool ok = response.parse(s_result);
        m_Loader.jsonFree(s_result);
        return ok;
    }

};  //  end class Api


//  The self-test of the crypto library is needed once per process: it runs in the first session
//  (see run_self_test), every later INIT passes "skipSelfTest": true
static bool self_test_done = false;

//  Safety limit for workers that call until a freed session/shared memory rejects them
static const int REJECT_TIMEOUT_S = 60;

static void set_skip_self_test (JSON_Object* joParams)
{
    if (self_test_done) {
        json_object_set_boolean(joParams, "skipSelfTest", true);
    }
}

static string request_init (const bool offline, const char* tspUrl = nullptr)
{
    ParsonHelper json;
    json.create();
    json.setString("method", "INIT");
    JSON_Object* jo_params = json.setObject("parameters");
    json_object_set_value(jo_params, "cmProviders", json_value_init_object());
    JSON_Object* jo_providers = json_object_get_object(jo_params, "cmProviders");
    json_object_set_string(jo_providers, "dir", "");
    json_object_set_value(jo_providers, "allowedProviders", json_value_init_array());
    JSON_Array* ja_allowed = json_object_get_array(jo_providers, "allowedProviders");
    json_array_append_value(ja_allowed, json_value_init_object());
    json_object_set_string(json_array_get_object(ja_allowed, 0), "lib", "cm-pkcs12");
    json_object_dotset_string(jo_params, "certCache.path", "");
    json_object_dotset_string(jo_params, "crlCache.path", "");
    json_object_set_boolean(jo_params, "offline", offline);
    set_skip_self_test(jo_params);
    if (tspUrl) {
        json_object_dotset_string(jo_params, "tsp.url", tspUrl);
        json_object_dotset_boolean(jo_params, "tsp.forced", true);
    }
    string rv;
    json.serialize(rv);
    return rv;
}

//  INIT with certificate/CRL cache directories and no providers: what a shared memory (or a session
//  that keeps its own caches) is configured with
static string request_init_caches (const string& certDir, const string& crlDir, const bool offline = true)
{
    ParsonHelper json;
    json.create();
    json.setString("method", "INIT");
    JSON_Object* jo_params = json.setObject("parameters");
    json_object_dotset_string(jo_params, "certCache.path", certDir.c_str());
    json_object_dotset_string(jo_params, "crlCache.path", crlDir.c_str());
    json_object_set_boolean(jo_params, "offline", offline);
    set_skip_self_test(jo_params);
    string rv;
    json.serialize(rv);
    return rv;
}

static string request_get_cert (const string& certIdB64)
{
    return string("{\"method\":\"GET_CERT\",\"parameters\":{\"certId\":\"") + certIdB64 + "\"}}";
}

static string request_list_crls (void)
{
    return "{\"method\":\"LIST_CRLS\",\"parameters\":{\"pageSize\":1}}";
}

static string request_crl_info (const string& crlIdB64)
{
    return string("{\"method\":\"CRL_INFO\",\"parameters\":{\"crlId\":\"") + crlIdB64 + "\",\"showRevokedCerts\":false}}";
}

static string request_add_crl (const string& crlB64)
{
    return string("{\"method\":\"ADD_CRL\",\"parameters\":{\"bytes\":\"") + crlB64 + "\"}}";
}

static string request_remove_cert (const string& certIdB64, const bool permanent)
{
    return string("{\"method\":\"REMOVE_CERT\",\"parameters\":{\"certId\":\"") + certIdB64 + "\",\"permanent\":" + (permanent ? "true" : "false") + "}}";
}

static string request_add_cert_permanent (const string& certB64)
{
    return string("{\"method\":\"ADD_CERT\",\"parameters\":{\"certificates\":[\"") + certB64 + "\"],\"permanent\":true}}";
}

static string request_cert_status_by_ocsp (const string& issuerCertIdB64)
{
    return string("{\"method\":\"CERT_STATUS_BY_OCSP\",\"parameters\":{\"url\":\"") + TSP_URL_UNREACHABLE
        + "\",\"issuerCertId\":\"" + issuerCertIdB64 + "\",\"serialNumber\":\"01\"}}";
}

static string request_remove_crl (const string& crlIdB64)
{
    return string("{\"method\":\"REMOVE_CRL\",\"parameters\":{\"crlId\":\"") + crlIdB64 + "\"}}";
}

static string request_init_dir (const bool offline, const char* dir)
{
    string rv = request_init(offline);
    const string old_dir = "\"dir\":\"\"";
    rv.replace(rv.find(old_dir), old_dir.size(), string("\"dir\":\"") + dir + "\"");
    return rv;
}

static string request_init_unknown_provider (void)
{
    return "{\"method\":\"INIT\",\"parameters\":{\"cmProviders\":{\"dir\":\"\",\"allowedProviders\":[{\"lib\":\"cm-does-not-exist\"},{\"lib\":\"cm-pkcs12\"}]},"
        "\"certCache\":{\"path\":\"\"},\"crlCache\":{\"path\":\"\"},\"offline\":true"
        + string(self_test_done ? ",\"skipSelfTest\":true" : "") + "}}";
}

static string request_open (const string& storage, const string& password, const char* mode)
{
    ParsonHelper json;
    json.create();
    json.setString("method", "OPEN");
    JSON_Object* jo_params = json.setObject("parameters");
    json_object_set_string(jo_params, "provider", "PKCS12");
    json_object_set_string(jo_params, "storage", storage.c_str());
    json_object_set_string(jo_params, "password", password.c_str());
    json_object_set_string(jo_params, "mode", mode);
    string rv;
    json.serialize(rv);
    return rv;
}

static string request_method (const char* method)
{
    return string("{\"method\":\"") + method + "\"}";
}

static string request_select_key (const string& keyId)
{
    return string("{\"method\":\"SELECT_KEY\",\"parameters\":{\"id\":\"") + keyId + "\"}}";
}

static string request_create_key_rsa (const unsigned bits)
{
    return string("{\"method\":\"CREATE_KEY\",\"parameters\":{\"mechanismId\":\"") + OID_RSA_MECHANISM
        + "\",\"parameterId\":\"" + to_string(bits) + "\",\"label\":\"test-sessions\"}}";
}

static string request_sign_cades (void)
{
    return string("{\"method\":\"SIGN\",\"parameters\":{"
        "\"signParams\":{\"signatureFormat\":\"CAdES-BES\",\"detachedData\":false,\"includeCert\":true,\"includeTime\":true},"
        "\"options\":{\"ignoreCertStatus\":true},"
        "\"dataTbs\":[{\"id\":\"doc-0\",\"bytes\":\"") + DATA_TBS_B64 + "\"}]}}";
}

//  A signature that needs the TSP service and not the status of the signer certificate: CAdES-BES with
//  a content time-stamp (ignoreCertStatus is taken for CAdES-BES and CAdES-T)
static string request_sign_cades_content_ts (void)
{
    return string("{\"method\":\"SIGN\",\"parameters\":{"
        "\"signParams\":{\"signatureFormat\":\"CAdES-BES\",\"detachedData\":false,\"includeCert\":true,\"includeContentTS\":true},"
        "\"options\":{\"ignoreCertStatus\":true},"
        "\"dataTbs\":[{\"id\":\"doc-0\",\"bytes\":\"") + DATA_TBS_B64 + "\"}]}}";
}

static string request_sign_raw_rsa (void)
{
    return string("{\"method\":\"SIGN\",\"parameters\":{"
        "\"signParams\":{\"signatureFormat\":\"RAW\",\"signAlgo\":\"") + OID_SHA256_WITH_RSA + "\"},"
        "\"dataTbs\":[{\"id\":\"doc-0\",\"bytes\":\"" + DATA_TBS_B64 + "\"}]}}";
}

static string base64_encode (const vector<uint8_t>& data)
{
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    string rv;
    for (size_t i = 0; i < data.size(); i += 3) {
        const uint32_t octets = ((uint32_t)data[i] << 16)
            | ((i + 1 < data.size()) ? ((uint32_t)data[i + 1] << 8) : 0)
            | ((i + 2 < data.size()) ? (uint32_t)data[i + 2] : 0);
        rv += alphabet[(octets >> 18) & 0x3F];
        rv += alphabet[(octets >> 12) & 0x3F];
        rv += (i + 1 < data.size()) ? alphabet[(octets >> 6) & 0x3F] : '=';
        rv += (i + 2 < data.size()) ? alphabet[octets & 0x3F] : '=';
    }
    return rv;
}

static vector<uint8_t> base64_decode (const string& text)
{
    vector<uint8_t> rv;
    uint32_t acc = 0;
    int bits = 0;
    for (const char c : text) {
        int v;
        if ((c >= 'A') && (c <= 'Z')) v = c - 'A';
        else if ((c >= 'a') && (c <= 'z')) v = c - 'a' + 26;
        else if ((c >= '0') && (c <= '9')) v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else continue;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            rv.push_back((uint8_t)((acc >> bits) & 0xFF));
        }
    }
    return rv;
}

//  Minimal DER writer, enough to build a CertificateList the library accepts
struct Der {
    typedef vector<uint8_t> Bytes;

    static Bytes tlv (const uint8_t tag, const Bytes& value) {
        Bytes rv;
        rv.push_back(tag);
        const size_t len = value.size();
        if (len < 0x80) {
            rv.push_back((uint8_t)len);
        }
        else {
            Bytes len_bytes;
            for (size_t v = len; v > 0; v >>= 8) len_bytes.insert(len_bytes.begin(), (uint8_t)(v & 0xFF));
            rv.push_back((uint8_t)(0x80 | len_bytes.size()));
            rv.insert(rv.end(), len_bytes.begin(), len_bytes.end());
        }
        rv.insert(rv.end(), value.begin(), value.end());
        return rv;
    }
    static Bytes concat (const Bytes& a, const Bytes& b) {
        Bytes rv = a;
        rv.insert(rv.end(), b.begin(), b.end());
        return rv;
    }
    static Bytes integer (uint64_t value) {
        Bytes content;
        do {
            content.insert(content.begin(), (uint8_t)(value & 0xFF));
            value >>= 8;
        } while (value > 0);
        if (content[0] & 0x80) content.insert(content.begin(), 0);
        return tlv(0x02, content);
    }
    static Bytes oid (const string& dotted) {
        vector<uint32_t> arcs;
        size_t pos = 0;
        while (pos <= dotted.size()) {
            const size_t next = dotted.find('.', pos);
            arcs.push_back((uint32_t)strtoul(dotted.substr(pos, next - pos).c_str(), nullptr, 10));
            if (next == string::npos) break;
            pos = next + 1;
        }
        Bytes content;
        content.push_back((uint8_t)(arcs[0] * 40 + arcs[1]));
        for (size_t i = 2; i < arcs.size(); i++) {
            Bytes chunk;
            uint32_t v = arcs[i];
            do {
                chunk.insert(chunk.begin(), (uint8_t)(v & 0x7F));
                v >>= 7;
            } while (v > 0);
            for (size_t k = 0; k + 1 < chunk.size(); k++) chunk[k] |= 0x80;
            content.insert(content.end(), chunk.begin(), chunk.end());
        }
        return tlv(0x06, content);
    }
    static Bytes utf8String (const string& text) {
        return tlv(0x0C, Bytes(text.begin(), text.end()));
    }
    static Bytes utcTime (const string& text) {
        return tlv(0x17, Bytes(text.begin(), text.end()));
    }
    static Bytes null (void) {
        return tlv(0x05, Bytes());
    }
    static Bytes octetString (const Bytes& value) {
        return tlv(0x04, value);
    }
    static Bytes bitString (const Bytes& value) {
        return tlv(0x03, concat(Bytes(1, 0), value));
    }
    static Bytes sequence (const Bytes& value) {
        return tlv(0x30, value);
    }
    static Bytes set (const Bytes& value) {
        return tlv(0x31, value);
    }
    static Bytes explicit0 (const Bytes& value) {
        return tlv(0xA0, value);
    }
};  //  end struct Der

//  Signs data by the key of the test CRL root (SIGN RAW in a session of its own)
using CrlSigner = function<Der::Bytes(const Der::Bytes&)>;

//  A CRL v2 of the test CRL root with the extensions the library requires (AuthorityKeyId, CRLNumber):
//  each CRL is a segment of its own (issuingDistributionPoint), so the store keeps all of them as different
//  CRLs of one issuer; signed by the root, as ADD_CRL requires
static Der::Bytes synthetic_crl (const unsigned index, const unsigned countRevoked, const CrlSigner& sign)
{
    const Der::Bytes sign_algo = Der::sequence(Der::oid(OID_ECDSA_WITH_SHA256));
    const Der::Bytes issuer = Der::sequence(Der::set(Der::sequence(Der::concat(Der::oid("2.5.4.3"), Der::utf8String(CRL_ISSUER_NAME)))));

    Der::Bytes revoked;
    for (unsigned i = 0; i < countRevoked; i++) {
        const Der::Bytes entry = Der::concat(Der::integer(0x100000ULL * (index + 1) + i), Der::utcTime("260101000000Z"));
        const Der::Bytes seq = Der::sequence(entry);
        revoked.insert(revoked.end(), seq.begin(), seq.end());
    }

    const Der::Bytes key_id(CRL_ISSUER_KEY_ID, CRL_ISSUER_KEY_ID + sizeof(CRL_ISSUER_KEY_ID));
    const Der::Bytes ext_akid = Der::sequence(Der::concat(Der::oid("2.5.29.35"), Der::octetString(Der::sequence(Der::tlv(0x80, key_id)))));
    const Der::Bytes ext_crlnumber = Der::sequence(Der::concat(Der::oid("2.5.29.20"), Der::octetString(Der::integer(index + 1))));
    //  IssuingDistributionPoint { distributionPoint [0] { fullName [0] { uniformResourceIdentifier [6] } } }, critical
    const string segment_uri = "http://synthetic.test/segment-" + to_string(index) + ".crl";
    const Der::Bytes idp = Der::sequence(Der::explicit0(Der::explicit0(Der::tlv(0x86, Der::Bytes(segment_uri.begin(), segment_uri.end())))));
    const Der::Bytes ext_idp = Der::sequence(Der::concat(Der::concat(Der::oid("2.5.29.28"), Der::tlv(0x01, Der::Bytes(1, 0xFF))), Der::octetString(idp)));
    const Der::Bytes extensions = Der::explicit0(Der::sequence(Der::concat(Der::concat(ext_akid, ext_crlnumber), ext_idp)));

    Der::Bytes tbs;
    for (const Der::Bytes& part : { Der::integer(1), sign_algo, issuer, Der::utcTime("260101000000Z"), Der::utcTime("351231235959Z"), Der::sequence(revoked), extensions }) {
        tbs.insert(tbs.end(), part.begin(), part.end());
    }
    const Der::Bytes tbs_seq = Der::sequence(tbs);
    return Der::sequence(Der::concat(Der::concat(tbs_seq, sign_algo), Der::bitString(sign(tbs_seq))));
}

//  The element of a DER sequence by its index, with its tag and length; empty - there is no such element
static Der::Bytes der_child (const Der::Bytes& der, const size_t index)
{
    const auto header = [&der](const size_t pos, size_t& content, size_t& end) -> bool {
        if (pos + 2 > der.size()) return false;
        size_t len = der[pos + 1];
        content = pos + 2;
        if (len & 0x80) {
            const size_t count = len & 0x7F;
            if ((count == 0) || (count > sizeof(size_t)) || (content + count > der.size())) return false;
            len = 0;
            for (size_t i = 0; i < count; i++) len = (len << 8) | der[content + i];
            content += count;
        }
        if (len > der.size() - content) return false;
        end = content + len;
        return true;
    };

    size_t pos = 0, end = 0, content = 0, next = 0;
    if (!header(0, pos, end)) return Der::Bytes();
    for (size_t i = 0; pos < end; i++, pos = next) {
        if (!header(pos, content, next) || (next > end)) return Der::Bytes();
        if (i == index) return Der::Bytes(der.begin() + pos, der.begin() + next);
    }
    return Der::Bytes();
}

static Der::Bytes hex_decode (const string& hex)
{
    Der::Bytes rv;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        rv.push_back((uint8_t)strtoul(hex.substr(i, 2).c_str(), nullptr, 16));
    }
    return rv;
}

//  A certificate v3 of the test CRL root for a key of a storage: the subject key identifier is the identifier
//  of the key (the library finds the certificate of the selected key by it), digitalSignature, and the CRL
//  distribution point of a synthetic CRL (synthetic_crl(): the segment of this address), so its status is
//  determined by this CRL; valid for the time of the synthetic CRLs
static Der::Bytes synthetic_cert (
        const uint64_t serialNumber,
        const string& subjectName,
        const Der::Bytes& spki,
        const Der::Bytes& keyId,
        const string& crlUri,
        const CrlSigner& sign
)
{
    const Der::Bytes sign_algo = Der::sequence(Der::oid(OID_ECDSA_WITH_SHA256));
    const auto name = [](const string& commonName) {
        return Der::sequence(Der::set(Der::sequence(Der::concat(Der::oid("2.5.4.3"), Der::utf8String(commonName)))));
    };
    const Der::Bytes critical = Der::tlv(0x01, Der::Bytes(1, 0xFF));

    const Der::Bytes issuer_key_id(CRL_ISSUER_KEY_ID, CRL_ISSUER_KEY_ID + sizeof(CRL_ISSUER_KEY_ID));
    const Der::Bytes ext_skid = Der::sequence(Der::concat(Der::oid("2.5.29.14"), Der::octetString(Der::octetString(keyId))));
    const Der::Bytes ext_akid = Der::sequence(Der::concat(Der::oid("2.5.29.35"), Der::octetString(Der::sequence(Der::tlv(0x80, issuer_key_id)))));
    //  KeyUsage { digitalSignature }, critical
    const Der::Bytes ext_keyusage = Der::sequence(Der::concat(Der::concat(Der::oid("2.5.29.15"), critical), Der::octetString(Der::tlv(0x03, Der::Bytes({ 0x07, 0x80 })))));
    //  CRLDistributionPoints { { distributionPoint [0] { fullName [0] { uniformResourceIdentifier [6] } } } }
    const Der::Bytes ext_cdp = Der::sequence(Der::concat(Der::oid("2.5.29.31"), Der::octetString(
        Der::sequence(Der::sequence(Der::explicit0(Der::explicit0(Der::tlv(0x86, Der::Bytes(crlUri.begin(), crlUri.end())))))))));
    Der::Bytes extensions;
    for (const Der::Bytes& part : { ext_skid, ext_akid, ext_keyusage, ext_cdp }) {
        extensions.insert(extensions.end(), part.begin(), part.end());
    }

    Der::Bytes tbs;
    for (const Der::Bytes& part : {
        Der::explicit0(Der::integer(2)), Der::integer(serialNumber), sign_algo, name(CRL_ISSUER_NAME),
        Der::sequence(Der::concat(Der::utcTime("260101000000Z"), Der::utcTime("351231235959Z"))),
        name(subjectName), spki, Der::tlv(0xA3, Der::sequence(extensions))
    }) {
        tbs.insert(tbs.end(), part.begin(), part.end());
    }
    const Der::Bytes tbs_seq = Der::sequence(tbs);
    return Der::sequence(Der::concat(Der::concat(tbs_seq, sign_algo), Der::bitString(sign(tbs_seq))));
}

static bool write_file (const string& fileName, const vector<uint8_t>& data)
{
    FILE* f = fopen(fileName.c_str(), "wb");
    if (!f) return false;
    const bool ok = (fwrite(data.data(), 1, data.size(), f) == data.size());
    fclose(f);
    return ok;
}

//  Bytes allocated on the heap by this process (0 when the platform gives no cheap answer)
static size_t heap_in_use (void)
{
#ifdef HAVE_MALLINFO2
    const struct mallinfo2 mi = mallinfo2();
    return mi.uordblks + mi.hblkhd;
#else
    return 0;
#endif
}

static double to_mib (const size_t bytes)
{
    return (double)bytes / (1024.0 * 1024.0);
}

static string read_file_base64 (const string& fileName)
{
    static const char* alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    string rv;
    FILE* f = fopen(fileName.c_str(), "rb");
    if (!f) return rv;

    vector<uint8_t> data;
    uint8_t buf[4096];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        data.insert(data.end(), buf, buf + n);
    }
    fclose(f);

    for (size_t i = 0; i < data.size(); i += 3) {
        const uint32_t octets = ((uint32_t)data[i] << 16)
            | ((i + 1 < data.size()) ? ((uint32_t)data[i + 1] << 8) : 0)
            | ((i + 2 < data.size()) ? (uint32_t)data[i + 2] : 0);
        rv += alphabet[(octets >> 18) & 0x3F];
        rv += alphabet[(octets >> 12) & 0x3F];
        rv += (i + 1 < data.size()) ? alphabet[(octets >> 6) & 0x3F] : '=';
        rv += (i + 2 < data.size()) ? alphabet[octets & 0x3F] : '=';
    }
    return rv;
}

static string request_add_cert (const string& certB64)
{
    return string("{\"method\":\"ADD_CERT\",\"parameters\":{\"certificates\":[\"") + certB64 + "\"]}}";
}

static bool copy_file (const string& from, const string& to)
{
    FILE* f_in = fopen(from.c_str(), "rb");
    if (!f_in) return false;
    FILE* f_out = fopen(to.c_str(), "wb");
    if (!f_out) {
        fclose(f_in);
        return false;
    }
    char buf[4096];
    size_t n;
    bool ok = true;
    while ((n = fread(buf, 1, sizeof(buf), f_in)) > 0) {
        if (fwrite(buf, 1, n, f_out) != n) {
            ok = false;
            break;
        }
    }
    fclose(f_out);
    fclose(f_in);
    return ok;
}

static double elapsed_ms (const chrono::steady_clock::time_point& start)
{
    return chrono::duration<double, milli>(chrono::steady_clock::now() - start).count();
}


class Checker {
    mutex       m_Mutex;
    vector<string>
                m_Failures;

public:
    void fail (const string& message) {
        lock_guard<mutex> lock(m_Mutex);
        m_Failures.push_back(message);
    }
    bool check (const bool condition, const string& message) {
        if (!condition) fail(message);
        return condition;
    }
    bool passed (void) {
        lock_guard<mutex> lock(m_Mutex);
        return m_Failures.empty();
    }
    void report (const char* testName) {
        lock_guard<mutex> lock(m_Mutex);
        printf("[%s] %s\n", m_Failures.empty() ? "PASS" : "FAIL", testName);
        for (const auto& it : m_Failures) {
            printf("    %s\n", it.c_str());
        }
    }
};  //  end class Checker


static bool call_ok (
        Api& api,
        const string& request,
        Response& response,
        Checker& checker,
        const string& what
)
{
    const bool ok = api.call(request, response) && response.ok();
    if (!ok) checker.fail(what + ": " + response.error);
    return ok;
}

//  First session: INIT without skipSelfTest runs the self-test of the crypto library
//  (an error SELF_TEST_FAIL is returned if it fails); later sessions skip it
static bool run_self_test (UapkiSessionLoader& loader)
{
    Checker checker;
    Response resp;
    UAPKI_SESSION* session = loader.sessionCreate();
    if (checker.check(session != nullptr, "uapki_session_create")) {
        Api api(loader, session);
        const chrono::steady_clock::time_point dt_start = chrono::steady_clock::now();
        if (call_ok(api, request_init(true), resp, checker, "INIT with self-test")) {
            self_test_done = true;
        }
        const int elapsed = (int)elapsed_ms(dt_start);
        api.call(request_method("DEINIT"));
        loader.sessionFree(session);
        checker.report(("self-test of the crypto library in the first session (" + to_string(elapsed) + " ms), later INITs skip it").c_str());
    }
    else {
        checker.report("self-test of the crypto library in the first session");
    }
    return checker.passed();
}

//  A session is ready for CAdES signing after INIT and adding the signer certificate to its cache
static bool init_session (
        Api& api,
        const Options& options,
        const bool offline,
        Response& response,
        Checker& checker
)
{
    return call_ok(api, request_init(offline), response, checker, "INIT")
        && call_ok(api, request_add_cert(options.signerCertB64), response, checker, "ADD_CERT");
}


//  Opens the storage, selects the first key and signs
static bool open_select_sign (
        Api& api,
        const string& storage,
        const string& password,
        const unsigned countSigns,
        const string& signRequest,
        string* firstSignature,
        Checker& checker,
        const string& keyId = string()
)
{
    Response resp;
    if (!call_ok(api, request_open(storage, password, "RO"), resp, checker, "OPEN")) return false;
    if (!call_ok(api, request_method("KEYS"), resp, checker, "KEYS")) return false;

    JSON_Array* ja_keys = json_object_get_array(resp.result, "keys");
    const string key_id = keyId.empty() ? ParsonHelper::jsonObjectGetString(json_array_get_object(ja_keys, 0), "id") : keyId;
    if (!call_ok(api, request_select_key(key_id), resp, checker, "SELECT_KEY")) return false;

    for (unsigned i = 0; i < countSigns; i++) {
        if (!call_ok(api, signRequest, resp, checker, "SIGN")) return false;
        if (firstSignature && (i == 0)) {
            *firstSignature = resp.signatureBytes();
        }
    }
    return call_ok(api, request_method("CLOSE"), resp, checker, "CLOSE");
}

static string select_first_key (
        Api& api,
        Response& resp,
        Checker& checker
)
{
    if (!call_ok(api, request_method("KEYS"), resp, checker, "KEYS")) return string();

    const string key_id = ParsonHelper::jsonObjectGetString(json_array_get_object(json_object_get_array(resp.result, "keys"), 0), "id");
    if (!call_ok(api, request_select_key(key_id), resp, checker, "SELECT_KEY")) return string();
    return key_id;
}


static bool run_benchmark (
        UapkiSessionLoader& loader,
        const Options& options,
        const vector<string>& storages
)
{
    const unsigned n = (unsigned)storages.size();
    const unsigned m = options.countSigns;
    const string sign_request = request_sign_cades();
    Checker checker;
    double ms_legacy = 0.0;

    printf("\nBenchmark: %u storages x %u CAdES-BES signatures each, %u hardware threads\n",
        n, m, thread::hardware_concurrency());
    printf("  timed work per storage: OPEN, KEYS, SELECT_KEY, %u x SIGN, CLOSE (INIT is done beforehand in both cases)\n", m);

    //  Legacy API: one library instance, one opened storage at a time,
    //  so the storages can only be processed one after another
    {
        Api api(loader);
        Response resp;
        if (!init_session(api, options, true, resp, checker)) {
            checker.report("benchmark, legacy INIT");
            return false;
        }
        const chrono::steady_clock::time_point dt_start = chrono::steady_clock::now();
        bool ok = true;
        for (unsigned i = 0; (i < n) && ok; i++) {
            ok = open_select_sign(api, storages[i], options.password, m, sign_request, nullptr, checker);
        }
        ms_legacy = elapsed_ms(dt_start);
        api.call(request_method("DEINIT"));
        if (!ok) {
            checker.report("benchmark, legacy API");
            return false;
        }
        printf("  process() (sequential, single opened storage): %8.1f ms total, %6.2f ms per signature\n",
            ms_legacy, ms_legacy / (n * m));
    }

    //  Sessions API: every storage lives in its own session; the sessions are initialized first,
    //  then all of them run the same per-storage work in parallel
    {
        vector<unique_ptr<UapkiSession>> sessions;
        for (unsigned i = 0; i < n; i++) {
            sessions.emplace_back(new UapkiSession(loader));
            Api api(loader, sessions[i]->getHandle());
            Response resp;
            checker.check(sessions[i]->isCreated(), "session not created");
            init_session(api, options, true, resp, checker);
        }
        if (!checker.passed()) {
            checker.report("benchmark, sessions INIT");
            return false;
        }

        atomic<bool> start(false);
        vector<thread> threads;
        for (unsigned i = 0; i < n; i++) {
            threads.emplace_back([&, i] {
                Api api(loader, sessions[i]->getHandle());
                while (!start) this_thread::yield();
                open_select_sign(api, storages[i], options.password, m, sign_request, nullptr, checker);
            });
        }
        const chrono::steady_clock::time_point dt_start = chrono::steady_clock::now();
        start = true;
        for (auto& it : threads) it.join();
        const double ms_total = elapsed_ms(dt_start);

        for (unsigned i = 0; i < n; i++) {
            Api api(loader, sessions[i]->getHandle());
            api.call(request_method("DEINIT"));
        }
        if (!checker.passed()) {
            checker.report("benchmark, sessions API");
            return false;
        }
        printf("  uapki_session_process() (%u parallel sessions):   %8.1f ms total, %6.2f ms per signature, speedup x%.1f\n",
            n, ms_total, ms_total / (n * m), (ms_total > 0.0) ? (ms_legacy / ms_total) : 0.0);
    }
    return true;
}


struct RsaStorages {
    vector<string>  files;
    vector<string>  keyIds;
    vector<string>  keyIds2;
    vector<string>  references;
    vector<string>  references2;
};  //  end struct RsaStorages

//  Every storage gets two RSA keys; PKCS#1 v1.5 signatures are deterministic, so the reference
//  signature of each key (made through the legacy API) identifies the key that produced a signature
static void prepare_rsa_storages (
        UapkiSessionLoader& loader,
        const Options& options,
        RsaStorages& rsa,
        Checker& checker
)
{
    const unsigned n = options.countSessions;
    rsa.files.assign(n, string());
    rsa.keyIds.assign(n, string());
    rsa.keyIds2.assign(n, string());
    rsa.references.assign(n, string());
    rsa.references2.assign(n, string());

    vector<thread> threads;
    for (unsigned i = 0; i < n; i++) {
        threads.emplace_back([&, i] {
            UapkiSession session(loader);
            Api api(loader, session.getHandle());
            Response resp;
            const string storage = options.workDir + "/rsa-" + to_string(i) + ".p12";
            if (!checker.check(session.isCreated(), "session not created")) return;
            if (!call_ok(api, request_init(true), resp, checker, "INIT")) return;
            if (!call_ok(api, request_open(storage, options.password, "CREATE"), resp, checker, "OPEN(CREATE)")) return;
            if (!call_ok(api, request_create_key_rsa(options.rsaBits), resp, checker, "CREATE_KEY")) return;
            rsa.keyIds[i] = resp.resultString("id");
            if (!call_ok(api, request_create_key_rsa(options.rsaBits), resp, checker, "CREATE_KEY")) return;
            rsa.keyIds2[i] = resp.resultString("id");
            rsa.files[i] = storage;
            api.call(request_method("CLOSE"));
            api.call(request_method("DEINIT"));
        });
    }
    for (auto& it : threads) it.join();
    if (!checker.passed()) return;

    Api api(loader);
    Response resp;
    const string sign_request = request_sign_raw_rsa();
    if (call_ok(api, request_init(true), resp, checker, "legacy INIT")) {
        for (unsigned i = 0; i < n; i++) {
            open_select_sign(api, rsa.files[i], options.password, 1, sign_request, &rsa.references[i], checker, rsa.keyIds[i]);
            open_select_sign(api, rsa.files[i], options.password, 1, sign_request, &rsa.references2[i], checker, rsa.keyIds2[i]);
        }
    }
    api.call(request_method("DEINIT"));
    for (unsigned i = 0; i < n; i++) {
        checker.check(!rsa.references[i].empty() && !rsa.references2[i].empty(), "empty reference signature " + to_string(i));
        checker.check(rsa.references[i] != rsa.references2[i], "both keys of storage " + to_string(i) + " produced the same signature");
        for (unsigned j = i + 1; j < n; j++) {
            checker.check(rsa.references[i] != rsa.references[j], "storages " + to_string(i) + " and " + to_string(j) + " produced the same signature");
        }
    }
}

//  N sessions sign in parallel with their own keys; a signature made with a foreign key is detected
static bool test_session_isolation (
        UapkiSessionLoader& loader,
        const Options& options,
        const RsaStorages& rsa
)
{
    Checker checker;
    const unsigned n = (unsigned)rsa.files.size();
    const string sign_request = request_sign_raw_rsa();

    vector<thread> threads;
    for (unsigned i = 0; i < n; i++) {
        threads.emplace_back([&, i] {
            UapkiSession session(loader);
            Api api(loader, session.getHandle());
            Response resp;
            if (!checker.check(session.isCreated(), "session not created")) return;
            if (!call_ok(api, request_init(true), resp, checker, "INIT")) return;
            if (!call_ok(api, request_open(rsa.files[i], options.password, "RO"), resp, checker, "OPEN")) return;
            if (call_ok(api, request_method("KEYS"), resp, checker, "KEYS")) {
                JSON_Array* ja_keys = json_object_get_array(resp.result, "keys");
                checker.check(json_array_get_count(ja_keys) == 2, "session " + to_string(i) + " sees " + to_string(json_array_get_count(ja_keys)) + " keys");
                for (size_t k = 0; k < json_array_get_count(ja_keys); k++) {
                    const string id = ParsonHelper::jsonObjectGetString(json_array_get_object(ja_keys, k), "id");
                    checker.check((id == rsa.keyIds[i]) || (id == rsa.keyIds2[i]), "session " + to_string(i) + " sees a foreign key");
                }
            }
            if (call_ok(api, request_select_key(rsa.keyIds[i]), resp, checker, "SELECT_KEY")) {
                for (unsigned k = 0; k < options.countSigns; k++) {
                    if (!call_ok(api, sign_request, resp, checker, "SIGN")) break;
                    checker.check(resp.signatureBytes() == rsa.references[i], "session " + to_string(i) + " signature #" + to_string(k) + " differs from its reference");
                }
            }
            api.call(request_method("CLOSE"));
            api.call(request_method("DEINIT"));
        });
    }
    for (auto& it : threads) it.join();
    checker.report("session isolation: N sessions sign in parallel with their own keys");
    return checker.passed();
}

//  Inside one session, serial methods that change the state (SELECT_KEY, CLOSE, OPEN) run
//  concurrently with thread methods (SIGN): every signature must come from the currently selected key
//  and every failure must be one of the two expected states, never a crash or garbage
static bool test_concurrent_methods_in_session (
        UapkiSessionLoader& loader,
        const Options& options,
        const RsaStorages& rsa
)
{
    Checker checker;
    UapkiSession session(loader);
    Api api(loader, session.getHandle());
    Response resp;
    const string sign_request = request_sign_raw_rsa();
    const string& storage = rsa.files[0];
    const unsigned count_threads = (options.countSessions < 2) ? 2 : options.countSessions;

    if (checker.check(session.isCreated(), "session not created")
        && call_ok(api, request_init(true), resp, checker, "INIT")
        && call_ok(api, request_open(storage, options.password, "RO"), resp, checker, "OPEN")
        && call_ok(api, request_select_key(rsa.keyIds[0]), resp, checker, "SELECT_KEY")
    ) {
        atomic<bool> serial_done(false);
        atomic<unsigned> count_signs(0), count_rejected(0);
        vector<thread> threads;
        for (unsigned t = 0; t < count_threads; t++) {
            threads.emplace_back([&] {
                Api thr_api(loader, session.getHandle());
                Response thr_resp;
                while (!serial_done && checker.passed()) {
                    if (!thr_api.call(sign_request, thr_resp)) {
                        checker.fail("no response for SIGN");
                        break;
                    }
                    if (thr_resp.ok()) {
                        const string signature = thr_resp.signatureBytes();
                        checker.check((signature == rsa.references[0]) || (signature == rsa.references2[0]), "signature made with an unknown key");
                        count_signs++;
                    }
                    else if ((thr_resp.errorCode == ERR_STORAGE_NOT_OPEN) || (thr_resp.errorCode == ERR_KEY_NOT_SELECTED)) {
                        count_rejected++;
                    }
                    else {
                        checker.fail("unexpected SIGN error: " + thr_resp.error);
                    }
                }
            });
        }
        for (unsigned k = 0; (k < 10 * options.countSigns) && checker.passed(); k++) {
            const string& key_id = ((k % 2) == 0) ? rsa.keyIds2[0] : rsa.keyIds[0];
            if (!call_ok(api, request_select_key(key_id), resp, checker, "SELECT_KEY")) break;
            if ((k % 5) == 4) {
                if (!call_ok(api, request_method("CLOSE"), resp, checker, "CLOSE")) break;
                if (!call_ok(api, request_open(storage, options.password, "RO"), resp, checker, "OPEN")) break;
            }
        }
        serial_done = true;
        for (auto& it : threads) it.join();
        checker.check(count_signs > 0, "no signature was made while the state was changing");
        printf("    (%u signatures, %u rejected while the storage was closed or no key was selected)\n", (unsigned)count_signs, (unsigned)count_rejected);
    }
    api.call(request_method("CLOSE"));
    api.call(request_method("DEINIT"));
    checker.report("serial and thread methods interleaved inside one session");
    return checker.passed();
}

//  The legacy process() instance and the sessions work at the same time, each with its own opened storage
static bool test_legacy_and_sessions_mixed (
        UapkiSessionLoader& loader,
        const Options& options,
        const string& storage,
        const RsaStorages& rsa
)
{
    Checker checker;
    const string sign_cades = request_sign_cades();
    const string sign_raw = request_sign_raw_rsa();
    vector<thread> threads;

    threads.emplace_back([&] {
        Api api(loader);
        Response resp;
        string signer_certid;
        if (init_session(api, options, true, resp, checker)
            && call_ok(api, request_open(storage, options.password, "RO"), resp, checker, "legacy OPEN")
            && !select_first_key(api, resp, checker).empty()
            && call_ok(api, sign_cades, resp, checker, "legacy SIGN")
        ) {
            signer_certid = resp.resultString("signerCertId");
            for (unsigned k = 0; k < options.countSigns; k++) {
                if (!call_ok(api, sign_cades, resp, checker, "legacy SIGN")) break;
                checker.check(resp.resultString("signerCertId") == signer_certid, "legacy signerCertId changed");
            }
            call_ok(api, request_method("CLOSE"), resp, checker, "legacy CLOSE");
        }
        api.call(request_method("DEINIT"));
    });
    for (size_t i = 0; i < rsa.files.size(); i++) {
        threads.emplace_back([&, i] {
            UapkiSession session(loader);
            Api api(loader, session.getHandle());
            Response resp;
            if (!checker.check(session.isCreated(), "session not created")) return;
            if (call_ok(api, request_init(true), resp, checker, "INIT")
                && call_ok(api, request_open(rsa.files[i], options.password, "RO"), resp, checker, "OPEN")
                && call_ok(api, request_select_key(rsa.keyIds[i]), resp, checker, "SELECT_KEY")
            ) {
                for (unsigned k = 0; k < options.countSigns; k++) {
                    if (!call_ok(api, sign_raw, resp, checker, "SIGN")) break;
                    checker.check(resp.signatureBytes() == rsa.references[i], "session " + to_string(i) + " signature differs from its reference");
                }
                call_ok(api, request_method("CLOSE"), resp, checker, "CLOSE");
            }
            api.call(request_method("DEINIT"));
        });
    }
    for (auto& it : threads) it.join();
    checker.report("legacy process() and sessions used concurrently");
    return checker.passed();
}

//  Invalid handles, double free, handle reuse, free while calls are in flight, create/free storm
static bool test_session_lifecycle (
        UapkiSessionLoader& loader,
        const Options& options,
        const string& storage
)
{
    Checker checker;
    Response resp;
    Api api(loader);
    bool called;

    UAPKI_SESSION* bogus = reinterpret_cast<UAPKI_SESSION*>(&checker);
    called = api.callSessionHandle(bogus, request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SESSION), "invalid handle: unexpected error " + to_string(resp.errorCode));
    called = api.callSessionHandle(nullptr, request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SESSION), "null handle is not rejected");

    UAPKI_SESSION* session = loader.sessionCreate();
    checker.check(session != nullptr, "session was not created");
    called = api.callSessionHandle(session, request_method("VERSION"), resp);
    checker.check(called && resp.ok(), "VERSION in a fresh session");
    called = api.callSessionHandle(session, request_method("KEYS"), resp);
    checker.check(called && (resp.errorCode == ERR_STORAGE_NOT_OPEN), "KEYS without storage: " + to_string(resp.errorCode));
    loader.sessionFree(session);
    loader.sessionFree(session);
    called = api.callSessionHandle(session, request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SESSION), "freed session still answers");
    loader.sessionFree(nullptr);

    for (unsigned k = 0; k < 100; k++) {
        UAPKI_SESSION* fresh = loader.sessionCreate();
        checker.check(fresh != session, "a freed handle was reused for a new session");
        loader.sessionFree(fresh);
    }
    called = api.callSessionHandle(session, request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SESSION), "a stale handle reached a session created later");

    {   //  a missing provider library is skipped, the remaining providers are loaded (legacy INIT semantics)
        UapkiSession session_unknown(loader);
        Api unknown_api(loader, session_unknown.getHandle());
        if (call_ok(unknown_api, request_init_unknown_provider(), resp, checker, "INIT with unknown provider")) {
            checker.check(ParsonHelper::jsonObjectGetUint32(resp.result, "countCmProviders", 0) == 1, "unknown provider changed the provider count");
        }
        unknown_api.call(request_method("DEINIT"));
    }

    {   //  free while other threads keep calling the session: calls in flight complete, later calls are rejected
        UAPKI_SESSION* victim = loader.sessionCreate();
        Api victim_api(loader, victim);
        const bool prepared = init_session(victim_api, options, true, resp, checker)
            && call_ok(victim_api, request_open(storage, options.password, "RO"), resp, checker, "OPEN")
            && !select_first_key(victim_api, resp, checker).empty();
        if (prepared) {
            const unsigned count_workers = (options.countSessions < 2) ? 2 : options.countSessions;
            atomic<bool> freed(false);
            atomic<unsigned> count_ok(0), count_invalid(0), count_finished(0);
            vector<thread> workers;
            for (unsigned t = 0; t < count_workers; t++) {
                workers.emplace_back([&] {
                    Api thr_api(loader, victim);
                    Response thr_resp;
                    const string sign_request = request_sign_cades();
                    //  Call until rejected: a fixed number of calls could all finish before the free on a slow runner
                    const chrono::steady_clock::time_point deadline = chrono::steady_clock::now() + chrono::seconds(REJECT_TIMEOUT_S);
                    while (chrono::steady_clock::now() < deadline) {
                        if (!thr_api.call(sign_request, thr_resp)) {
                            checker.fail("no response while the session is being freed");
                            break;
                        }
                        if (thr_resp.ok()) {
                            count_ok++;
                        }
                        else if (thr_resp.errorCode == ERR_INVALID_SESSION) {
                            checker.check(freed, "INVALID_SESSION before the session was freed");
                            count_invalid++;
                            break;
                        }
                        else {
                            checker.fail("unexpected error while the session is being freed: " + thr_resp.error);
                            break;
                        }
                    }
                    count_finished++;
                });
            }
            while ((count_ok < 3 * count_workers) && (count_finished < count_workers)) this_thread::yield();
            freed = true;
            loader.sessionFree(victim);
            for (auto& it : workers) it.join();
            checker.check(count_invalid == count_workers, "not every worker was rejected after the free");
        }
        else {
            loader.sessionFree(victim);
        }
    }

    {   //  create/free storm from many threads
        vector<thread> threads;
        for (unsigned t = 0; t < options.countSessions; t++) {
            threads.emplace_back([&] {
                for (unsigned k = 0; k < 50; k++) {
                    UapkiSession session_k(loader);
                    Api thr_api(loader, session_k.getHandle());
                    Response thr_resp;
                    if (!checker.check(session_k.isCreated(), "session not created in storm")) break;
                    if (!call_ok(thr_api, request_method("VERSION"), thr_resp, checker, "VERSION in storm")) break;
                    if (((k % 5) == 0) && !call_ok(thr_api, request_init(true), thr_resp, checker, "INIT in storm")) break;
                }
            });
        }
        for (auto& it : threads) it.join();
    }
    checker.report("session lifecycle: invalid handles, double free, stale handles, free during calls, create/free storm");
    return checker.passed();
}

//  Providers are shared between sessions: INIT/DEINIT storms must not unload a provider that another session is using
static bool test_provider_sharing (
        UapkiSessionLoader& loader,
        const Options& options,
        const string& storage
)
{
    Checker checker;
    UapkiSession keeper(loader);
    Api keeper_api(loader, keeper.getHandle());
    Response resp;
    const string sign_request = request_sign_cades();

    if (checker.check(keeper.isCreated(), "session not created")
        && init_session(keeper_api, options, true, resp, checker)
        && call_ok(keeper_api, request_open(storage, options.password, "RO"), resp, checker, "OPEN")
        && !select_first_key(keeper_api, resp, checker).empty()
    ) {
        atomic<bool> stop(false);
        vector<thread> threads;
        for (unsigned t = 0; t < options.countSessions; t++) {
            threads.emplace_back([&, t] {
                //  the same library named through another directory spelling must map to the same provider
                const bool other_dir = ((t % 2) == 1) && !options.providerDir.empty();
                const string init_request = other_dir ? request_init_dir(true, options.providerDir.c_str()) : request_init(true);
                for (unsigned k = 0; k < 20; k++) {
                    UapkiSession session_k(loader);
                    Api thr_api(loader, session_k.getHandle());
                    Response thr_resp;
                    if (!checker.check(session_k.isCreated(), "session not created")) break;
                    if (!call_ok(thr_api, init_request, thr_resp, checker, "INIT")) break;
                    checker.check(ParsonHelper::jsonObjectGetUint32(thr_resp.result, "countCmProviders", 0) == 1, "provider not loaded in a session");
                    if (!call_ok(thr_api, request_method("PROVIDERS"), thr_resp, checker, "PROVIDERS")) break;
                    if (!call_ok(thr_api, request_method("DEINIT"), thr_resp, checker, "DEINIT")) break;
                }
            });
        }
        thread signer([&] {
            Response thr_resp;
            while (!stop) {
                if (!call_ok(keeper_api, sign_request, thr_resp, checker, "keeper SIGN")) break;
            }
        });
        for (auto& it : threads) it.join();
        stop = true;
        signer.join();

        //  all other sessions are gone, the keeper must still be able to use its storage and its provider
        call_ok(keeper_api, sign_request, resp, checker, "keeper SIGN after storm");
        call_ok(keeper_api, request_method("CLOSE"), resp, checker, "keeper CLOSE");
        call_ok(keeper_api, request_method("DEINIT"), resp, checker, "keeper DEINIT");

        //  the provider was released by everyone; a new session must load it again
        UapkiSession session_new(loader);
        Api new_api(loader, session_new.getHandle());
        if (call_ok(new_api, request_init(true), resp, checker, "INIT after release")) {
            checker.check(ParsonHelper::jsonObjectGetUint32(resp.result, "countCmProviders", 0) == 1, "provider not reloaded");
            call_ok(new_api, request_open(storage, options.password, "RO"), resp, checker, "OPEN after reload");
        }
        new_api.call(request_method("CLOSE"));
        new_api.call(request_method("DEINIT"));
    }
    keeper_api.call(request_method("DEINIT"));
    checker.report("provider sharing across sessions with INIT/DEINIT storm");
    return checker.passed();
}

//  Configuration is per session: an offline session refuses network operations while an online one attempts them
static bool test_config_isolation (
        UapkiSessionLoader& loader,
        const Options& options,
        const string& storage
)
{
    Checker checker;
    UapkiSession offline_session(loader), online_session(loader);
    Api offline_api(loader, offline_session.getHandle()), online_api(loader, online_session.getHandle());
    Response resp;
    bool called;

    checker.check(offline_session.isCreated() && online_session.isCreated(), "session not created");
    if (call_ok(offline_api, request_init(true), resp, checker, "offline INIT")) {
        checker.check(ParsonHelper::jsonObjectGetBoolean(resp.result, "offline", false), "offline session reports online");
        call_ok(offline_api, request_add_cert(options.signerCertB64), resp, checker, "ADD_CERT");
    }
    if (call_ok(online_api, request_init(false, TSP_URL_UNREACHABLE), resp, checker, "online INIT")) {
        checker.check(!ParsonHelper::jsonObjectGetBoolean(resp.result, "offline", true), "online session reports offline");
        checker.check(ParsonHelper::jsonObjectGetString(json_object_get_object(resp.result, "tsp"), "url") == TSP_URL_UNREACHABLE, "online session lost its TSP url");
        call_ok(online_api, request_add_cert(options.signerCertB64), resp, checker, "ADD_CERT");
    }

    Api* apis[2] = { &offline_api, &online_api };
    for (Api* api : apis) {
        if (call_ok(*api, request_open(storage, options.password, "RO"), resp, checker, "OPEN")) {
            select_first_key(*api, resp, checker);
        }
    }

    if (checker.passed()) {
        //  A content time-stamp needs the TSP service: the offline session must refuse, the online session
        //  must try its (unreachable) TSP and report that it does not respond
        called = offline_api.call(request_sign_cades_content_ts(), resp);
        checker.check(called && (resp.errorCode == ERR_OFFLINE_MODE), "offline session: " + resp.error);
        called = online_api.call(request_sign_cades_content_ts(), resp);
        checker.check(called && (resp.errorCode == ERR_TSP_NOT_RESPONDING), "online session: " + resp.error);
    }

    for (Api* api : apis) {
        api->call(request_method("CLOSE"));
        api->call(request_method("DEINIT"));
    }
    checker.report("configuration isolation between sessions (offline mode, TSP url)");
    return checker.passed();
}



struct SharedMemorySetup {
    string      certDir;
    string      crlDir;
    vector<string>
                crlsB64;
    vector<string>
                extraCrlsB64;
};  //  end struct SharedMemorySetup

//  The shared certificate base holds certificates of the test CA (test/pki/README.md) without the signer certificate,
//  which the tests add to sessions on purpose to show the session-private overlay, and the test CRL root
static bool prepare_shared_memory_data (
        UapkiSessionLoader& loader,
        const Options& options,
        const string& certSourceDir,
        SharedMemorySetup& setup
)
{
    setup.certDir = options.workDir + "/certs-base/";
    setup.crlDir = options.workDir + "/crls-synth/";
    (void)MAKE_DIR(setup.certDir.c_str());
    (void)MAKE_DIR(setup.crlDir.c_str());

    static const char* base_certs[] = {
        "root.cer",
        "ca-dstu.cer",
        "ca-ecdsa.cer",
        "tsa.cer",
        "dstu4145-encryption.cer",
    };
    for (const char* name : base_certs) {
        if (!copy_file(certSourceDir + name, setup.certDir + name)) {
            printf("Can't copy certificate '%s%s'\n", certSourceDir.c_str(), name);
            return false;
        }
    }
    if (!write_file(setup.certDir + "crl-root.cer", base64_decode(CRL_ISSUER_CERT_B64))) return false;

    //  The key of the CRL root in a session of its own: SIGN RAW for every CRL
    const string p12_file = options.workDir + "/crl-root.p12";
    if (!write_file(p12_file, base64_decode(CRL_ISSUER_P12_B64))) return false;
    UapkiSession session(loader);
    Api api(loader, session.getHandle());
    Checker checker;
    Response resp;
    if (!session.isCreated()
        || !call_ok(api, request_init(true), resp, checker, "INIT")
        || !call_ok(api, request_open(p12_file, CRL_ISSUER_P12_PASSWORD, "RO"), resp, checker, "OPEN")
        || select_first_key(api, resp, checker).empty()) {
        printf("Can't open the key of the test CRL root\n");
        return false;
    }
    bool signed_ok = true;
    const CrlSigner sign = [&](const Der::Bytes& tbs) {
        const string request = string("{\"method\":\"SIGN\",\"parameters\":{"
            "\"signParams\":{\"signatureFormat\":\"RAW\",\"signAlgo\":\"") + OID_ECDSA_WITH_SHA256 + "\"},"
            "\"dataTbs\":[{\"id\":\"crl\",\"bytes\":\"" + base64_encode(tbs) + "\"}]}}";
        Response sign_resp;
        if (!call_ok(api, request, sign_resp, checker, "SIGN")) {
            signed_ok = false;
            return Der::Bytes();
        }
        return base64_decode(sign_resp.signatureBytes());
    };

    for (unsigned i = 0; i < options.countCrls; i++) {
        const Der::Bytes crl = synthetic_crl(i, options.countCrlEntries, sign);
        if (!write_file(setup.crlDir + "synthetic-" + to_string(i) + ".crl", crl)) return false;
        if (i < 4) setup.crlsB64.push_back(base64_encode(crl));
    }
    //  CRLs that are not in the directory: added and removed by concurrent writers
    for (unsigned i = 0; i < 4 * options.countSessions; i++) {
        setup.extraCrlsB64.push_back(base64_encode(synthetic_crl(options.countCrls + i, 16, sign)));
    }
    api.call(request_method("CLOSE"));
    api.call(request_method("DEINIT"));
    remove(p12_file.c_str());
    if (!signed_ok) printf("Can't sign the synthetic CRLs\n");
    return signed_ok;
}

static vector<string> list_dir (const string& dir)
{
    vector<string> rv;
#ifdef _WIN32
    WIN32_FIND_DATAA found;
    HANDLE h = FindFirstFileA((dir + "*").c_str(), &found);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) rv.push_back(found.cFileName);
        } while (FindNextFileA(h, &found));
        FindClose(h);
    }
#else
    DIR* d = opendir(dir.c_str());
    if (d) {
        while (struct dirent* entry = readdir(d)) {
            const string name = entry->d_name;
            if ((name != ".") && (name != "..")) rv.push_back(name);
        }
        closedir(d);
    }
#endif
    return rv;
}

static void cleanup_shared_memory_data (
        const SharedMemorySetup& setup
)
{
    //  the caches rename files to their canonical names, so the directories are cleared by listing
    for (const string& dir : { setup.certDir, setup.crlDir }) {
        for (const string& name : list_dir(dir)) {
            remove((dir + name).c_str());
        }
        (void)REMOVE_DIR(dir.c_str());
    }
}

static uint32_t list_crls_count (
        Api& api,
        Checker& checker,
        const string& what
)
{
    Response resp;
    if (!call_ok(api, request_list_crls(), resp, checker, what)) return 0;
    return ParsonHelper::jsonObjectGetUint32(resp.result, "count", 0);
}

//  RAM and load time: every session keeping its own copy of the caches (the only option without shared
//  memory) versus one shared memory used by all sessions
static bool run_shared_memory_benchmark (
        UapkiSessionLoader& loader,
        const Options& options,
        const SharedMemorySetup& setup
)
{
    Checker checker;
    const unsigned n = options.countSessions;
    const string init_request = request_init_caches(setup.certDir, setup.crlDir);
    Response resp;

    printf("\nShared memory benchmark: %u sessions, cache of %u CRLs x %u revoked entries + 5 certificates\n",
        n, options.countCrls, options.countCrlEntries);
    if (heap_in_use() == 0) {
        printf("  (heap measurement is not available on this platform, only the load time is reported)\n");
    }

    //  Private caches: each session loads and keeps its own copy
    const size_t heap_start = heap_in_use();
    const chrono::steady_clock::time_point dt_private = chrono::steady_clock::now();
    vector<unique_ptr<UapkiSession>> sessions;
    for (unsigned i = 0; i < n; i++) {
        sessions.emplace_back(new UapkiSession(loader));
        Api api(loader, sessions[i]->getHandle());
        if (call_ok(api, init_request, resp, checker, "private INIT")) {
            checker.check(ParsonHelper::jsonObjectGetUint32(json_object_get_object(resp.result, "crlCache"), "countCrls", 0) == options.countCrls, "private session did not load all CRLs");
        }
    }
    const double ms_private = elapsed_ms(dt_private);
    const size_t heap_private = heap_in_use();
    for (auto& it : sessions) {
        Api api(loader, it->getHandle());
        api.call(request_method("DEINIT"));
    }
    sessions.clear();
    const size_t heap_released = heap_in_use();

    //  Shared memory: one copy, every session attaches by passing the handle with its requests
    const chrono::steady_clock::time_point dt_shared = chrono::steady_clock::now();
    UapkiSharedMemory memory(loader);
    Api memory_api(loader, memory.getHandle());
    checker.check(memory.isCreated(), "shared memory not created");
    if (call_ok(memory_api, init_request, resp, checker, "shared memory INIT")) {
        checker.check(ParsonHelper::jsonObjectGetUint32(json_object_get_object(resp.result, "crlCache"), "countCrls", 0) == options.countCrls, "shared memory did not load all CRLs");
    }
    const size_t heap_memory = heap_in_use();
    for (unsigned i = 0; i < n; i++) {
        sessions.emplace_back(new UapkiSession(loader));
        Api api(loader, sessions[i]->getHandle(), memory.getHandle());
        //  the same INIT without caches: both columns hold n initialized sessions and differ only by where the caches live
        call_ok(api, request_init_caches("", ""), resp, checker, "INIT of a session using the shared memory");
        checker.check(list_crls_count(api, checker, "LIST_CRLS via shared memory") == options.countCrls, "session does not see the shared CRLs");
    }
    const double ms_shared = elapsed_ms(dt_shared);
    const size_t heap_shared = heap_in_use();

    //  Reads through the shared memory versus private caches: the extra reader lock must not cost anything visible
    double ms_read_private = 0.0, ms_read_shared = 0.0;
    {
        const unsigned count_reads = 200;
        UapkiSession session_private(loader);
        Api api_private(loader, session_private.getHandle());
        if (call_ok(api_private, init_request, resp, checker, "private INIT")) {
            const chrono::steady_clock::time_point dt = chrono::steady_clock::now();
            for (unsigned k = 0; k < count_reads; k++) list_crls_count(api_private, checker, "LIST_CRLS private");
            ms_read_private = elapsed_ms(dt);
            api_private.call(request_method("DEINIT"));
        }
        Api api_shared(loader, sessions[0]->getHandle(), memory.getHandle());
        const chrono::steady_clock::time_point dt = chrono::steady_clock::now();
        for (unsigned k = 0; k < count_reads; k++) list_crls_count(api_shared, checker, "LIST_CRLS shared");
        ms_read_shared = elapsed_ms(dt);
        printf("  %u x LIST_CRLS: private cache %.1f ms, shared memory %.1f ms\n", count_reads, ms_read_private, ms_read_shared);
    }
    sessions.clear();
    memory_api.call(request_method("DEINIT"));

    if (heap_start > 0) {
        const size_t bytes_private = (heap_private > heap_start) ? (heap_private - heap_start) : 0;
        const size_t bytes_memory = (heap_memory > heap_released) ? (heap_memory - heap_released) : 0;
        const size_t bytes_sessions = (heap_shared > heap_memory) ? (heap_shared - heap_memory) : 0;
        printf("  private caches:  %u sessions x %.1f MiB = %.1f MiB, loaded in %.0f ms\n",
            n, to_mib(bytes_private) / n, to_mib(bytes_private), ms_private);
        printf("  shared memory:   1 x %.1f MiB + %u sessions x %.2f MiB = %.1f MiB, loaded in %.0f ms (x%.1f less RAM)\n",
            to_mib(bytes_memory), n, to_mib(bytes_sessions) / n, to_mib(bytes_memory + bytes_sessions), ms_shared,
            (bytes_memory + bytes_sessions > 0) ? ((double)bytes_private / (double)(bytes_memory + bytes_sessions)) : 0.0);
        checker.check(heap_released < heap_start + bytes_private / 4, "private caches were not released by DEINIT");
        //  the reason the shared memory exists: with several sessions it must cost a fraction of the private caches
        if (n >= 2) {
            checker.check(bytes_memory + bytes_sessions < bytes_private * 6 / 10, "shared memory does not save RAM");
            checker.check(bytes_sessions / n < bytes_memory / 4, "a session using the shared memory still keeps a large cache of its own");
        }
    }
    else {
        printf("  private caches: loaded in %.0f ms; shared memory: loaded in %.0f ms\n", ms_private, ms_shared);
    }
    checker.report("shared memory benchmark");
    return checker.passed();
}

//  Certificates: the session overlay is private, the shared base is visible to every session;
//  CRLs come from the shared memory only
static bool test_shared_memory_layers (
        UapkiSessionLoader& loader,
        const Options& options,
        const SharedMemorySetup& setup,
        const string& storage
)
{
    Checker checker;
    Response resp;
    UapkiSharedMemory memory(loader);
    Api memory_api(loader, memory.getHandle());
    UapkiSession session_a(loader), session_b(loader);
    Api api_a(loader, session_a.getHandle(), memory.getHandle());
    Api api_b(loader, session_b.getHandle(), memory.getHandle());
    Api api_a_private(loader, session_a.getHandle());

    checker.check(memory.isCreated() && session_a.isCreated() && session_b.isCreated(), "objects not created");
    if (!call_ok(memory_api, request_init_caches(setup.certDir, setup.crlDir), resp, checker, "shared memory INIT")) {
        checker.report("shared memory layers");
        return false;
    }
    string base_certid;
    if (call_ok(memory_api, request_method("LIST_CERTS"), resp, checker, "LIST_CERTS on shared memory")) {
        JSON_Array* ja_certids = json_object_get_array(resp.result, "certIds");
        //  The 5 certificates of the test data and the test CRL root
        checker.check(json_array_get_count(ja_certids) == 6, "shared memory holds " + to_string(json_array_get_count(ja_certids)) + " certificates instead of 6");
        base_certid = ParsonHelper::jsonArrayGetString(ja_certids, 0);
    }

    //  both sessions have providers only: no certificate cache of their own
    call_ok(api_a_private, request_init(true), resp, checker, "INIT A");
    call_ok(api_b, request_init(true), resp, checker, "INIT B");

    //  the signer certificate goes to A's overlay
    string signer_certid;
    if (call_ok(api_a, request_add_cert(options.signerCertB64), resp, checker, "ADD_CERT in A")) {
        signer_certid = ParsonHelper::jsonObjectGetString(json_array_get_object(json_object_get_array(resp.result, "added"), 0), "certId");
    }
    bool called;
    called = api_a.call(request_get_cert(signer_certid), resp);
    checker.check(called && resp.ok(), "A does not see its own certificate: " + resp.error);
    called = api_b.call(request_get_cert(signer_certid), resp);
    checker.check(called && (resp.errorCode == ERR_CERT_NOT_FOUND), "B sees A's private certificate: " + to_string(resp.errorCode));
    called = memory_api.call(request_get_cert(signer_certid), resp);
    checker.check(called && (resp.errorCode == ERR_CERT_NOT_FOUND), "shared memory received A's private certificate: " + to_string(resp.errorCode));
    called = api_b.call(request_get_cert(base_certid), resp);
    checker.check(called && resp.ok(), "B does not see the shared base: " + resp.error);
    called = api_a_private.call(request_get_cert(base_certid), resp);
    checker.check(called && (resp.errorCode == ERR_CERT_NOT_FOUND), "A without shared memory sees the base: " + to_string(resp.errorCode));

    //  CAdES signing needs the signer certificate: A finds it in its overlay, B has nowhere to find it
    for (Api* api : { &api_a, &api_b }) {
        call_ok(*api, request_open(storage, options.password, "RO"), resp, checker, "OPEN");
        select_first_key(*api, resp, checker);
    }
    called = api_a.call(request_sign_cades(), resp);
    checker.check(called && resp.ok(), "A SIGN with overlay + base: " + resp.error);
    called = api_b.call(request_sign_cades(), resp);
    checker.check(called && (resp.errorCode == ERR_CERT_NOT_FOUND), "B signed without the signer certificate: " + to_string(resp.errorCode));

    //  CRLs are served by the shared memory only
    checker.check(list_crls_count(api_a, checker, "LIST_CRLS A") == options.countCrls, "A does not see the shared CRLs");
    checker.check(list_crls_count(api_a_private, checker, "LIST_CRLS A private") == 0, "A keeps a private CRL copy");

    for (Api* api : { &api_a, &api_b }) {
        api->call(request_method("CLOSE"));
        api->call(request_method("DEINIT"));
    }
    memory_api.call(request_method("DEINIT"));
    checker.report("shared memory: private certificate overlay, shared certificate base, shared CRLs");
    return checker.passed();
}

//  A session that was never initialized works through an initialized shared memory (its configuration
//  and caches); without the shared memory it is rejected as before
static bool test_shared_memory_autoinit (
        UapkiSessionLoader& loader,
        const Options& options,
        const SharedMemorySetup& setup
)
{
    Checker checker;
    Response resp;
    UapkiSharedMemory memory(loader);
    Api memory_api(loader, memory.getHandle());
    UapkiSession session(loader);
    Api api(loader, session.getHandle(), memory.getHandle());
    Api api_private(loader, session.getHandle());
    bool called;

    call_ok(memory_api, request_init_caches(setup.certDir, setup.crlDir), resp, checker, "shared memory INIT");
    called = api_private.call(request_list_crls(), resp);
    checker.check(called && (resp.errorCode == ERR_NOT_INITIALIZED), "uninitialized session answered without shared memory: " + to_string(resp.errorCode));
    checker.check(list_crls_count(api, checker, "LIST_CRLS via shared memory") == options.countCrls, "uninitialized session does not see the shared CRLs");
    called = api.call(request_method("KEYS"), resp);
    checker.check(called && (resp.errorCode == ERR_STORAGE_NOT_OPEN), "storage methods must still need the session: " + to_string(resp.errorCode));

    //  the shared memory is offline: an OCSP request through the uninitialized session is refused;
    //  after the session is initialized online it uses its own configuration and tries the (unreachable) responder
    string issuer_certid;
    if (call_ok(memory_api, request_method("LIST_CERTS"), resp, checker, "LIST_CERTS on shared memory")) {
        issuer_certid = ParsonHelper::jsonArrayGetString(json_object_get_array(resp.result, "certIds"), 0);
    }
    called = api.call(request_cert_status_by_ocsp(issuer_certid), resp);
    checker.check(called && (resp.errorCode == ERR_OFFLINE_MODE), "uninitialized session did not use the offline configuration of the shared memory: " + to_string(resp.errorCode));
    call_ok(api_private, request_init(false, TSP_URL_UNREACHABLE), resp, checker, "INIT online");
    called = api.call(request_cert_status_by_ocsp(issuer_certid), resp);
    checker.check(called && (resp.errorCode == ERR_CONNECTION_ERROR), "initialized session did not keep its own configuration: " + to_string(resp.errorCode));
    api.call(request_method("DEINIT"));
    memory_api.call(request_method("DEINIT"));
    checker.report("shared memory: uninitialized session borrows the shared memory configuration");
    return checker.passed();
}

//  Sessions read the shared memory while other threads delete from it (REMOVE_CRL, REMOVE_CERT),
//  re-load it (DEINIT/INIT on the shared memory) and re-initialize a reading session: deletions and
//  re-loads take the shared memory exclusively, so a reader can never hold an item that is being freed.
//  Every answer is checked against what the item must contain, so a stale pointer is detected even
//  without a sanitizer
static bool test_shared_memory_gate (
        UapkiSessionLoader& loader,
        const Options& options,
        const SharedMemorySetup& setup
)
{
    Checker checker;
    Response resp;
    UapkiSharedMemory memory(loader);
    Api memory_api(loader, memory.getHandle());
    const string init_request = request_init_caches(setup.certDir, setup.crlDir);

    if (!call_ok(memory_api, init_request, resp, checker, "shared memory INIT")) {
        checker.report("shared memory gate");
        return false;
    }
    vector<string> crl_ids;
    for (const string& crl_b64 : setup.crlsB64) {
        if (call_ok(memory_api, request_add_crl(crl_b64), resp, checker, "ADD_CRL")) {
            crl_ids.push_back(resp.resultString("crlId"));
        }
    }
    string base_certid;
    if (call_ok(memory_api, request_method("LIST_CERTS"), resp, checker, "LIST_CERTS")) {
        base_certid = ParsonHelper::jsonArrayGetString(json_object_get_array(resp.result, "certIds"), 0);
    }
    if (!checker.passed() || crl_ids.empty() || base_certid.empty()) {
        checker.report("shared memory gate");
        return false;
    }

    atomic<bool> stop(false);
    atomic<unsigned> count_reads(0), count_missing(0), count_reloading(0), count_mutations(0);
    unique_ptr<UapkiSession> restarted_session(new UapkiSession(loader));
    vector<thread> readers;
    for (unsigned t = 0; t < options.countSessions; t++) {
        readers.emplace_back([&, t] {
            UapkiSession own_session(loader);
            UAPKI_SESSION* session = (t == 0) ? restarted_session->getHandle() : own_session.getHandle();
            Api api(loader, session, memory.getHandle());
            Response thr_resp;
            while (!stop && checker.passed()) {
                const size_t idx = (t + count_reads) % crl_ids.size();
                if (!api.call(request_crl_info(crl_ids[idx]), thr_resp)) {
                    checker.fail("no response for CRL_INFO");
                    break;
                }
                if (thr_resp.ok()) {
                    //  All synthetic CRLs have one issuer (segments of the test CRL root): the CRL number tells them apart
                    string crl_number = ParsonHelper::jsonObjectGetString(thr_resp.result, "crlNumber");
                    for (char& c : crl_number) c = (char)toupper((unsigned char)c);
                    char expected_number[16];
                    snprintf(expected_number, sizeof(expected_number), "%02X", (unsigned)(idx + 1));
                    const bool same_crl = (ParsonHelper::jsonObjectGetUint32(thr_resp.result, "countRevokedCerts", 0) == options.countCrlEntries)
                        && (crl_number == expected_number);
                    checker.check(same_crl, "CRL_INFO returned the wrong CRL");
                    count_reads++;
                }
                else if (thr_resp.errorCode == ERR_CRL_NOT_FOUND) count_missing++;
                else if (thr_resp.errorCode == ERR_NOT_INITIALIZED) count_reloading++;
                else checker.fail("unexpected CRL_INFO error: " + thr_resp.error);

                if (!api.call(request_get_cert(base_certid), thr_resp)) {
                    checker.fail("no response for GET_CERT");
                    break;
                }
                if (thr_resp.ok()) count_reads++;
                else if ((thr_resp.errorCode == ERR_CERT_NOT_FOUND) || (thr_resp.errorCode == ERR_NOT_INITIALIZED)) count_missing++;
                else checker.fail("unexpected GET_CERT error: " + thr_resp.error);
            }
        });
    }
    //  while the shared memory is being re-loaded by another mutator its methods answer NOT_INITIALIZED
    auto mutation_ok = [&checker] (Api& api, const string& request, Response& response, const char* what) {
        if (!api.call(request, response)) {
            checker.fail(string("no response for ") + what);
            return false;
        }
        if (response.ok() || (response.errorCode == ERR_NOT_INITIALIZED) || (response.errorCode == ERR_CRL_NOT_FOUND) || (response.errorCode == ERR_CERT_NOT_FOUND)) {
            return true;
        }
        checker.fail(string("unexpected ") + what + " error: " + response.error);
        return false;
    };
    vector<thread> mutators;
    mutators.emplace_back([&] {   //  CRLs replaced through the shared memory and through a session
        Response thr_resp;
        UapkiSession session(loader);
        Api api_via_session(loader, session.getHandle(), memory.getHandle());
        for (unsigned round = 0; (round < 10 * options.countSigns) && checker.passed(); round++) {
            for (size_t i = 0; i < crl_ids.size(); i++) {
                Api& api = ((round % 2) == 0) ? memory_api : api_via_session;
                if (!mutation_ok(api, request_remove_crl(crl_ids[i]), thr_resp, "REMOVE_CRL")) return;
                if (!mutation_ok(api, request_add_crl(setup.crlsB64[i]), thr_resp, "ADD_CRL")) return;
                count_mutations++;
            }
        }
    });
    mutators.emplace_back([&] {   //  the signer certificate added permanently to the base and removed again
        Response thr_resp;
        for (unsigned round = 0; (round < 10 * options.countSigns) && checker.passed(); round++) {
            if (!mutation_ok(memory_api, request_add_cert_permanent(options.signerCertB64), thr_resp, "ADD_CERT")) return;
            if (thr_resp.ok()) {
                const string cert_id = ParsonHelper::jsonObjectGetString(json_array_get_object(json_object_get_array(thr_resp.result, "added"), 0), "certId");
                //  The certificate file is already on disk: a removal that hits a re-load (NOT_INITIALIZED) is repeated,
                //  otherwise the next INIT of the shared memory loads the certificate again
                do {
                    if (!mutation_ok(memory_api, request_remove_cert(cert_id, true), thr_resp, "REMOVE_CERT")) return;
                    if (thr_resp.errorCode == ERR_NOT_INITIALIZED) this_thread::yield();
                } while ((thr_resp.errorCode == ERR_NOT_INITIALIZED) && checker.passed());
            }
            count_mutations++;
        }
    });
    mutators.emplace_back([&] {   //  the shared memory itself is dropped and re-loaded from disk
        Response thr_resp;
        for (unsigned round = 0; (round < options.countSigns) && checker.passed(); round++) {
            if (!call_ok(memory_api, request_method("DEINIT"), thr_resp, checker, "DEINIT of shared memory")) return;
            if (!call_ok(memory_api, init_request, thr_resp, checker, "INIT of shared memory")) return;
            count_mutations++;
        }
    });
    mutators.emplace_back([&] {   //  a reading session is initialized and de-initialized under its reader
        Response thr_resp;
        Api api(loader, restarted_session->getHandle());
        for (unsigned round = 0; (round < 10 * options.countSigns) && checker.passed(); round++) {
            if (!call_ok(api, request_init(true), thr_resp, checker, "INIT of a reading session")) return;
            if (!call_ok(api, request_method("DEINIT"), thr_resp, checker, "DEINIT of a reading session")) return;
            count_mutations++;
        }
    });
    for (auto& it : mutators) it.join();
    stop = true;
    for (auto& it : readers) it.join();
    checker.check(count_reads > 0, "no successful read");
    checker.check(count_mutations > 0, "no mutation");
    printf("    (%u reads, %u reads hit an item being replaced, %u reads hit the shared memory being re-loaded, %u mutations)\n",
        (unsigned)count_reads, (unsigned)count_missing, (unsigned)count_reloading, (unsigned)count_mutations);
    //  the CRLs used by the storm are the first ones of the directory and the certificate was removed again
    checker.check(list_crls_count(memory_api, checker, "LIST_CRLS") == options.countCrls, "CRL count changed after the storm");
    if (call_ok(memory_api, request_method("LIST_CERTS"), resp, checker, "LIST_CERTS")) {
        checker.check(json_array_get_count(json_object_get_array(resp.result, "certIds")) == 6, "certificate count changed after the storm");
    }
    memory_api.call(request_method("DEINIT"));
    checker.report("shared memory: readers in sessions vs deletions, re-loads and session restarts");
    return checker.passed();
}


//  uapki_session_shared_memory_process accepts the cache methods only: every other method of the library
//  is rejected with NOT_ALLOWED before anything is executed
static bool test_shared_memory_whitelist (
        UapkiSessionLoader& loader,
        const SharedMemorySetup& setup
)
{
    static const char* ALL_METHODS[] = {
        "VERSION", "INIT", "DEINIT", "PROVIDERS", "STORAGES", "STORAGE_INFO", "OPEN", "CLOSE", "KEYS", "SELECT_KEY",
        "CREATE_KEY", "DELETE_KEY", "GET_CSR", "CHANGE_PASSWORD", "INIT_KEY_USAGE", "SIGN", "VERIFY", "BUILD_CMS_2PASS", "BUILD_XADES_2PASS", "AUGMENT_XADES",
        "BUILD_CSR_2PASS", "ADD_CERT", "CERT_INFO", "GET_CERT", "LIST_CERTS", "REMOVE_CERT", "VERIFY_CERT", "ADD_CRL",
        "CRL_INFO", "LIST_CRLS", "REMOVE_CRL", "DECRYPT", "ENCRYPT", "RANDOM_BYTES", "CERT_STATUS_BY_OCSP", "DIGEST",
        "VERIFY_CSR", "GENERATE_CERTBUNDLE", "MODIFY_CMS", "ASN1_DECODE", "ASN1_ENCODE",
    };
    static const char* ALLOWED_METHODS[] = {
        "VERSION", "INIT", "DEINIT", "ADD_CERT", "CERT_INFO", "GET_CERT", "LIST_CERTS", "REMOVE_CERT",
        "ADD_CRL", "CRL_INFO", "LIST_CRLS", "REMOVE_CRL",
    };
    Checker checker;
    Response resp;
    UapkiSharedMemory memory(loader);
    Api memory_api(loader, memory.getHandle());

    checker.check(memory.isCreated(), "shared memory not created");
    call_ok(memory_api, request_init_caches(setup.certDir, setup.crlDir), resp, checker, "shared memory INIT");
    for (const char* method : ALL_METHODS) {
        bool allowed = false;
        for (const char* it : ALLOWED_METHODS) allowed = allowed || (strcmp(it, method) == 0);
        if ((strcmp(method, "INIT") == 0) || (strcmp(method, "DEINIT") == 0)) continue;

        const bool called = memory_api.call(request_method(method), resp);
        checker.check(called, string("no response for ") + method);
        if (allowed) {
            checker.check(called && (resp.errorCode != ERR_NOT_ALLOWED), string(method) + " must be available on the shared memory");
        }
        else {
            checker.check(called && (resp.errorCode == ERR_NOT_ALLOWED), string(method) + " must be rejected on the shared memory: " + to_string(resp.errorCode));
        }
    }
    //  an unknown method is still reported as unknown, not as forbidden
    const bool called = memory_api.call(request_method("NO_SUCH_METHOD"), resp);
    checker.check(called && (resp.errorCode == 0x1004), "unknown method on the shared memory: " + to_string(resp.errorCode));
    call_ok(memory_api, request_method("DEINIT"), resp, checker, "DEINIT");
    checker.report("shared memory: only the cache methods are accepted by uapki_session_shared_memory_process");
    return checker.passed();
}

//  Concurrent writers on the shared memory itself (ADD_CRL, ADD_CERT from many threads) while sessions read it,
//  then concurrent removals: the caches must end up exactly as expected
static bool test_shared_memory_concurrent_writers (
        UapkiSessionLoader& loader,
        const Options& options,
        const SharedMemorySetup& setup
)
{
    Checker checker;
    Response resp;
    UapkiSharedMemory memory(loader);
    Api memory_api(loader, memory.getHandle());
    const unsigned count_writers = (options.countSessions < 2) ? 2 : options.countSessions;
    const size_t extras_per_writer = setup.extraCrlsB64.size() / count_writers;

    if (!call_ok(memory_api, request_init_caches(setup.certDir, setup.crlDir), resp, checker, "shared memory INIT")) {
        checker.report("shared memory concurrent writers");
        return false;
    }

    atomic<bool> stop(false);
    atomic<unsigned> count_reads(0);
    vector<thread> readers;
    for (unsigned t = 0; t < options.countSessions; t++) {
        readers.emplace_back([&] {
            UapkiSession session(loader);
            Api api(loader, session.getHandle(), memory.getHandle());
            Response thr_resp;
            while (!stop && checker.passed()) {
                if (!call_ok(api, request_list_crls(), thr_resp, checker, "LIST_CRLS")) break;
                if (!call_ok(api, request_method("LIST_CERTS"), thr_resp, checker, "LIST_CERTS")) break;
                count_reads++;
            }
        });
    }

    //  phase 1: every writer adds its own CRLs and the signer certificate (a duplicate for all but one writer)
    vector<vector<string>> crl_ids(count_writers);
    vector<thread> writers;
    for (unsigned w = 0; w < count_writers; w++) {
        writers.emplace_back([&, w] {
            Api api(loader, memory.getHandle());
            Response thr_resp;
            for (size_t i = w * extras_per_writer; i < (w + 1) * extras_per_writer; i++) {
                if (!call_ok(api, request_add_crl(setup.extraCrlsB64[i]), thr_resp, checker, "ADD_CRL")) return;
                checker.check(ParsonHelper::jsonObjectGetBoolean(thr_resp.result, "isUnique", false), "a new CRL was reported as known");
                crl_ids[w].push_back(thr_resp.resultString("crlId"));
            }
            call_ok(api, request_add_cert(options.signerCertB64), thr_resp, checker, "ADD_CERT");
        });
    }
    for (auto& it : writers) it.join();
    writers.clear();
    checker.check(list_crls_count(memory_api, checker, "LIST_CRLS") == options.countCrls + count_writers * extras_per_writer, "CRL count after concurrent adds");
    if (call_ok(memory_api, request_method("LIST_CERTS"), resp, checker, "LIST_CERTS")) {
        //  The 5 certificates of the test data, the test CRL root and the signer certificate
        checker.check(json_array_get_count(json_object_get_array(resp.result, "certIds")) == 7, "the same certificate added by every writer must be stored once");
    }

    //  phase 2: every writer removes what it added (exclusive access, serialized with the readers)
    for (unsigned w = 0; w < count_writers; w++) {
        writers.emplace_back([&, w] {
            Api api(loader, memory.getHandle());
            Response thr_resp;
            for (const string& crl_id : crl_ids[w]) {
                call_ok(api, request_remove_crl(crl_id), thr_resp, checker, "REMOVE_CRL");
            }
        });
    }
    for (auto& it : writers) it.join();
    stop = true;
    for (auto& it : readers) it.join();
    checker.check(list_crls_count(memory_api, checker, "LIST_CRLS") == options.countCrls, "CRL count after concurrent removals");
    checker.check(count_reads > 0, "no reads");
    printf("    (%u writers x %zu CRLs added and removed concurrently, %u reads meanwhile)\n", count_writers, extras_per_writer, (unsigned)count_reads);
    memory_api.call(request_method("DEINIT"));
    checker.report("shared memory: concurrent writers on the shared memory with sessions reading it");
    return checker.passed();
}

//  Invalid handles, the method whitelist of a shared memory, free while sessions use it
static bool test_shared_memory_lifecycle (
        UapkiSessionLoader& loader,
        const Options& options,
        const SharedMemorySetup& setup
)
{
    Checker checker;
    Response resp;
    bool called;
    UapkiSession session(loader);
    UAPKI_SESSION_SHARED_MEMORY* bogus = reinterpret_cast<UAPKI_SESSION_SHARED_MEMORY*>(&checker);
    UAPKI_SESSION_SHARED_MEMORY* as_memory = reinterpret_cast<UAPKI_SESSION_SHARED_MEMORY*>(session.getHandle());

    Api api_bogus(loader, session.getHandle(), bogus);
    called = api_bogus.call(request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SHARED_MEMORY), "invalid shared memory handle: " + to_string(resp.errorCode));
    Api api_session_as_memory(loader, session.getHandle(), as_memory);
    called = api_session_as_memory.call(request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SHARED_MEMORY), "a session handle was accepted as shared memory: " + to_string(resp.errorCode));
    Api api_memory_bogus(loader, bogus);
    called = api_memory_bogus.call(request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SHARED_MEMORY), "invalid handle in shared memory process: " + to_string(resp.errorCode));

    UAPKI_SESSION_SHARED_MEMORY* memory = loader.sharedMemoryCreate();
    Api memory_api(loader, memory);
    checker.check(memory != nullptr, "shared memory not created");
    called = memory_api.call(request_open("x.p12", "x", "RO"), resp);
    checker.check(called && (resp.errorCode == ERR_NOT_ALLOWED), "storage method allowed on shared memory: " + to_string(resp.errorCode));
    called = memory_api.call(request_method("VERSION"), resp);
    checker.check(called && resp.ok(), "VERSION on shared memory");
    const bool prepared = call_ok(memory_api, request_init_caches(setup.certDir, setup.crlDir), resp, checker, "shared memory INIT");

    if (prepared) {   //  free while sessions keep reading: calls in flight complete, later calls are rejected
        const unsigned count_workers = (options.countSessions < 2) ? 2 : options.countSessions;
        atomic<bool> freed(false);
        atomic<unsigned> count_ok(0), count_invalid(0), count_finished(0);
        vector<thread> workers;
        for (unsigned t = 0; t < count_workers; t++) {
            workers.emplace_back([&] {
                UapkiSession thr_session(loader);
                Api api(loader, thr_session.getHandle(), memory);
                Response thr_resp;
                //  Call until rejected: a fixed number of calls could all finish before the free on a slow runner
                const chrono::steady_clock::time_point deadline = chrono::steady_clock::now() + chrono::seconds(REJECT_TIMEOUT_S);
                while (chrono::steady_clock::now() < deadline) {
                    if (!api.call(request_list_crls(), thr_resp)) {
                        checker.fail("no response while the shared memory is being freed");
                        break;
                    }
                    if (thr_resp.ok()) {
                        count_ok++;
                    }
                    else if (thr_resp.errorCode == ERR_INVALID_SHARED_MEMORY) {
                        checker.check(freed, "INVALID_SHARED_MEMORY before the free");
                        count_invalid++;
                        break;
                    }
                    else {
                        checker.fail("unexpected error while the shared memory is being freed: " + thr_resp.error);
                        break;
                    }
                }
                count_finished++;
            });
        }
        while ((count_ok < 3 * count_workers) && (count_finished < count_workers)) this_thread::yield();
        freed = true;
        loader.sharedMemoryFree(memory);
        for (auto& it : workers) it.join();
        checker.check(count_invalid == count_workers, "not every worker was rejected after the free");
    }
    loader.sharedMemoryFree(memory);
    called = memory_api.call(request_method("VERSION"), resp);
    checker.check(called && (resp.errorCode == ERR_INVALID_SHARED_MEMORY), "freed shared memory still answers");
    checker.report("shared memory lifecycle: invalid handles, method whitelist, free during calls");
    return checker.passed();
}

static unsigned parse_number (const char* text, const unsigned minValue, const unsigned maxValue)
{
    char* end = nullptr;
    const unsigned long value = strtoul(text, &end, 10);
    if ((end == text) || (*end != '\0') || (value < minValue) || (value > maxValue)) return UINT_MAX;
    return (unsigned)value;
}

//  VERIFY of signatures with an archive-time-stamp of ETSI TS 101 733, 6.4.1 (id-aa-ets-archiveTimestampV2):
//  data/atsv2-attached.p7s and data/atsv2-detached.p7s (the content is data/test-fox.txt) are test signatures
//  made with OpenSSL by an own test CA, signer and TSA
static string request_verify (
        const string& signatureB64,
        const char* contentKey = nullptr,
        const string& contentValue = string()
)
{
    ParsonHelper json;
    json.create();
    json.setString("method", "VERIFY");
    JSON_Object* jo_params = json.setObject("parameters");
    json_object_dotset_string(jo_params, "signature.bytes", signatureB64.c_str());
    if (contentKey) {
        json_object_dotset_string(jo_params, (string("signature.") + contentKey).c_str(), contentValue.c_str());
    }
    string rv;
    json.serialize(rv);
    return rv;
}

static bool test_verify_archive_timestamp_v2 (
        UapkiSessionLoader& loader,
        const Options& options
)
{
    Checker checker;
    Response resp;
    const string sig_attached = read_file_base64("atsv2-attached.p7s");
    const string sig_detached = read_file_base64("atsv2-detached.p7s");
    const string content = read_file_base64("test-fox.txt");
    const string cache_dir = options.workDir + "/atsv2/";

    if (checker.check(!sig_attached.empty() && !sig_detached.empty() && !content.empty(), "the test signatures or test-fox.txt are not found in the current directory")) {
        (void)MAKE_DIR(cache_dir.c_str());
        UAPKI_SESSION* session = loader.sessionCreate();
        if (checker.check(session != nullptr, "uapki_session_create")) {
            Api api(loader, session);
            (void)call_ok(api, request_init_caches(cache_dir, cache_dir), resp, checker, "INIT");

            //  The expected state of the archive time-stamp of the first signature
            //  (the method returns the error met for the signature together with its report)
            const auto expect = [&](const string& request, const char* statusDigest, const char* status, const string& what) {
                if (!checker.check(api.call(request, resp) && (resp.result != nullptr), "VERIFY, " + what + ": no report, " + resp.error)) return;
                JSON_Object* jo_signinfo = json_array_get_object(json_object_get_array(resp.result, "signatureInfos"), 0);
                JSON_Object* jo_archivets = json_object_get_object(jo_signinfo, "archiveTS");
                checker.check(ParsonHelper::jsonObjectGetString(jo_archivets, "statusDigest") == string(statusDigest),
                    what + ": the message imprint of the archive time-stamp is " + ParsonHelper::jsonObjectGetString(jo_archivets, "statusDigest"));
                checker.check(ParsonHelper::jsonObjectGetString(jo_archivets, "statusSignature") == string("VALID"),
                    what + ": the signature of the archive time-stamp token is " + ParsonHelper::jsonObjectGetString(jo_archivets, "statusSignature"));
                checker.check(ParsonHelper::jsonObjectGetString(jo_signinfo, "status") == string(status),
                    what + ": the status is " + ParsonHelper::jsonObjectGetString(jo_signinfo, "status"));
            };
            expect(request_verify(sig_attached), "VALID", "TOTAL-VALID", "attached");
            expect(request_verify(sig_detached, "content", content), "VALID", "TOTAL-VALID", "detached, the content as bytes");
            expect(request_verify(sig_detached, "file", "test-fox.txt"), "VALID", "TOTAL-VALID", "detached, the content as a file");
            //  Without the content the message imprint is not computed; another content - it does not match
            expect(request_verify(sig_detached), "FAILED", "INDETERMINATE", "detached, without the content");
            expect(request_verify(sig_detached, "content", sig_detached), "INVALID", "TOTAL-FAILED", "detached, another content");

            //  Another content: TOTAL-FAILED whatever the certificates, so their chain is not built (EN 319 102-1,
            //  5.3.4 5)); the best signature time is still the validation time (5.5.4 1)), not 0 (1970)
            if (checker.check(api.call(request_verify(sig_detached, "content", sig_detached), resp) && (resp.result != nullptr), "VERIFY, another content: no report")) {
                JSON_Object* jo_signinfo = json_array_get_object(json_object_get_array(resp.result, "signatureInfos"), 0);
                const string s_besttime = ParsonHelper::jsonObjectGetString(jo_signinfo, "bestSignatureTime");
                checker.check(!s_besttime.empty() && (s_besttime.compare(0, 4, "1970") != 0),
                    "another content: the best signature time is " + s_besttime);
                checker.check(json_array_get_count(json_object_get_array(jo_signinfo, "certificateChain")) == 0,
                    "another content: the chain of the certificates is built");
                checker.check(json_array_get_count(json_object_get_array(jo_signinfo, "expectedCerts")) == 0,
                    "another content: certificates of the chain are looked for");
            }

            (void)api.call(request_method("DEINIT"));
            loader.sessionFree(session);
        }
        (void)REMOVE_DIR(cache_dir.c_str());
    }

    checker.report("VERIFY: archive-time-stamp of TS 101 733 (id-aa-ets-archiveTimestampV2), attached and detached");
    return checker.passed();
}

//  VERIFY with the validation type FULL-ETSI: the report of ETSI TS 119 102-2 with the status indications of
//  ETSI EN 319 102-1 and the validation policy. Offline, with the test signatures of data/ (their root is not
//  trusted and the status of their certificates is not available: the signature is INDETERMINATE)
static bool test_verify_full_etsi (
        UapkiSessionLoader& loader,
        const Options& options
)
{
    Checker checker;
    Response resp;
    const string sig_attached = read_file_base64("atsv2-attached.p7s");
    const string sig_detached = read_file_base64("atsv2-detached.p7s");
    const string content = read_file_base64("test-fox.txt");
    const string cache_dir = options.workDir + "/full-etsi/";

    if (checker.check(!sig_attached.empty() && !sig_detached.empty() && !content.empty(), "the test signatures or test-fox.txt are not found in the current directory")) {
        (void)MAKE_DIR(cache_dir.c_str());
        UAPKI_SESSION* session = loader.sessionCreate();
        if (checker.check(session != nullptr, "uapki_session_create")) {
            Api api(loader, session);
            (void)call_ok(api, request_init_caches(cache_dir, cache_dir), resp, checker, "INIT");

            //  policy: nullptr - not given; a name; or a JSON object
            const auto request = [&](const string& signature, const string& contentB64, const char* policy, const bool policyIsObject) -> string {
                ParsonHelper json;
                json.create();
                json.setString("method", "VERIFY");
                JSON_Object* jo_params = json.setObject("parameters");
                json_object_dotset_string(jo_params, "signature.bytes", signature.c_str());
                if (!contentB64.empty()) {
                    json_object_dotset_string(jo_params, "signature.content", contentB64.c_str());
                }
                json_object_dotset_string(jo_params, "options.validationType", "FULL-ETSI");
                if (policy && policyIsObject) {
                    json_object_dotset_value(jo_params, "options.validationPolicy", json_parse_string(policy));
                }
                else if (policy) {
                    json_object_dotset_string(jo_params, "options.validationPolicy", policy);
                }
                string rv;
                json.serialize(rv);
                return rv;
            };
            const auto has_string = [](JSON_Array* ja, const char* value) -> bool {
                for (size_t i = 0; i < json_array_get_count(ja); i++) {
                    const char* s_item = json_array_get_string(ja, i);
                    if (s_item && (string(s_item) == value)) return true;
                }
                return false;
            };
            //  The report of the first signature: the indication, a sub-indication it must have (nullptr - none),
            //  the name of the policy; returns the report (nullptr if absent)
            const auto expect = [&](const string& req, const char* indication, const char* subIndication, const char* policyName, const string& what) -> JSON_Object* {
                if (!checker.check(api.call(req, resp), what + ": no response")) return nullptr;
                if (!checker.check(resp.ok(), what + ": the method returned " + resp.error)) return nullptr;
                JSON_Object* jo_report = json_array_get_object(json_object_get_array(resp.result, "signatureValidationReports"), 0);
                if (!checker.check(jo_report != nullptr, what + ": no report of the signature")) return nullptr;
                JSON_Object* jo_status = json_object_get_object(jo_report, "signatureValidationStatus");
                checker.check(ParsonHelper::jsonObjectGetString(jo_status, "mainIndication") == string(indication),
                    what + ": the indication is " + ParsonHelper::jsonObjectGetString(jo_status, "mainIndication"));
                if (subIndication) {
                    checker.check(has_string(json_object_get_array(jo_status, "subIndications"), subIndication),
                        what + ": no sub-indication " + subIndication);
                }
                const string s_policy = ParsonHelper::jsonObjectGetString(
                    json_object_dotget_object(jo_report, "validationConstraintsEvaluationReport.signatureValidationPolicy"), "policyName");
                checker.check(s_policy == string(policyName), what + ": the policy is " + s_policy);
                return jo_report;
            };
            //  The status of a constraint of the report ("" if the constraint is absent or not applied)
            const auto constraint_status = [](JSON_Object* joReport, const char* id) -> string {
                JSON_Array* ja_constraints = json_object_dotget_array(joReport, "validationConstraintsEvaluationReport.validationConstraints");
                for (size_t i = 0; i < json_array_get_count(ja_constraints); i++) {
                    JSON_Object* jo_constraint = json_array_get_object(ja_constraints, i);
                    if (ParsonHelper::jsonObjectGetString(jo_constraint, "validationConstraintIdentifier") == string(id)) {
                        return ParsonHelper::jsonObjectGetString(json_object_get_object(jo_constraint, "validationStatus"), "mainIndication");
                    }
                }
                return string();
            };

            //  The signature and its content are intact; the chain does not end in a trusted root
            JSON_Object* jo_report = expect(request(sig_attached, string(), nullptr, false),
                "INDETERMINATE", "NO_CERTIFICATE_CHAIN_FOUND", "UkraineDefault", "attached");
            if (jo_report) {
                checker.check(constraint_status(jo_report, "cryptographicVerification") == "PASSED",
                    "attached: cryptographicVerification is " + constraint_status(jo_report, "cryptographicVerification"));
                checker.check(constraint_status(jo_report, "x509CertificateValidation") == "INDETERMINATE",
                    "attached: x509CertificateValidation is " + constraint_status(jo_report, "x509CertificateValidation"));
                checker.check(ParsonHelper::jsonObjectGetString(json_object_get_object(jo_report, "signatureValidationProcess"), "signatureValidationProcessId") == string("LTA"),
                    "attached: the validation process is not LTA");
                checker.check(json_object_dotget_string(jo_report, "signatureIdentifier.digestAlgAndValue.digestValue") != nullptr,
                    "attached: no hash in signatureIdentifier");
                checker.check(json_object_dotget_string(jo_report, "validationTimeInfo.bestSignatureTime.poeObject") == nullptr,
                    "attached: the best signature time is proven by a time-stamp of a TSA that is not trusted");
                checker.check(!ParsonHelper::jsonObjectHasValue(jo_report, "signatureQuality"), "attached: the quality of a signature that did not pass");
                checker.check(json_array_get_count(json_object_get_array(jo_report, "timeStamps")) > 0, "attached: no time-stamps in the report");
                checker.check(json_array_get_count(json_object_get_array(resp.result, "signatureValidationObjects")) > 0, "attached: no validation objects");
                checker.check(!ParsonHelper::jsonObjectHasValue(resp.result, "signatureInfos"), "attached: the result of the other validation types is present");
            }

            //  The content: another one - the hash does not match; none - there is nothing to compare with
            (void)expect(request(sig_detached, content, nullptr, false), "INDETERMINATE", "NO_CERTIFICATE_CHAIN_FOUND", "UkraineDefault", "detached");
            jo_report = expect(request(sig_detached, sig_detached, nullptr, false), "TOTAL-FAILED", "HASH_FAILURE", "UkraineDefault", "detached, another content");
            if (jo_report) {
                checker.check(constraint_status(jo_report, "cryptographicVerification") == "FAILED",
                    "detached, another content: cryptographicVerification is " + constraint_status(jo_report, "cryptographicVerification"));
                //  The certificates are not validated for a signature that failed the cryptographic verification
                checker.check(constraint_status(jo_report, "x509CertificateValidation").empty(),
                    "detached, another content: x509CertificateValidation is " + constraint_status(jo_report, "x509CertificateValidation"));
            }
            (void)expect(request(sig_detached, string(), nullptr, false), "INDETERMINATE", "SIGNED_DATA_NOT_FOUND", "UkraineDefault", "detached, without the content");

            //  The validation policy: by name, by values; what the library does not know is refused
            (void)expect(request(sig_attached, string(), "UkraineDefault", false), "INDETERMINATE", nullptr, "UkraineDefault", "the policy UkraineDefault");
            (void)expect(request(sig_attached, string(), "EtsiStrict", false), "INDETERMINATE", nullptr, "EtsiStrict", "the policy EtsiStrict");
            jo_report = expect(request(sig_attached, string(), "{\"basedOn\":\"EtsiStrict\",\"revocationFreshness\":3600}", true),
                "INDETERMINATE", nullptr, "custom", "a custom policy");
            if (jo_report) {
                checker.check(string(json_object_dotget_string(jo_report, "validationConstraintsEvaluationReport.signatureValidationPolicy.basedOn")
                    ? json_object_dotget_string(jo_report, "validationConstraintsEvaluationReport.signatureValidationPolicy.basedOn") : "") == "EtsiStrict",
                    "a custom policy: basedOn is not EtsiStrict");
            }
            for (const auto& it : vector<pair<const char*, bool>>{
                { "Unknown", false }, { "{\"unknownField\":true}", true }, { "{\"basedOn\":\"Unknown\"}", true },
                { "{\"revocationFreshness\":-1}", true }, { "{\"tsaExtendedKeyUsage\":\"other\"}", true }
            }) {
                checker.check(api.call(request(sig_attached, string(), it.first, it.second), resp) && (resp.errorCode == ERR_INVALID_PARAMETER),
                    string("the policy ") + it.first + ": expected INVALID_PARAMETER, got " + resp.error);
            }

            (void)api.call(request_method("DEINIT"));
            loader.sessionFree(session);
        }
        (void)REMOVE_DIR(cache_dir.c_str());
    }

    checker.report("VERIFY: the validation type FULL-ETSI, the report and the validation policy");
    return checker.passed();
}

//  The best signature time of a signature with time-stamps: proven by a time-stamp when the root of its TSA is trusted,
//  the validation time when it is not (ETSI EN 319 102-1, 5.5.4, step 3 b))
static bool test_verify_signature_time (
        UapkiSessionLoader& loader,
        const Options& options
)
{
    Checker checker;
    Response resp;
    const string signature = read_file_base64("pki/signatures/dstu4145-m257-cades-b-lta.p7s");
    const string root_cert = read_file_base64(options.certDir + "root.cer");

    if (checker.check(!signature.empty() && !root_cert.empty(), "the test signature or the root of the test CA is not found")) {
        for (const bool is_trusted : { true, false }) {
            const string what = is_trusted ? "the root is trusted" : "the root is not trusted";
            UAPKI_SESSION* session = loader.sessionCreate();
            if (!checker.check(session != nullptr, "uapki_session_create")) break;
            Api api(loader, session);
            const string req_init = string("{\"method\":\"INIT\",\"parameters\":{\"offline\":true,\"certCache\":{\"path\":\"\",\"trustedCerts\":[")
                + (is_trusted ? "\"" + root_cert + "\"" : string()) + "]},\"crlCache\":{\"path\":\"\"}"
                + (self_test_done ? ",\"skipSelfTest\":true" : "") + "}}";
            const string req_verify = "{\"method\":\"VERIFY\",\"parameters\":{\"signature\":{\"bytes\":\"" + signature + "\"},\"options\":{\"validationType\":\"FULL-ETSI\"}}}";
            if (call_ok(api, req_init, resp, checker, "INIT") && checker.check(api.call(req_verify, resp), what + ": no response")) {
                JSON_Object* jo_report = json_array_get_object(json_object_get_array(resp.result, "signatureValidationReports"), 0);
                const char* s_status = json_object_dotget_string(jo_report, "signatureValidationStatus.mainIndication");
                const bool is_proven = (json_object_dotget_string(jo_report, "validationTimeInfo.bestSignatureTime.poeObject") != nullptr);
                checker.check(s_status && (string(s_status) == (is_trusted ? "TOTAL-PASSED" : "INDETERMINATE")), what + ": the indication is " + (s_status ? s_status : "absent"));
                checker.check(is_proven == is_trusted, what + ": the best signature time is " + (is_proven ? "" : "not ") + "proven by a time-stamp");
            }
            (void)api.call(request_method("DEINIT"));
            loader.sessionFree(session);
        }
    }

    checker.report("VERIFY: the signature time is proven only by a time-stamp of a trusted TSA");
    return checker.passed();
}

//  ADD_TRUST_LIST: the test trusted lists of data/pki/trust-lists (signed by the key trust-list-signer of the test CA)
//  name the certificates of the test CA as trust services. trust-list.xml - sequence number 2;
//  trust-list-old.xml - 1; trust-list-withdrawn.xml - 3, the service of the CA is withdrawn
static bool test_trust_list (
        UapkiSessionLoader& loader,
        const Options& options
)
{
    Checker checker;
    Response resp;
    const string DIR_LISTS = "pki/trust-lists/";
    const string signer_cert = read_file_base64(options.certDir + "trust-list-signer.cer");
    const string list = read_file_base64(DIR_LISTS + "trust-list.xml");
    const string list_old = read_file_base64(DIR_LISTS + "trust-list-old.xml");
    const string list_withdrawn = read_file_base64(DIR_LISTS + "trust-list-withdrawn.xml");
    const string ca_cert = read_file_base64(options.certDir + "ca-dstu.cer");
    const string tsa_cert = read_file_base64(options.certDir + "tsa.cer");
    const string lists_dir = options.workDir + "/trust-lists/";
    string list_text;
    {
        FILE* f = fopen((DIR_LISTS + "trust-list.xml").c_str(), "rb");
        if (f) {
            char buf[4096];
            size_t len;
            while ((len = fread(buf, 1, sizeof(buf), f)) > 0) list_text.append(buf, len);
            fclose(f);
        }
    }

    const bool has_data = !signer_cert.empty() && !list.empty() && !list_old.empty() && !list_withdrawn.empty() && !ca_cert.empty() && !tsa_cert.empty() && !list_text.empty();
    if (!checker.check(has_data, "the test trusted lists (pki/trust-lists, in the current directory) or the certificates (in the directory of --cert) are not found")) {
        checker.report("ADD_TRUST_LIST: trusted lists");
        return checker.passed();
    }

    //  INIT: the signers of trusted lists and the directory of the lists (none if empty)
    const auto request_init_lists = [&](const bool withSigner, const string& dir) -> string {
        ParsonHelper json;
        json.create();
        json.setString("method", "INIT");
        JSON_Object* jo_params = json.setObject("parameters");
        json_object_set_boolean(jo_params, "offline", true);
        if (!dir.empty()) {
            json_object_dotset_string(jo_params, "trustListCache.path", dir.c_str());
        }
        json_object_dotset_value(jo_params, "trustListCache.trustListSignerCerts", json_value_init_array());
        if (withSigner) {
            json_array_append_string(json_object_dotget_array(jo_params, "trustListCache.trustListSignerCerts"), signer_cert.c_str());
        }
        set_skip_self_test(jo_params);
        string rv;
        json.serialize(rv);
        return rv;
    };
    const auto request_one = [](const char* method, const char* key, const string& value) -> string {
        ParsonHelper json;
        json.create();
        json.setString("method", method);
        json_object_set_string(json.setObject("parameters"), key, value.c_str());
        string rv;
        json.serialize(rv);
        return rv;
    };
    const auto expect_error = [&](Api& api, const string& req, const int errorCode, const string& what) {
        const bool called = api.call(req, resp);
        checker.check(called && (resp.errorCode == errorCode), what + ": " + to_string(resp.errorCode) + " " + resp.error);
    };
    //  CERT_INFO of a certificate: trusted, the type of its first trust service ("" - none)
    const auto expect_cert = [&](Api& api, const string& cert, const bool trusted, const char* serviceType, const string& what) {
        if (!call_ok(api, request_one("CERT_INFO", "bytes", cert), resp, checker, what + ": CERT_INFO")) return;
        checker.check(ParsonHelper::jsonObjectGetBoolean(resp.result, "trusted", !trusted) == trusted, what + ": trusted is not " + (trusted ? "true" : "false"));
        JSON_Object* jo_service = json_array_get_object(json_object_get_array(resp.result, "trustServices"), 0);
        checker.check(ParsonHelper::jsonObjectGetString(jo_service, "type") == string(serviceType),
            what + ": the service type is '" + ParsonHelper::jsonObjectGetString(jo_service, "type") + "'");
    };

    //  The directory of the lists is cleared by listing: a kept list is named by its identifier
    const auto clear_lists_dir = [&](void) {
        for (const string& name : list_dir(lists_dir)) {
            remove((lists_dir + name).c_str());
        }
        (void)REMOVE_DIR(lists_dir.c_str());
    };
    clear_lists_dir();
    (void)MAKE_DIR(lists_dir.c_str());

    {   //  A session of its own
        UapkiSession session(loader), session_next(loader), session_nosigner(loader);
        Api api(loader, session.getHandle()), api_next(loader, session_next.getHandle()), api_nosigner(loader, session_nosigner.getHandle());
        checker.check(session.isCreated() && session_next.isCreated() && session_nosigner.isCreated(), "sessions not created");

        if (call_ok(api, request_init_lists(true, lists_dir), resp, checker, "INIT with the signer and the directory")) {
            checker.check(json_object_dotget_number(resp.result, "trustListCache.countLists") == 0, "the directory of the lists is not empty");
        }
        //  A repeated INIT changes nothing and tells the parameters of the INIT that was done
        {
            const bool called = api.call(request_init_lists(false, string()), resp);
            checker.check(called && (resp.errorCode == ERR_ALREADY_INITIALIZED), "a repeated INIT: " + to_string(resp.errorCode));
            const char* s_path = json_object_dotget_string(resp.result, "parameters.trustListCache.path");
            checker.check(s_path && (lists_dir == s_path),
                "a repeated INIT does not tell the directory of the lists it was initialized with");
            checker.check(json_array_get_count(json_object_dotget_array(resp.result, "parameters.trustListCache.trustListSignerCerts")) == 1,
                "a repeated INIT does not tell the signers of lists it was initialized with");
            checker.check(json_object_dotget_boolean(resp.result, "parameters.offline") == 1, "a repeated INIT does not tell the offline mode");
        }
        expect_cert(api, signer_cert, false, "", "the signer of lists");
        checker.check(ParsonHelper::jsonObjectGetBoolean(resp.result, "trustListSigner", false), "the signer of lists has no trustListSigner");
        expect_cert(api, ca_cert, false, "", "the CA before the list");

        if (call_ok(api, request_one("ADD_TRUST_LIST", "bytes", list), resp, checker, "ADD_TRUST_LIST")) {
            checker.check(json_object_get_number(resp.result, "sequenceNumber") == 2, "the sequence number is not 2");
            checker.check(json_object_get_number(resp.result, "countServices") == 4, "the number of services is not 4");
            checker.check(json_object_get_number(resp.result, "countTrustedCerts") == 4, "the number of trusted certificates is not 4");
            checker.check(ParsonHelper::jsonObjectGetString(resp.result, "territory") == string("UA"), "the territory is not UA");
            checker.check(ParsonHelper::jsonObjectGetBoolean(resp.result, "stored", false), "the list is not stored");
            checker.check(json_array_get_count(json_object_get_array(resp.result, "warnings")) == 0, "warnings about the signer certificate");
        }
        expect_cert(api, ca_cert, true, "National-CA/QC", "the CA of the list");
        expect_cert(api, tsa_cert, true, "National-TSA/QTST", "the TSA of the list");
        (void)call_ok(api, request_one("ADD_TRUST_LIST", "text", list_text), resp, checker, "ADD_TRUST_LIST as text");

        //  Refused: an older list, a changed list, not a list
        expect_error(api, request_one("ADD_TRUST_LIST", "bytes", list_old), ERR_TRUST_LIST_OBSOLETE, "a list with a smaller sequence number");
        {
            string changed = list_text;
            const size_t pos = changed.find("/Svcstatus/granted");
            if (checker.check(pos != string::npos, "no granted service in the test list")) {
                changed.replace(pos, 18, "/Svcstatus/grantee");
                expect_error(api, request_one("ADD_TRUST_LIST", "text", changed), ERR_TRUST_LIST_VERIFY_FAILED, "a changed list");
            }
        }
        expect_error(api, request_one("ADD_TRUST_LIST", "text", "not a list"), ERR_TRUST_LIST_INVALID, "not an XML document");
        expect_error(api, request_method("ADD_TRUST_LIST"), ERR_INVALID_PARAMETER, "no list");
        expect_cert(api, ca_cert, true, "National-CA/QC", "the CA after the refused lists");

        //  The next INIT reads the kept list
        if (call_ok(api_next, request_init_lists(true, lists_dir), resp, checker, "INIT of the next session")) {
            checker.check(json_object_dotget_number(resp.result, "trustListCache.countLists") == 1, "the kept list is not applied");
            checker.check(json_object_dotget_number(resp.result, "trustListCache.countRefusedLists") == 0, "the kept list is refused");
        }
        expect_cert(api_next, ca_cert, true, "National-CA/QC", "the CA in the next session");

        //  A newer list withdraws the service of the CA: its history stays, the trust does not
        if (call_ok(api, request_one("ADD_TRUST_LIST", "bytes", list_withdrawn), resp, checker, "ADD_TRUST_LIST of a newer list")) {
            checker.check(json_object_get_number(resp.result, "countTrustedCerts") == 3, "the number of trusted certificates is not 3");
        }
        expect_cert(api, ca_cert, false, "National-CA/QC", "the CA of a withdrawn service");
        checker.check(json_array_get_count(json_object_dotget_array(resp.result, "trustServices")) == 1, "the services of the previous version of the list stay");
        expect_cert(api, tsa_cert, true, "National-TSA/QTST", "the TSA after the newer list");

        //  Without the signer: the list is not accepted, the kept one is refused
        if (call_ok(api_nosigner, request_init_lists(false, lists_dir), resp, checker, "INIT without the signer")) {
            checker.check(json_object_dotget_number(resp.result, "trustListCache.countRefusedLists") == 1, "the kept list is not refused without the signer");
        }
        expect_error(api_nosigner, request_one("ADD_TRUST_LIST", "bytes", list_withdrawn), ERR_TRUST_LIST_SIGNER_NOT_TRUSTED, "a list of a signer that is not given");
        expect_cert(api_nosigner, ca_cert, false, "", "the CA without the list");
    }

    {   //  With a shared memory the list a session adds is for every session
        UapkiSharedMemory memory(loader);
        UapkiSession session_a(loader), session_b(loader);
        Api memory_api(loader, memory.getHandle());
        Api api_a(loader, session_a.getHandle(), memory.getHandle()), api_b(loader, session_b.getHandle(), memory.getHandle());
        checker.check(memory.isCreated() && session_a.isCreated() && session_b.isCreated(), "shared memory objects not created");
        (void)call_ok(memory_api, request_init_lists(true, string()), resp, checker, "INIT of the shared memory");
        (void)call_ok(api_a, request_init_lists(false, string()), resp, checker, "INIT A");
        (void)call_ok(api_b, request_init_lists(false, string()), resp, checker, "INIT B");
        if (call_ok(api_a, request_one("ADD_TRUST_LIST", "bytes", list), resp, checker, "ADD_TRUST_LIST in A")) {
            checker.check(!ParsonHelper::jsonObjectGetBoolean(resp.result, "stored", true), "the list is stored without a directory");
        }
        expect_cert(api_b, ca_cert, true, "National-CA/QC", "the CA in B");
        expect_cert(memory_api, ca_cert, true, "National-CA/QC", "the CA in the shared memory");
    }

    clear_lists_dir();
    checker.report("ADD_TRUST_LIST: trusted lists, their signers, the directory of the lists, sessions with a shared memory");
    return checker.passed();
}

//  BUILD_CMS_2PASS: the signed attributes of the first pass are signed apart from the method (here by SIGN with
//  the format RAW), the second pass builds the signature. Offline, with the storage and the certificate of the
//  options. The content time-stamp is not required by any format: it is asked by includeContentTS of the first pass
static bool test_build_cms_2pass (
        UapkiSessionLoader& loader,
        const Options& options
)
{
    Checker checker;
    Response resp;
    UAPKI_SESSION* session = loader.sessionCreate();

    if (checker.check(session != nullptr, "uapki_session_create")) {
        Api api(loader, session);
        string cert_id, key_id, sign_algo, digest_algo, message_digest;

        bool ok = call_ok(api, request_init(true), resp, checker, "INIT");
        if (ok && (ok = call_ok(api, request_add_cert(options.signerCertB64), resp, checker, "ADD_CERT"))) {
            cert_id = ParsonHelper::jsonObjectGetString(json_array_get_object(json_object_get_array(resp.result, "added"), 0), "certId");
        }
        ok = ok && call_ok(api, request_open(options.storage, options.password, "RO"), resp, checker, "OPEN");
        if (ok && (ok = call_ok(api, request_method("KEYS"), resp, checker, "KEYS"))) {
            JSON_Object* jo_key = json_array_get_object(json_object_get_array(resp.result, "keys"), 0);
            key_id = ParsonHelper::jsonObjectGetString(jo_key, "id");
            sign_algo = ParsonHelper::jsonArrayGetString(json_object_get_array(jo_key, "signAlgo"), 0);
        }
        ok = ok && call_ok(api, request_select_key(key_id), resp, checker, "SELECT_KEY");
        //  The hash of the content by the hash algorithm of the signature algorithm
        if (ok && (ok = call_ok(api,
            string("{\"method\":\"DIGEST\",\"parameters\":{\"signAlgo\":\"") + sign_algo + "\",\"bytes\":\"" + DATA_TBS_B64 + "\"}}",
            resp, checker, "DIGEST"
        ))) {
            digest_algo = resp.resultString("hashAlgo");
            message_digest = resp.resultString("bytes");
        }
        ok = ok && checker.check(!cert_id.empty() && !sign_algo.empty() && !digest_algo.empty() && !message_digest.empty(),
            "the certificate id, the algorithms or the hash of the content are not obtained");

        //  The first pass; an empty string - the method failed (resp has the error)
        const auto step1 = [&](const bool cades, const bool signingCert, const bool contentTs) -> string {
            ParsonHelper json;
            json.create();
            json.setString("method", "BUILD_CMS_2PASS");
            JSON_Object* jo_step1 = json_object_dotget_object(json.rootObject(), "parameters.step1");
            if (!jo_step1) {
                json_object_dotset_value(json.rootObject(), "parameters.step1", json_value_init_object());
                jo_step1 = json_object_dotget_object(json.rootObject(), "parameters.step1");
            }
            json_object_set_string(jo_step1, "digestAlgo", digest_algo.c_str());
            json_object_set_string(jo_step1, "messageDigest", message_digest.c_str());
            json_object_set_boolean(jo_step1, "includeTime", 1);
            if (cades) {
                json_object_set_string(jo_step1, "certId", cert_id.c_str());
                json_object_set_boolean(jo_step1, "includeSigningCert", signingCert ? 1 : 0);
            }
            if (contentTs) {
                json_object_set_boolean(jo_step1, "includeContentTS", 1);
            }
            string request;
            json.serialize(request);
            if (!api.call(request, resp) || !resp.ok()) return string();
            return ParsonHelper::jsonObjectGetString(json_object_get_object(resp.result, "step1"), "bytes");
        };
        //  The signature of the signed attributes by the key of the storage
        const auto sign_raw = [&](const string& attrs) -> string {
            const string request = string("{\"method\":\"SIGN\",\"parameters\":{\"signParams\":{\"signatureFormat\":\"RAW\",\"signAlgo\":\"")
                + sign_algo + "\"},\"dataTbs\":[{\"id\":\"attrs\",\"bytes\":\"" + attrs + "\"}]}}";
            if (!call_ok(api, request, resp, checker, "SIGN of the signed attributes (RAW)")) return string();
            return resp.signatureBytes();
        };
        //  The second pass; returns the error code, the signature is in signature
        const auto step2 = [&](const string& attrs, const string& signValue, const char* format, const bool cades, string& signature) -> int {
            ParsonHelper json;
            json.create();
            json.setString("method", "BUILD_CMS_2PASS");
            json_object_dotset_value(json.rootObject(), "parameters.step2", json_value_init_object());
            JSON_Object* jo_step2 = json_object_dotget_object(json.rootObject(), "parameters.step2");
            json_object_set_string(jo_step2, "bytes", attrs.c_str());
            json_object_set_string(jo_step2, "signatureFormat", format);
            json_object_set_string(jo_step2, "signAlgo", sign_algo.c_str());
            json_object_set_string(jo_step2, "signBytes", signValue.c_str());
            json_object_set_string(jo_step2, "digestAlgo", digest_algo.c_str());
            json_object_set_string(jo_step2, "contentBytes", DATA_TBS_B64);
            if (cades) {
                json_object_set_string(jo_step2, "certId", cert_id.c_str());
                json_object_set_boolean(jo_step2, "includeCert", 1);
                //  The certificate of the test storage may be expired: its status is not the subject of this test
                json_object_dotset_boolean(jo_step2, "options.ignoreCertStatus", 1);
            }
            else {
                json_object_set_string(jo_step2, "keyId", key_id.c_str());
            }
            string request;
            json.serialize(request);
            signature.clear();
            if (!api.call(request, resp)) return -1;
            if (resp.ok()) {
                signature = ParsonHelper::jsonObjectGetString(json_object_get_object(resp.result, "step2"), "bytes");
            }
            return resp.errorCode;
        };
        //  The signature built is a valid one of the format, without a content time-stamp
        const auto expect_signature = [&](const string& signature, const char* format, const string& what) {
            if (!checker.check(api.call(request_verify(signature), resp) && (resp.result != nullptr), what + ": VERIFY, " + resp.error)) return;
            JSON_Object* jo_signinfo = json_array_get_object(json_object_get_array(resp.result, "signatureInfos"), 0);
            checker.check(ParsonHelper::jsonObjectGetString(jo_signinfo, "signatureFormat") == string(format),
                what + ": the format is " + ParsonHelper::jsonObjectGetString(jo_signinfo, "signatureFormat"));
            checker.check(ParsonHelper::jsonObjectGetString(jo_signinfo, "statusSignature") == string("VALID"),
                what + ": the signature is " + ParsonHelper::jsonObjectGetString(jo_signinfo, "statusSignature"));
            checker.check(ParsonHelper::jsonObjectGetString(jo_signinfo, "statusMessageDigest") == string("VALID"),
                what + ": the message digest is " + ParsonHelper::jsonObjectGetString(jo_signinfo, "statusMessageDigest"));
            checker.check(!ParsonHelper::jsonObjectHasValue(jo_signinfo, "contentTS"), what + ": a content time-stamp is present");
        };

        if (ok) {
            string attrs, sign_value, signature;

            //  CAdES-BES
            attrs = step1(true, true, false);
            if (checker.check(!attrs.empty(), "step1 for CAdES-BES: " + resp.error)) {
                sign_value = sign_raw(attrs);
                if (!sign_value.empty() && checker.check(step2(attrs, sign_value, "CAdES-BES", true, signature) == 0, "step2 for CAdES-BES: " + resp.error)) {
                    expect_signature(signature, "CAdES-BES", "CAdES-BES");
                }
                //  The same signed attributes without a content time-stamp are accepted for a format with
                //  time-stamps: offline the method stops at the signature time-stamp, not at the attributes
                if (!sign_value.empty()) {
                    checker.check(step2(attrs, sign_value, "CAdES-T", true, signature) == ERR_OFFLINE_MODE,
                        "step2 for CAdES-T offline: expected OFFLINE_MODE, got " + resp.error);
                }
            }

            //  CMS: the signer by the key identifier, no certificate
            attrs = step1(false, false, false);
            if (checker.check(!attrs.empty(), "step1 for CMS: " + resp.error)) {
                sign_value = sign_raw(attrs);
                if (!sign_value.empty() && checker.check(step2(attrs, sign_value, "CMS", false, signature) == 0, "step2 for CMS: " + resp.error)) {
                    expect_signature(signature, "CMS", "CMS");
                }
                //  CAdES needs the signing-certificate attribute
                if (!sign_value.empty()) {
                    checker.check(step2(attrs, sign_value, "CAdES-BES", true, signature) == ERR_ATTRIBUTE_NOT_PRESENT,
                        "step2 for CAdES-BES without signing-certificate: expected ATTRIBUTE_NOT_PRESENT, got " + resp.error);
                }
            }

            //  A content time-stamp is asked by the first pass: it needs the TSP service
            checker.check(step1(true, true, true).empty() && (resp.errorCode == ERR_OFFLINE_MODE),
                "step1 with includeContentTS offline: expected OFFLINE_MODE, got " + resp.error);
        }

        (void)api.call(request_method("CLOSE"));
        (void)api.call(request_method("DEINIT"));
        loader.sessionFree(session);
    }

    checker.report("BUILD_CMS_2PASS: CAdES-BES and CMS built in two passes, a content time-stamp only by includeContentTS");
    return checker.passed();
}

//  XAdES offline: a signature made by EU DSS; signatures made here with the storage of the options by SIGN and in two
//  passes; changed data are found. The formats with time-stamps are verified by test/crosscheck/crosscheck-xades.py
static bool test_xades (
        UapkiSessionLoader& loader,
        const Options& options
)
{
    Checker checker;
    Response resp;
    UAPKI_SESSION* session = loader.sessionCreate();

    if (checker.check(session != nullptr, "uapki_session_create")) {
        Api api(loader, session);
        const string xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<doc a=\"1\"><b>text</b></doc>\n";
        string cert_id, sign_algo;

        //  The state of the first signature; content - of a detached one
        const auto expect = [&](const vector<uint8_t>& document, const string& content, const char* format, const char* status, const char* statusDigest, const string& what) {
            ParsonHelper json;
            json.create();
            json.setString("method", "VERIFY");
            JSON_Object* jo_params = json.setObject("parameters");
            json_object_dotset_string(jo_params, "signature.bytes", base64_encode(document).c_str());
            json_object_dotset_string(jo_params, "options.validationType", "STRUCT");
            if (!content.empty()) {
                json_object_dotset_string(jo_params, "signature.content", content.c_str());
            }
            string request;
            json.serialize(request);
            if (!checker.check(api.call(request, resp) && (resp.result != nullptr), what + ": no report, " + resp.error)) return;
            JSON_Object* jo_signinfo = json_array_get_object(json_object_get_array(resp.result, "signatureInfos"), 0);
            checker.check(ParsonHelper::jsonObjectGetString(jo_signinfo, "signatureFormat") == string(format),
                what + ": the format is " + ParsonHelper::jsonObjectGetString(jo_signinfo, "signatureFormat"));
            checker.check(ParsonHelper::jsonObjectGetString(jo_signinfo, "status") == string(status),
                what + ": the status is " + ParsonHelper::jsonObjectGetString(jo_signinfo, "status"));
            checker.check(ParsonHelper::jsonObjectGetString(jo_signinfo, "statusMessageDigest") == string(statusDigest),
                what + ": the digests of the data are " + ParsonHelper::jsonObjectGetString(jo_signinfo, "statusMessageDigest"));
        };
        //  The first occurrence is replaced
        const auto changed = [](const vector<uint8_t>& document, const string& from, const string& to) -> vector<uint8_t> {
            string rv(document.begin(), document.end());
            const size_t pos = rv.find(from);
            if (pos != string::npos) {
                rv.replace(pos, from.size(), to);
            }
            return vector<uint8_t>(rv.begin(), rv.end());
        };

        bool ok = call_ok(api, request_init(true), resp, checker, "INIT");
        const vector<uint8_t> dss_signature = base64_decode(read_file_base64("xades-dss-enveloped-lta.xml"));
        if (ok && checker.check(!dss_signature.empty(), "xades-dss-enveloped-lta.xml is not found in the current directory")) {
            expect(dss_signature, "", "XAdES-B-LTA", "TOTAL-VALID", "VALID", "EU DSS");
            //  The archive time-stamp covers the data too: it is not one of this document any more
            expect(changed(dss_signature, "</ds:Signature>", "</ds:Signature>.."), "", "XAdES-B-LT", "TOTAL-FAILED", "INVALID", "EU DSS, changed data");
        }

        if (ok && (ok = call_ok(api, request_add_cert(options.signerCertB64), resp, checker, "ADD_CERT"))) {
            cert_id = ParsonHelper::jsonObjectGetString(json_array_get_object(json_object_get_array(resp.result, "added"), 0), "certId");
        }
        ok = ok && call_ok(api, request_open(options.storage, options.password, "RO"), resp, checker, "OPEN");
        if (ok && (ok = call_ok(api, request_method("KEYS"), resp, checker, "KEYS"))) {
            JSON_Object* jo_key = json_array_get_object(json_object_get_array(resp.result, "keys"), 0);
            sign_algo = ParsonHelper::jsonArrayGetString(json_object_get_array(jo_key, "signAlgo"), 0);
            ok = call_ok(api, request_select_key(ParsonHelper::jsonObjectGetString(jo_key, "id")), resp, checker, "SELECT_KEY");
        }

        const string data = base64_encode(vector<uint8_t>(xml.begin(), xml.end()));
        for (const string packaging : { "ENVELOPED", "ENVELOPING", "DETACHED" }) {
            if (!ok) break;
            const string content = (packaging == "DETACHED") ? data : string();
            const string params = "\"signAlgo\":\"" + sign_algo + "\",\"packaging\":\"" + packaging + "\"";
            const auto check_signature = [&](const string& signature, const string& what) {
                const vector<uint8_t> document = base64_decode(signature);
                expect(document, content, "XAdES-B-B", "TOTAL-VALID", "VALID", what);
                //  ENVELOPING: "PD94" - the first octets of the data, "<?x"
                if (packaging == "DETACHED") expect(document, DATA_TBS_B64, "XAdES-B-B", "TOTAL-FAILED", "INVALID", what + ", other data");
                else if (packaging == "ENVELOPED") expect(changed(document, "text", "texT"), "", "XAdES-B-B", "TOTAL-FAILED", "INVALID", what + ", changed data");
                else expect(changed(document, "PD94", "PD95"), "", "XAdES-B-B", "TOTAL-FAILED", "INVALID", what + ", changed data");
            };

            //  The certificate of the test storage may be expired: its status is not the subject of this test
            if (call_ok(api, "{\"method\":\"SIGN\",\"parameters\":{\"signParams\":{\"signatureFormat\":\"XAdES-B-B\"," + params + "},"
                "\"options\":{\"ignoreCertStatus\":true},\"dataTbs\":[{\"id\":\"doc-0\",\"bytes\":\"" + data + "\"}]}}", resp, checker, "SIGN " + packaging)) {
                check_signature(resp.signatureBytes(), "SIGN " + packaging);
            }

            if (!call_ok(api, "{\"method\":\"BUILD_XADES_2PASS\",\"parameters\":{\"step1\":{\"certId\":\"" + cert_id + "\"," + params + ",\"bytes\":\"" + data + "\"}}}",
                resp, checker, "BUILD_XADES_2PASS, step1, " + packaging)) continue;
            JSON_Object* jo_step1 = json_object_get_object(resp.result, "step1");
            const string document = ParsonHelper::jsonObjectGetString(jo_step1, "bytes");
            const string signature_id = ParsonHelper::jsonObjectGetString(jo_step1, "signatureId");
            const string signed_info = ParsonHelper::jsonObjectGetString(jo_step1, "signedInfo");
            const auto step2 = [&](const string& signValue, const char* format) -> string {
                return "{\"method\":\"BUILD_XADES_2PASS\",\"parameters\":{\"step2\":{\"signatureFormat\":\"" + string(format) + "\",\"bytes\":\"" + document + "\","
                    "\"signatureId\":\"" + signature_id + "\",\"signBytes\":\"" + signValue + "\"" + (content.empty() ? string() : ",\"content\":\"" + content + "\"") + ","
                    "\"options\":{\"ignoreCertStatus\":true}}}}";
            };
            if (!call_ok(api, "{\"method\":\"SIGN\",\"parameters\":{\"signParams\":{\"signatureFormat\":\"RAW\",\"signAlgo\":\"" + sign_algo + "\"},"
                "\"dataTbs\":[{\"id\":\"doc-0\",\"bytes\":\"" + signed_info + "\"}]}}", resp, checker, "SIGN of ds:SignedInfo (RAW)")) continue;
            const string sign_value = resp.signatureBytes();
            if (call_ok(api, step2(sign_value, "XAdES-B-B"), resp, checker, "BUILD_XADES_2PASS, step2, " + packaging)) {
                check_signature(ParsonHelper::jsonObjectGetString(json_object_get_object(resp.result, "step2"), "bytes"), "BUILD_XADES_2PASS " + packaging);
            }
            checker.check(api.call(step2(sign_value, "XAdES-B-T"), resp) && (resp.errorCode == ERR_OFFLINE_MODE),
                "BUILD_XADES_2PASS, XAdES-B-T offline: expected OFFLINE_MODE, got " + resp.error);
            checker.check(api.call(step2("AAAA", "XAdES-B-B"), resp) && !resp.ok(), "BUILD_XADES_2PASS: a wrong signature value is accepted");
        }

        (void)api.call(request_method("CLOSE"));
        (void)api.call(request_method("DEINIT"));
        loader.sessionFree(session);
    }

    checker.report("XAdES: a signature of EU DSS, SIGN and BUILD_XADES_2PASS - enveloped, enveloping, detached");
    return checker.passed();
}

//  The status of the signer certificate decides whether SIGN signs: a certificate revoked by the CRL of its
//  issuer is refused with CERT_STATUS_REVOKED, a certificate that is not in the CRL signs. "ignoreCertStatus"
//  lets a revoked certificate sign CMS, CAdES-BES and CAdES-T only: for CAdES-XL the status is determined all the same.
//  CMS without the certificate has no status to determine.
//  The certificates of two RSA keys of a storage are issued here by the test CRL root: the serial number of
//  the first one is in the synthetic CRL, of the second one is not. No network is used
static bool test_sign_cert_status (
        UapkiSessionLoader& loader,
        const Options& options,
        const RsaStorages& rsa
)
{
    Checker checker;
    Response resp;
    const string p12_file = options.workDir + "/crl-root-status.p12";
    const string crl_uri = "http://synthetic.test/segment-0.crl";
    //  synthetic_crl(0, 1): the only entry is the serial number 0x100000
    const uint64_t serial_numbers[2] = { 0x100000ULL, 0x180000ULL };
    const string key_ids[2] = { rsa.keyIds[0], rsa.keyIds2[0] };
    string certs_b64[2], crl_b64;

    //  The key of the CRL root in a session of its own: SIGN RAW for the certificates and the CRL
    UapkiSession ca_session(loader);
    Api ca(loader, ca_session.getHandle());
    bool ok = checker.check(ca_session.isCreated() && write_file(p12_file, base64_decode(CRL_ISSUER_P12_B64)), "the key of the test CRL root is not written")
        && call_ok(ca, request_init(true), resp, checker, "INIT of the session of the CRL root")
        && call_ok(ca, request_open(p12_file, CRL_ISSUER_P12_PASSWORD, "RO"), resp, checker, "OPEN of the key of the CRL root")
        && !select_first_key(ca, resp, checker).empty();
    const CrlSigner sign = [&](const Der::Bytes& tbs) {
        const string request = string("{\"method\":\"SIGN\",\"parameters\":{"
            "\"signParams\":{\"signatureFormat\":\"RAW\",\"signAlgo\":\"") + OID_ECDSA_WITH_SHA256 + "\"},"
            "\"dataTbs\":[{\"id\":\"tbs\",\"bytes\":\"" + base64_encode(tbs) + "\"}]}}";
        Response sign_resp;
        if (!call_ok(ca, request, sign_resp, checker, "SIGN by the key of the CRL root")) return Der::Bytes();
        return base64_decode(sign_resp.signatureBytes());
    };

    //  A session with the storage open, the CRL root, the certificates of both keys and the CRL
    const auto prepare = [&](Api& api, const bool offline, const string& trustedCert = string()) -> bool {
        string init = request_init(offline, offline ? nullptr : TSP_URL_UNREACHABLE);
        if (!trustedCert.empty()) {
            ParsonHelper json;
            if (!checker.check(json.parse(init.c_str()) != nullptr, "the request INIT is not parsed")) return false;
            json_object_dotset_value(json.rootObject(), "parameters.certCache.trustedCerts", json_value_init_array());
            json_array_append_string(json_object_dotget_array(json.rootObject(), "parameters.certCache.trustedCerts"), trustedCert.c_str());
            init.clear();
            json.serialize(init);
        }
        if (!call_ok(api, init, resp, checker, "INIT")) return false;
        if (!call_ok(api, request_add_cert(CRL_ISSUER_CERT_B64), resp, checker, "ADD_CERT of the CRL root")) return false;
        if (!call_ok(api, request_open(rsa.files[0], options.password, "RO"), resp, checker, "OPEN")) return false;
        for (size_t i = 0; i < 2; i++) {
            if (certs_b64[i].empty()) {
                if (!call_ok(api, request_select_key(key_ids[i]), resp, checker, "SELECT_KEY")) return false;
                if (!call_ok(api, request_method("GET_CSR"), resp, checker, "GET_CSR")) return false;
                //  CertificationRequest { certificationRequestInfo { version, subject, subjectPKInfo, ... }, ... }
                const Der::Bytes spki = der_child(der_child(base64_decode(resp.resultString("bytes")), 0), 2);
                if (!checker.check(!spki.empty(), "the public key is not found in the certificate request")) return false;
                certs_b64[i] = base64_encode(synthetic_cert(
                    serial_numbers[i], "UAPKI test signer " + to_string(i), spki, hex_decode(key_ids[i]), crl_uri, sign
                ));
            }
            if (!call_ok(api, request_add_cert(certs_b64[i]), resp, checker, "ADD_CERT of the signer")) return false;
        }
        if (crl_b64.empty()) {
            crl_b64 = base64_encode(synthetic_crl(0, 1, sign));
        }
        return call_ok(api, request_add_crl(crl_b64), resp, checker, "ADD_CRL");
    };
    //  The error code of SIGN by the key (0 - signed)
    const auto sign_by = [&](Api& api, const string& keyId, const char* format, const bool ignoreCertStatus, const bool includeCert = true) -> int {
        if (!call_ok(api, request_select_key(keyId), resp, checker, "SELECT_KEY")) return -1;
        const string request = string("{\"method\":\"SIGN\",\"parameters\":{"
            "\"signParams\":{\"signatureFormat\":\"") + format + "\",\"detachedData\":false,\"includeCert\":" + (includeCert ? "true" : "false") + "},"
            "\"options\":{\"ignoreCertStatus\":" + (ignoreCertStatus ? "true" : "false") + "},"
            "\"dataTbs\":[{\"id\":\"doc-0\",\"bytes\":\"" + DATA_TBS_B64 + "\"}]}}";
        if (!api.call(request, resp)) return -1;
        return resp.errorCode;
    };

    if (ok) {
        //  Offline: the status of the signer of CAdES-BES is determined by the CRL
        UapkiSession session(loader);
        Api api(loader, session.getHandle());
        if (checker.check(session.isCreated(), "session not created") && prepare(api, true)) {
            checker.check(sign_by(api, key_ids[0], "CAdES-BES", false) == ERR_CERT_STATUS_REVOKED,
                "CAdES-BES by a revoked certificate: expected CERT_STATUS_REVOKED, got " + (resp.ok() ? string("a signature") : resp.error));
            checker.check(sign_by(api, key_ids[0], "CAdES-BES", true) == 0,
                "CAdES-BES by a revoked certificate with ignoreCertStatus: " + resp.error);
            checker.check(sign_by(api, key_ids[1], "CAdES-BES", false) == 0,
                "CAdES-BES by a certificate that is not revoked: " + resp.error);
        }
        (void)api.call(request_method("CLOSE"));
        (void)api.call(request_method("DEINIT"));
    }
    if (ok) {
        //  The trust given to the certificate of a signer itself does not replace its status
        UapkiSession session(loader);
        Api api(loader, session.getHandle());
        if (checker.check(session.isCreated(), "session not created") && prepare(api, true, certs_b64[0])) {
            checker.check(sign_by(api, key_ids[0], "CAdES-BES", false) > 0,
                "CAdES-BES by a revoked certificate given to INIT as trusted: expected an error, got a signature");
        }
        (void)api.call(request_method("CLOSE"));
        (void)api.call(request_method("DEINIT"));
    }
    if (ok) {
        //  Not offline: the certificate names no OCSP responder, its status is determined by the CRL. CAdES-T with
        //  ignoreCertStatus goes on to the TSP service, which does not respond; CAdES-XL does not take the option
        UapkiSession session(loader);
        Api api(loader, session.getHandle());
        if (checker.check(session.isCreated(), "session not created") && prepare(api, false)) {
            checker.check(sign_by(api, key_ids[0], "CAdES-T", false) == ERR_CERT_STATUS_REVOKED,
                "CAdES-T: expected CERT_STATUS_REVOKED (the status is determined), got "
                + (resp.ok() ? string("a signature") : resp.error));
            checker.check(sign_by(api, key_ids[0], "CAdES-T", true) == ERR_TSP_NOT_RESPONDING,
                "CAdES-T with ignoreCertStatus: expected TSP_NOT_RESPONDING (the status is ignored), got "
                + (resp.ok() ? string("a signature") : resp.error));
            checker.check(sign_by(api, key_ids[0], "CMS", false) == ERR_CERT_STATUS_REVOKED,
                "CMS with the certificate: expected CERT_STATUS_REVOKED (the status is determined), got "
                + (resp.ok() ? string("a signature") : resp.error));
            checker.check(sign_by(api, key_ids[0], "CMS", true) == 0,
                "CMS with the certificate and ignoreCertStatus: " + resp.error);
            checker.check(sign_by(api, key_ids[0], "CMS", false, false) == 0,
                "CMS without the certificate: " + resp.error);
            checker.check(sign_by(api, key_ids[0], "CAdES-XL", true) == ERR_CERT_STATUS_REVOKED,
                "CAdES-XL with ignoreCertStatus: expected CERT_STATUS_REVOKED (the status is determined), got "
                + (resp.ok() ? string("a signature") : resp.error));
        }
        (void)api.call(request_method("CLOSE"));
        (void)api.call(request_method("DEINIT"));
    }

    (void)ca.call(request_method("CLOSE"));
    (void)ca.call(request_method("DEINIT"));
    remove(p12_file.c_str());

    checker.report("SIGN: a revoked signer certificate is refused, ignoreCertStatus signs CMS, CAdES-BES and CAdES-T only");
    return checker.passed();
}

//  All elements of a DER sequence, each with its tag and length
static vector<Der::Bytes> der_children (const Der::Bytes& der)
{
    vector<Der::Bytes> rv;
    for (size_t i = 0; ; i++) {
        const Der::Bytes child = der_child(der, i);
        if (child.empty()) break;
        rv.push_back(child);
    }
    return rv;
}

//  The content of a DER element
static Der::Bytes der_value (const Der::Bytes& der)
{
    if (der.size() < 2) return Der::Bytes();
    const size_t pos = 2 + ((der[1] & 0x80) ? (der[1] & 0x7F) : 0);
    return (pos <= der.size()) ? Der::Bytes(der.begin() + pos, der.end()) : Der::Bytes();
}

static Der::Bytes der_join (const vector<Der::Bytes>& parts)
{
    Der::Bytes rv;
    for (const auto& it : parts) rv.insert(rv.end(), it.begin(), it.end());
    return rv;
}

static Der::Bytes der_generalized_time (const time_t time)
{
    char text[32] = { 0 };
    const time_t value = time;
    struct tm utc;
#ifdef _WIN32
    gmtime_s(&utc, &value);
#else
    gmtime_r(&value, &utc);
#endif
    strftime(text, sizeof(text), "%Y%m%d%H%M%SZ", &utc);
    return Der::tlv(0x18, Der::Bytes(text, text + strlen(text)));
}

static Der::Bytes der_extension (const char* oid, const bool critical, const Der::Bytes& value)
{
    return Der::sequence(der_join({
        Der::oid(oid), critical ? Der::tlv(0x01, Der::Bytes(1, 0xFF)) : Der::Bytes(), Der::octetString(value)
    }));
}

//  A certificate v3 of given parts (the names, the serial number, the key and the algorithm are DER elements),
//  valid for the time of the synthetic certificates
static Der::Bytes synthetic_cert_of (
        const Der::Bytes& serialNumber,
        const Der::Bytes& issuer,
        const Der::Bytes& subject,
        const Der::Bytes& spki,
        const Der::Bytes& extensions,
        const Der::Bytes& signAlgo,
        const CrlSigner& sign
)
{
    const Der::Bytes tbs = Der::sequence(der_join({
        Der::explicit0(Der::integer(2)), serialNumber, signAlgo, issuer,
        Der::sequence(Der::concat(Der::utcTime("260101000000Z"), Der::utcTime("351231235959Z"))),
        subject, spki, Der::tlv(0xA3, Der::sequence(extensions))
    }));
    return Der::sequence(der_join({ tbs, signAlgo, Der::bitString(sign(tbs)) }));
}

//  BasicOCSPResponse with one SingleResponse "good" and the certificate of the responder
static Der::Bytes synthetic_ocsp (
        const Der::Bytes& responderId,
        const Der::Bytes& certId,
        const time_t thisUpdate,
        const time_t nextUpdate,
        const Der::Bytes& signAlgo,
        const CrlSigner& sign,
        const Der::Bytes& cerResponder
)
{
    const Der::Bytes single = Der::sequence(der_join({
        certId, Der::tlv(0x80, Der::Bytes()), der_generalized_time(thisUpdate), Der::explicit0(der_generalized_time(nextUpdate))
    }));
    const Der::Bytes tbs = Der::sequence(der_join({ responderId, der_generalized_time(thisUpdate), Der::sequence(single) }));
    return Der::sequence(der_join({ tbs, signAlgo, Der::bitString(sign(tbs)), Der::explicit0(Der::sequence(cerResponder)) }));
}

//  The CMS with the unsigned attributes certificate-values and revocation-values (OCSP responses) of its only
//  signer; they are not covered by the signature
static Der::Bytes cms_with_revocation_values (
        const Der::Bytes& cms,
        const vector<Der::Bytes>& certs,
        const vector<Der::Bytes>& ocspResponses
)
{
    const vector<Der::Bytes> content_info = der_children(cms);
    if (content_info.size() != 2) return Der::Bytes();
    vector<Der::Bytes> signed_data = der_children(der_value(content_info[1]));
    if (signed_data.size() < 4) return Der::Bytes();

    //  CertificateValues; RevocationValues { ocspVals [1] SEQUENCE OF BasicOCSPResponse }
    const Der::Bytes attrs = Der::concat(
        Der::sequence(Der::concat(Der::oid("1.2.840.113549.1.9.16.2.23"), Der::set(Der::sequence(der_join(certs))))),
        Der::sequence(Der::concat(
            Der::oid("1.2.840.113549.1.9.16.2.24"),
            Der::set(Der::sequence(Der::tlv(0xA1, Der::sequence(der_join(ocspResponses)))))
        ))
    );
    const Der::Bytes signer_info = der_child(signed_data.back(), 0);
    signed_data.back() = Der::set(Der::sequence(Der::concat(der_value(signer_info), Der::tlv(0xA1, attrs))));
    return Der::sequence(Der::concat(content_info[0], Der::explicit0(Der::sequence(der_join(signed_data)))));
}

//  A certificate is not recognized by its certId (the issuer name and the serial number - both are chosen by the
//  one who makes a certificate). A twin of the trusted root - self-signed, with the name and the serial number of
//  the root and a key of its own - signs an OCSP response about a certificate of the root; the response and the
//  twin come inside the signature file (certificate-values, revocation-values). It is not a response of the root,
//  and the twin is another certificate of the chains, not a trusted one.
//  The key of the signer and the key of the twin are two RSA keys of a storage. No network is used
static bool test_verify_cert_id_twin (
        UapkiSessionLoader& loader,
        const Options& options,
        const RsaStorages& rsa
)
{
    Checker checker;
    Response resp;
    const string p12_file = options.workDir + "/crl-root-twin.p12";
    const string key_signer = rsa.keyIds[0], key_twin = rsa.keyIds2[0];
    const char* OID_SHA256 = "2.16.840.1.101.3.4.2.1";
    const Der::Bytes algo_ecdsa = Der::sequence(Der::oid(OID_ECDSA_WITH_SHA256));
    const Der::Bytes algo_rsa = Der::sequence(Der::concat(Der::oid(OID_SHA256_WITH_RSA), Der::null()));
    const time_t now = time(nullptr);

    //  The root: its name, serial number and key
    const Der::Bytes root_cert = base64_decode(CRL_ISSUER_CERT_B64);
    const vector<Der::Bytes> root_tbs = der_children(der_child(root_cert, 0));
    if (!checker.check(root_tbs.size() >= 7, "the certificate of the test CRL root is not parsed")) {
        checker.report("VERIFY: a certificate with the certId of another one");
        return false;
    }
    const Der::Bytes& root_serial = root_tbs[1];
    const Der::Bytes& root_name = root_tbs[5];
    const Der::Bytes& root_spki = root_tbs[6];
    const Der::Bytes root_key_id(CRL_ISSUER_KEY_ID, CRL_ISSUER_KEY_ID + sizeof(CRL_ISSUER_KEY_ID));

    UapkiSession ca_session(loader);
    Api ca(loader, ca_session.getHandle());
    bool ok = checker.check(ca_session.isCreated() && write_file(p12_file, base64_decode(CRL_ISSUER_P12_B64)), "the key of the test CRL root is not written")
        && call_ok(ca, request_init(true), resp, checker, "INIT of the session of the CRL root")
        && call_ok(ca, request_open(p12_file, CRL_ISSUER_P12_PASSWORD, "RO"), resp, checker, "OPEN of the key of the CRL root")
        && !select_first_key(ca, resp, checker).empty();
    const auto sign_raw = [&](Api& api, const char* signAlgo, const Der::Bytes& tbs) {
        const string request = string("{\"method\":\"SIGN\",\"parameters\":{"
            "\"signParams\":{\"signatureFormat\":\"RAW\",\"signAlgo\":\"") + signAlgo + "\"},"
            "\"dataTbs\":[{\"id\":\"tbs\",\"bytes\":\"" + base64_encode(tbs) + "\"}]}}";
        Response sign_resp;
        if (!call_ok(api, request, sign_resp, checker, "SIGN RAW")) return Der::Bytes();
        return base64_decode(sign_resp.signatureBytes());
    };
    const CrlSigner sign_root = [&](const Der::Bytes& tbs) { return sign_raw(ca, OID_ECDSA_WITH_SHA256, tbs); };
    const auto sha256 = [&](const Der::Bytes& data) {
        Response hash_resp;
        const string request = string("{\"method\":\"DIGEST\",\"parameters\":{\"hashAlgo\":\"") + OID_SHA256
            + "\",\"bytes\":\"" + base64_encode(data) + "\"}}";
        if (!call_ok(ca, request, hash_resp, checker, "DIGEST")) return Der::Bytes();
        return base64_decode(hash_resp.resultString("bytes"));
    };
    //  CertID of a certificate with this serial number, issued under the name of the root by this key
    const auto cert_id = [&](const Der::Bytes& issuerSpki, const Der::Bytes& serialNumber) {
        Der::Bytes public_key = der_value(der_child(issuerSpki, 1));
        if (!public_key.empty()) public_key.erase(public_key.begin());
        return Der::sequence(der_join({
            Der::sequence(Der::concat(Der::oid(OID_SHA256), Der::null())),
            Der::octetString(sha256(root_name)), Der::octetString(sha256(public_key)), serialNumber
        }));
    };
    const auto ext_key_id = [](const Der::Bytes& keyId) { return der_extension("2.5.29.14", false, Der::octetString(keyId)); };
    const auto ext_authority = [](const Der::Bytes& keyId) { return der_extension("2.5.29.35", false, Der::sequence(Der::tlv(0x80, keyId))); };
    const Der::Bytes ext_signature = der_extension("2.5.29.15", true, Der::tlv(0x03, Der::Bytes({ 0x07, 0x80 })));

    Der::Bytes cms;

    if (ok) {
        Der::Bytes spki_signer, spki_twin, cer_signer, cer_twin;
        const Der::Bytes signer_serial = Der::integer(0x180000ULL);

        //  The session of the one who makes the file: the storage with both keys
        UapkiSession maker_session(loader);
        Api maker(loader, maker_session.getHandle());
        const auto select = [&](const string& keyId) { return call_ok(maker, request_select_key(keyId), resp, checker, "SELECT_KEY"); };
        const auto spki_of = [&](const string& keyId) {
            if (!select(keyId) || !call_ok(maker, request_method("GET_CSR"), resp, checker, "GET_CSR")) return Der::Bytes();
            return der_child(der_child(base64_decode(resp.resultString("bytes")), 0), 2);
        };
        const CrlSigner sign_twin = [&](const Der::Bytes& tbs) {
            return select(key_twin) ? sign_raw(maker, OID_SHA256_WITH_RSA, tbs) : Der::Bytes();
        };
        bool made = checker.check(maker_session.isCreated(), "session not created")
            && call_ok(maker, request_init(true), resp, checker, "INIT")
            && call_ok(maker, request_open(rsa.files[0], options.password, "RO"), resp, checker, "OPEN");
        if (made) {
            spki_signer = spki_of(key_signer);
            spki_twin = spki_of(key_twin);
            made = checker.check(!spki_signer.empty() && !spki_twin.empty(), "the public keys are not found in the certificate requests");
        }
        if (made) {
            //  The twin: the name and the serial number of the root, a key of its own; a CA by its extensions
            cer_twin = synthetic_cert_of(root_serial, root_name, root_name, spki_twin, der_join({
                ext_key_id(hex_decode(key_twin)),
                der_extension("2.5.29.19", true, Der::sequence(Der::tlv(0x01, Der::Bytes(1, 0xFF)))),
                der_extension("2.5.29.15", true, Der::tlv(0x03, Der::Bytes({ 0x01, 0x86 })))
            }), algo_rsa, sign_twin);
            const Der::Bytes subject = Der::sequence(Der::set(Der::sequence(Der::concat(Der::oid("2.5.4.3"), Der::utf8String("UAPKI test signer")))));
            cer_signer = synthetic_cert_of(signer_serial, root_name, subject, spki_signer, der_join({
                ext_key_id(hex_decode(key_signer)), ext_authority(root_key_id), ext_signature
            }), algo_ecdsa, sign_root);
            made = checker.check(!cer_signer.empty() && !cer_twin.empty(), "the certificates are not made");
        }
        if (made) {
            made = call_ok(maker, request_add_cert(CRL_ISSUER_CERT_B64), resp, checker, "ADD_CERT of the root")
                && call_ok(maker, request_add_cert(base64_encode(cer_signer)), resp, checker, "ADD_CERT of the signer")
                && select(key_signer)
                && call_ok(maker, string("{\"method\":\"SIGN\",\"parameters\":{"
                    "\"signParams\":{\"signatureFormat\":\"CAdES-BES\",\"detachedData\":false,\"includeCert\":true},"
                    "\"options\":{\"ignoreCertStatus\":true},"
                    "\"dataTbs\":[{\"id\":\"doc-0\",\"bytes\":\"") + DATA_TBS_B64 + "\"}]}}", resp, checker, "SIGN");
            if (made) {
                const Der::Bytes signature = base64_decode(resp.signatureBytes());
                //  The response of the twin, named as the responder by the name it shares with the root
                const Der::Bytes ocsp_response = synthetic_ocsp(
                    Der::tlv(0xA1, root_name), cert_id(root_spki, signer_serial), now - 60, now + 86400, algo_rsa, sign_twin, cer_twin
                );
                cms = cms_with_revocation_values(signature, { cer_twin }, { ocsp_response });
                made = checker.check(!cms.empty(), "the signature is not parsed");
            }
        }
        (void)maker.call(request_method("CLOSE"));
        (void)maker.call(request_method("DEINIT"));
        ok = made;
    }
    if (ok) {
        //  The session of the one who verifies: the root is trusted, all the rest comes in the file
        UapkiSession session(loader);
        Api api(loader, session.getHandle());
        ParsonHelper json;
        (void)json.parse(request_init(true).c_str());
        json_object_dotset_value(json.rootObject(), "parameters.certCache.trustedCerts", json_value_init_array());
        json_array_append_string(json_object_dotget_array(json.rootObject(), "parameters.certCache.trustedCerts"), CRL_ISSUER_CERT_B64);
        string request_init_trusted, request;
        json.serialize(request_init_trusted);
        (void)json.parse(request_verify(base64_encode(cms)).c_str());
        json_object_dotset_string(json.rootObject(), "parameters.options.validationType", "FULL");
        json.serialize(request);
        //  VERIFY may report the response as an error of the method: the result has what was found
        if (
            checker.check(session.isCreated(), "session not created")
            && call_ok(api, request_init_trusted, resp, checker, "INIT with the trusted root")
            && checker.check(api.call(request, resp), "VERIFY: no answer")
        ) {
            JSON_Object* jo_info = json_array_get_object(json_object_get_array(resp.result, "signatureInfos"), 0);
            JSON_Array* ja_chain = json_object_get_array(jo_info, "certificateChain");
            const string status = ParsonHelper::jsonObjectGetString(jo_info, "status");
            string status_ocsp;
            size_t count_trusted = 0, count_twins = 0;
            for (size_t i = 0; i < json_array_get_count(ja_chain); i++) {
                JSON_Object* jo_item = json_array_get_object(ja_chain, i);
                if (ParsonHelper::jsonObjectGetString(jo_item, "entity") == "SIGNER") {
                    status_ocsp = ParsonHelper::jsonObjectGetString(json_object_get_object(jo_item, "validateByOCSP"), "statusSignature");
                }
                if (ParsonHelper::jsonObjectGetString(jo_item, "CN") == CRL_ISSUER_NAME) {
                    count_twins++;
                    count_trusted += (json_object_get_boolean(jo_item, "trusted") == 1) ? 1 : 0;
                }
            }
            checker.check((status != "TOTAL-VALID") && (status_ocsp != "VALID"),
                "an OCSP response signed by a twin of the root: the signature is " + status + ", the response is " + status_ocsp);
            bool warned = false;
            JSON_Array* ja_warnings = json_object_get_array(jo_info, "warnings");
            for (size_t i = 0; i < json_array_get_count(ja_warnings); i++) {
                const char* s_warning = json_array_get_string(ja_warnings, i);
                warned = warned || (s_warning && (string(s_warning) == "THE ROOT CERTIFICATE IS NOT TRUSTED"));
            }
            checker.check(warned, "no warning that a root certificate of the chains (the twin) is not trusted");
            checker.check(!status.empty() && (count_twins == 2) && (count_trusted == 1),
                "the root and its twin are to be two certificates of the chains, only the root trusted: "
                + to_string(count_twins) + " with the name of the root, trusted " + to_string(count_trusted) + ", the signature is " + status);
        }
        (void)api.call(request_method("DEINIT"));
    }

    (void)ca.call(request_method("CLOSE"));
    (void)ca.call(request_method("DEINIT"));
    remove(p12_file.c_str());

    checker.report("VERIFY: a twin of the trusted root (its certId, another key) is not the root - its OCSP response is not accepted");
    return checker.passed();
}

static int show_usage (const char* msg)
{
    if (msg) puts(msg);
    puts("Usage: test-sessions <libName> [options]");
    puts("  --storage <file>     PKCS#12 storage for CAdES signing (default: pki/keys/dstu4145-m257.p12)");
    puts("  --password <pw>      storage password (default: testpassword)");
    puts("  --cert <file>        DER certificate of the storage key, added to every session (default: pki/certs/dstu4145-m257.cer)");
    puts("  --provider-dir <dir> directory of cm-pkcs12 (with trailing separator); used as a second spelling of the provider location");
    puts("  --sessions <N>       number of storages/sessions/threads (default: hardware threads)");
    puts("  --signs <M>          signatures per storage (default: 20)");
    puts("  --rsa-bits <bits>    key size of the generated RSA storages (default: 2048)");
    puts("  --crls <K>           number of synthetic CRLs in the shared memory benchmark (default: 200)");
    puts("  --crl-entries <R>    revoked entries per synthetic CRL (default: 2000)");
    puts("  --workdir <dir>      directory for generated storages (default: test-sessions-work)");
    puts("  --benchmark          run only the benchmark");
    puts("  --tests              run only the multithreading tests");
    return -1;
}

int main (int argc, char* argv[])
{
    if (argc < 2) return show_usage("Invalid count parameters");

    Options options;
    string cert_file = "pki/certs/dstu4145-m257.cer";
    options.libName = argv[1];
    for (int i = 2; i < argc; i++) {
        const string arg = argv[i];
        const bool has_value = (i + 1 < argc);
        if ((arg == "--storage") && has_value) options.storage = argv[++i];
        else if ((arg == "--password") && has_value) options.password = argv[++i];
        else if ((arg == "--cert") && has_value) cert_file = argv[++i];
        else if ((arg == "--provider-dir") && has_value) options.providerDir = argv[++i];
        else if ((arg == "--sessions") && has_value) options.countSessions = parse_number(argv[++i], 1, 1024);
        else if ((arg == "--signs") && has_value) options.countSigns = parse_number(argv[++i], 1, 100000);
        else if ((arg == "--rsa-bits") && has_value) options.rsaBits = parse_number(argv[++i], 1024, 4096);
        else if ((arg == "--crls") && has_value) options.countCrls = parse_number(argv[++i], 1, 100000);
        else if ((arg == "--crl-entries") && has_value) options.countCrlEntries = parse_number(argv[++i], 0, 1000000);
        else if ((arg == "--workdir") && has_value) options.workDir = argv[++i];
        else if (arg == "--benchmark") options.runTests = false;
        else if (arg == "--tests") options.runBenchmark = false;
        else return show_usage(("Unknown option: " + arg).c_str());
        if ((options.countSessions == UINT_MAX) || (options.countSigns == UINT_MAX) || (options.rsaBits == UINT_MAX)
            || (options.countCrls == UINT_MAX) || (options.countCrlEntries == UINT_MAX)) {
            return show_usage(("Invalid value for option " + arg).c_str());
        }
    }
    if (!options.runBenchmark && !options.runTests) return show_usage("Options --benchmark and --tests exclude each other");
    if (options.countSessions == 0) {
        options.countSessions = thread::hardware_concurrency();
        if (options.countSessions == 0) options.countSessions = 4;
    }

    options.signerCertB64 = read_file_base64(cert_file);
    options.certDir = cert_file.substr(0, cert_file.find_last_of("/\\") + 1);
    if (options.signerCertB64.empty()) {
        return show_usage(("Can't read certificate '" + cert_file + "'").c_str());
    }

    UapkiSessionLoader loader;
    if (!loader.load(options.libName)) {
        return show_usage(("Can't load library '" + options.libName + "': " + UapkiSessionLoader::getDlError()).c_str());
    }
    if (!loader.isSessionsSupported()) {
        return show_usage("The library does not export the sessions API");
    }
    printf("Library '%s' loaded, sessions API is available\n", options.libName.c_str());

    (void)MAKE_DIR(options.workDir.c_str());
    vector<string> storages;
    for (unsigned i = 0; i < options.countSessions; i++) {
        const string copy = options.workDir + "/storage-" + to_string(i) + ".p12";
        if (!copy_file(options.storage, copy)) {
            return show_usage(("Can't copy storage '" + options.storage + "' to '" + copy + "'").c_str());
        }
        storages.push_back(copy);
    }

    SharedMemorySetup shared_setup;
    if (!prepare_shared_memory_data(loader, options, options.certDir, shared_setup)) {
        return show_usage("Can't prepare the shared memory test data");
    }

    bool ok = run_self_test(loader);
    if (options.runBenchmark) {
        ok = run_benchmark(loader, options, storages);
        ok = run_shared_memory_benchmark(loader, options, shared_setup) && ok;
    }

    if (options.runTests) {
        printf("\nMultithreading tests: %u sessions, %u signatures per session\n", options.countSessions, options.countSigns);
        Checker prepare;
        RsaStorages rsa;
        const chrono::steady_clock::time_point dt_start = chrono::steady_clock::now();
        prepare_rsa_storages(loader, options, rsa, prepare);
        prepare.report(("generate " + to_string(options.countSessions) + " RSA-" + to_string(options.rsaBits) + " storages with two keys each in parallel sessions (" + to_string((int)elapsed_ms(dt_start)) + " ms)").c_str());
        ok = prepare.passed() && ok;
        if (prepare.passed()) {
            const vector<function<bool (void)>> tests = {
                [&] { return test_session_isolation(loader, options, rsa); },
                [&] { return test_concurrent_methods_in_session(loader, options, rsa); },
                [&] { return test_legacy_and_sessions_mixed(loader, options, storages[0], rsa); },
                [&] { return test_session_lifecycle(loader, options, storages[0]); },
                [&] { return test_provider_sharing(loader, options, storages[0]); },
                [&] { return test_config_isolation(loader, options, storages[0]); },
                [&] { return test_shared_memory_layers(loader, options, shared_setup, storages[0]); },
                [&] { return test_shared_memory_autoinit(loader, options, shared_setup); },
                [&] { return test_shared_memory_gate(loader, options, shared_setup); },
                [&] { return test_shared_memory_whitelist(loader, shared_setup); },
                [&] { return test_shared_memory_concurrent_writers(loader, options, shared_setup); },
                [&] { return test_shared_memory_lifecycle(loader, options, shared_setup); },
                [&] { return test_verify_archive_timestamp_v2(loader, options); },
                [&] { return test_build_cms_2pass(loader, options); },
                [&] { return test_xades(loader, options); },
                [&] { return test_sign_cert_status(loader, options, rsa); },
                [&] { return test_verify_cert_id_twin(loader, options, rsa); },
                [&] { return test_verify_full_etsi(loader, options); },
                [&] { return test_verify_signature_time(loader, options); },
                [&] { return test_trust_list(loader, options); },
            };
            for (const auto& it : tests) {
                ok = it() && ok;
            }
        }
        for (const auto& it : rsa.files) remove(it.c_str());
    }

    for (const auto& it : storages) remove(it.c_str());
    cleanup_shared_memory_data(shared_setup);
    (void)REMOVE_DIR(options.workDir.c_str());
    return ok ? 0 : 1;
}
