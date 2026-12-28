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

#include "tls-client.h"
#include "drbg.h"
#include <algorithm>
#include <map>
#include <set>


using namespace std;


namespace UapkiNS {

namespace Net {


//  The numbers in comments are the clauses of RFC 9846, in the functions of TLS 1.2 - of RFC 5246

enum ContentType : uint8_t {
    CHANGE_CIPHER_SPEC  = 20,
    ALERT               = 21,
    HANDSHAKE           = 22,
    APPLICATION_DATA    = 23
};

enum HandshakeType : uint8_t {
    HELLO_REQUEST           = 0,        //  TLS 1.2
    CLIENT_HELLO            = 1,
    SERVER_HELLO            = 2,
    NEW_SESSION_TICKET      = 4,
    ENCRYPTED_EXTENSIONS    = 8,
    CERTIFICATE             = 11,
    SERVER_KEY_EXCHANGE     = 12,       //  TLS 1.2
    CERTIFICATE_REQUEST     = 13,
    SERVER_HELLO_DONE       = 14,       //  TLS 1.2
    CERTIFICATE_VERIFY      = 15,
    CLIENT_KEY_EXCHANGE     = 16,       //  TLS 1.2
    FINISHED                = 20,
    KEY_UPDATE              = 24,
    MESSAGE_HASH            = 254
};

enum AlertDescription : uint8_t {
    CLOSE_NOTIFY            = 0,
    UNEXPECTED_MESSAGE      = 10,
    BAD_RECORD_MAC          = 20,
    RECORD_OVERFLOW         = 22,
    HANDSHAKE_FAILURE       = 40,
    BAD_CERTIFICATE         = 42,
    ILLEGAL_PARAMETER       = 47,
    DECODE_ERROR            = 50,
    DECRYPT_ERROR           = 51,
    PROTOCOL_VERSION        = 70,
    USER_CANCELED           = 90,
    NO_RENEGOTIATION        = 100,      //  TLS 1.2
    MISSING_EXTENSION       = 109,
    UNSUPPORTED_EXTENSION   = 110
};

enum ExtensionType : uint16_t {
    SERVER_NAME             = 0,
    SUPPORTED_GROUPS        = 10,
    EC_POINT_FORMATS        = 11,       //  TLS 1.2: RFC 8422, 5.1.2
    SIGNATURE_ALGORITHMS    = 13,
    EXTENDED_MAIN_SECRET    = 23,       //  TLS 1.2: RFC 7627
    SUPPORTED_VERSIONS      = 43,
    COOKIE                  = 44,
    KEY_SHARE               = 51,
    RENEGOTIATION_INFO      = 0xFF01    //  TLS 1.2: RFC 5746
};

static const uint16_t VERSION_TLS10 = 0x0301;
static const uint16_t VERSION_TLS12 = 0x0303;
static const uint16_t VERSION_TLS13 = 0x0304;
static const uint16_t TLS_AES_128_GCM_SHA256 = 0x1301;
static const uint16_t TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B;     //  TLS 1.2: RFC 5289, 3.2
static const uint16_t TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F;
static const uint16_t SECP256R1 = 0x0017;

//  All the algorithms of 4.3.3 without SHA-1: a server with any certificate must be able to answer
static const uint16_t SIGNATURE_SCHEMES[] = {
    0x0403, 0x0503, 0x0603,     //  ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512
    0x0807, 0x0808,             //  ed25519, ed448
    0x0804, 0x0805, 0x0806,     //  rsa_pss_rsae_sha256, sha384, sha512
    0x0809, 0x080a, 0x080b,     //  rsa_pss_pss_sha256, sha384, sha512
    0x0401, 0x0501, 0x0601      //  rsa_pkcs1_sha256, sha384, sha512
};

//  4.2.3: the random of a ServerHello that is a HelloRetryRequest
static const uint8_t HELLO_RETRY_REQUEST_RANDOM[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
};

//  4.2.3: the end of the random of a server that supports a newer version than the one it has chosen
static const uint8_t DOWNGRADE_TO_TLS12[8] = { 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01 };
static const uint8_t DOWNGRADE_TO_TLS11[8] = { 0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00 };

static const size_t RANDOM_SIZE = 32;
static const size_t VERIFY_DATA_SIZE = 32;
static const size_t VERIFY_DATA_SIZE12 = 12;                                //  RFC 5246, 7.4.9
static const size_t MAIN_SECRET_SIZE12 = 48;                                //  RFC 5246, 8.1
static const size_t RECORD_HEADER_SIZE = 5;
static const size_t MESSAGE_HEADER_SIZE = 4;
static const size_t MAX_CONTENT_SIZE = 1 << 14;                             //  5.1
static const size_t MAX_ENCRYPTED_SIZE = MAX_CONTENT_SIZE + 1 + 16;         //  5.4: the octet of the type; the tag of AES-GCM
static const size_t MAX_ENCRYPTED_SIZE12 = MAX_CONTENT_SIZE + RecordProtection12::OVERHEAD;
static const size_t MAX_MESSAGE_SIZE = 128 * 1024;                          //  a chain of certificates takes several kilobytes


//  The server is told of an error by an alert (6.2)
struct TlsFailure : public Failure {
    uint8_t alert;

    explicit TlsFailure (const AlertDescription iAlert, const Error iError = Error::TLS_PROTOCOL)
        : Failure(iError), alert(iAlert)
    {}
};


//  Reads the structures of TLS; a structure that goes beyond its end is refused
class Reader {
    const uint8_t*  m_Data;
    size_t          m_Size;

    const uint8_t* take (const size_t size) {
        if (size > m_Size) throw TlsFailure(DECODE_ERROR);
        const uint8_t* rv = m_Data;
        m_Data += size;
        m_Size -= size;
        return rv;
    }

public:
    Reader (const uint8_t* data, const size_t size) : m_Data(data), m_Size(size) {}

    bool empty (void) const { return (m_Size == 0); }
    size_t size (void) const { return m_Size; }
    uint32_t number (const size_t octets) {
        const uint8_t* buf = take(octets);
        uint32_t rv = 0;
        for (size_t i = 0; i < octets; i++) {
            rv = (rv << 8) | buf[i];
        }
        return rv;
    }
    Bytes bytes (const size_t size) {
        const uint8_t* buf = take(size);
        return Bytes(buf, buf + size);
    }
    //  A vector whose length takes the given number of octets
    Reader vector (const size_t lengthOctets) {
        const size_t size = number(lengthOctets);
        return Reader(take(size), size);
    }
    Bytes rest (void) {
        return bytes(m_Size);
    }
    void requireEnd (void) const {
        if (!empty()) throw TlsFailure(DECODE_ERROR);
    }
};

static Reader body_of (
        const Bytes& message
)
{
    return Reader(message.data() + MESSAGE_HEADER_SIZE, message.size() - MESSAGE_HEADER_SIZE);
}   //  body_of


static void append (
        Bytes& bytes,
        const Bytes& data
)
{
    bytes.insert(bytes.end(), data.begin(), data.end());
}   //  append

static void append_number (
        Bytes& bytes,
        const size_t value,
        const size_t octets
)
{
    for (size_t i = octets; i > 0; i--) {
        bytes.push_back((uint8_t)(value >> (8 * (i - 1))));
    }
}   //  append_number

static void append_vector (
        Bytes& bytes,
        const Bytes& data,
        const size_t lengthOctets
)
{
    //  What the server asks to send back (a cookie, 4.3.2) may be too long for the message of the client
    if ((data.size() >> (8 * lengthOctets)) != 0) throw TlsFailure(ILLEGAL_PARAMETER);

    append_number(bytes, data.size(), lengthOctets);
    append(bytes, data);
}   //  append_vector

static void append_extension (
        Bytes& bytes,
        const ExtensionType type,
        const Bytes& data
)
{
    append_number(bytes, type, 2);
    append_vector(bytes, data, 2);
}   //  append_extension

static Bytes message_of (
        const HandshakeType type,
        const Bytes& body
)
{
    Bytes rv = { type };
    append_vector(rv, body, 3);
    return rv;
}   //  message_of


static Bytes random_bytes (
        const size_t size
)
{
    SmartBA sba_random;
    if (!sba_random.set(ba_alloc_by_len(size)) || (drbg_random(sba_random.get()) != RET_OK)) throw Failure(Error::INTERNAL);
    return Bytes(sba_random.buf(), sba_random.buf() + size);
}   //  random_bytes

static bool is_equal_const_time (
        const Bytes& a,
        const Bytes& b
)
{
    if (a.size() != b.size()) return false;

    volatile uint8_t difference = 0;
    for (size_t i = 0; i < a.size(); i++) {
        difference = (uint8_t)(difference | (a[i] ^ b[i]));
    }
    return (difference == 0);
}   //  is_equal_const_time


//  4.2.2; the second ClientHello differs from the first one in the cookie only (4.2.4)
struct ClientHello {
    string  serverName;     //  empty - without the extension server_name
    Bytes   random;
    Bytes   sessionId;      //  not empty: the compatibility mode (E.4)
    EcdhKey key;
    Bytes   cookie;

    explicit ClientHello (const string& iServerName)
        : serverName(iServerName)
        , random(random_bytes(RANDOM_SIZE))
        , sessionId(random_bytes(32))
    {
        //  RFC 6066, 3: without a trailing dot
        if (!serverName.empty() && (serverName.back() == '.')) {
            serverName.pop_back();
        }
    }

    Bytes encode (void) const;
    bool isOffered (const uint16_t extensionType) const;
};

Bytes ClientHello::encode (void) const
{
    Bytes extensions, data, list;

    if (!serverName.empty()) {
        //  RFC 6066, 3: ServerNameList with one HostName
        append_number(list, 0, 1);
        append_vector(list, Bytes(serverName.begin(), serverName.end()), 2);
        append_vector(data, list, 2);
        append_extension(extensions, SERVER_NAME, data);
    }

    list.clear();
    data.clear();
    append_number(list, SECP256R1, 2);
    append_vector(data, list, 2);
    append_extension(extensions, SUPPORTED_GROUPS, data);

    list.clear();
    data.clear();
    for (const uint16_t it : SIGNATURE_SCHEMES) {
        append_number(list, it, 2);
    }
    append_vector(data, list, 2);
    append_extension(extensions, SIGNATURE_ALGORITHMS, data);

    list.clear();
    data.clear();
    append_number(list, VERSION_TLS13, 2);
    append_number(list, VERSION_TLS12, 2);
    append_vector(data, list, 1);
    append_extension(extensions, SUPPORTED_VERSIONS, data);

    list.clear();
    data.clear();
    append_number(list, SECP256R1, 2);
    append_vector(list, key.publicKey(), 2);
    append_vector(data, list, 2);
    append_extension(extensions, KEY_SHARE, data);

    if (!cookie.empty()) {
        data.clear();
        append_vector(data, cookie, 2);
        append_extension(extensions, COOKIE, data);
    }

    //  For TLS 1.2: only uncompressed points; the first connection is not a renegotiation
    append_extension(extensions, EC_POINT_FORMATS, { 1, 0 });
    append_extension(extensions, EXTENDED_MAIN_SECRET, Bytes());
    append_extension(extensions, RENEGOTIATION_INFO, { 0 });

    Bytes body, cipher_suites;
    append_number(cipher_suites, TLS_AES_128_GCM_SHA256, 2);
    append_number(cipher_suites, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, 2);
    append_number(cipher_suites, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, 2);
    append_number(body, VERSION_TLS12, 2);
    append(body, random);
    append_vector(body, sessionId, 1);
    append_vector(body, cipher_suites, 2);
    append_vector(body, Bytes(1, 0), 1);    //  no compression
    append_vector(body, extensions, 2);
    return message_of(CLIENT_HELLO, body);
}

bool ClientHello::isOffered (const uint16_t extensionType) const
{
    switch (extensionType) {
    case SUPPORTED_GROUPS:
    case SIGNATURE_ALGORITHMS:
    case SUPPORTED_VERSIONS:
    case KEY_SHARE:
    case EC_POINT_FORMATS:
    case EXTENDED_MAIN_SECRET:
    case RENEGOTIATION_INFO:
        return true;
    case SERVER_NAME:
        return !serverName.empty();
    case COOKIE:
        return !cookie.empty();
    default:
        return false;
    }
}


typedef map<uint16_t, Bytes> Extensions;

static Extensions read_extensions (
        Reader reader
)
{
    Extensions rv;
    while (!reader.empty()) {
        const uint16_t type = (uint16_t)reader.number(2);
        const bool is_new = rv.insert(make_pair(type, reader.vector(2).rest())).second;
        if (!is_new) throw TlsFailure(ILLEGAL_PARAMETER);
    }
    return rv;
}   //  read_extensions

//  4.3: the server may answer only what the client has offered, each extension has its own message
static void check_extensions (
        const Extensions& extensions,
        const ClientHello& hello,
        const set<uint16_t>& allowed
)
{
    for (const auto& it : extensions) {
        const bool is_cookie = (it.first == COOKIE) && (allowed.count(COOKIE) > 0);     //  the only one that is not asked for
        if (!hello.isOffered(it.first) && !is_cookie) throw TlsFailure(UNSUPPORTED_EXTENSION);
        if (allowed.count(it.first) == 0) throw TlsFailure(ILLEGAL_PARAMETER);
    }
}   //  check_extensions

struct ServerHello {
    uint32_t    version;
    Bytes       random;
    Bytes       sessionId;
    uint32_t    cipherSuite;
    uint32_t    compression;
    Extensions  extensions;

    //  Without the extension it is TLS 1.2 or older (4.3.1, E.1)
    bool isTls13 (void) const { return (extensions.count(SUPPORTED_VERSIONS) > 0); }
    bool isRetryRequest (void) const { return equal(random.begin(), random.end(), HELLO_RETRY_REQUEST_RANDOM); }
};

static ServerHello read_server_hello (
        const Bytes& message
)
{
    ServerHello rv;
    Reader reader = body_of(message);
    rv.version = reader.number(2);
    rv.random = reader.bytes(RANDOM_SIZE);
    rv.sessionId = reader.vector(1).rest();
    //  4.2.3, RFC 5246, 7.4.1.2: at most 32 octets
    if (rv.sessionId.size() > 32) throw TlsFailure(DECODE_ERROR);
    rv.cipherSuite = reader.number(2);
    rv.compression = reader.number(1);
    if (!reader.empty()) {
        rv.extensions = read_extensions(reader.vector(2));
        reader.requireEnd();
    }
    return rv;
}   //  read_server_hello

//  4.2.3, the same for HelloRetryRequest (4.2.4)
static void check_server_hello (
        const ServerHello& serverHello,
        const ClientHello& hello
)
{
    const auto version = serverHello.extensions.find(SUPPORTED_VERSIONS);
    if (version == serverHello.extensions.end()) throw TlsFailure(ILLEGAL_PARAMETER);

    //  4.3.1: the version the server has selected; 4.3: nothing goes after it
    Reader reader(version->second.data(), version->second.size());
    const uint32_t selected_version = reader.number(2);
    reader.requireEnd();
    if (selected_version != VERSION_TLS13) throw TlsFailure(ILLEGAL_PARAMETER);
    if (serverHello.version != VERSION_TLS12) throw TlsFailure(PROTOCOL_VERSION);
    if (
        (serverHello.sessionId != hello.sessionId) || (serverHello.cipherSuite != TLS_AES_128_GCM_SHA256) ||
        (serverHello.compression != 0)
    ) throw TlsFailure(ILLEGAL_PARAMETER);
}   //  check_server_hello

//  The client offers one group and has already sent the key for it, so all that a HelloRetryRequest may ask for is
//  a cookie: a request for a key (4.3.8) or for nothing (4.2.4) is an error
static Bytes read_cookie (
        const ServerHello& retryRequest,
        const ClientHello& hello
)
{
    check_extensions(retryRequest.extensions, hello, { SUPPORTED_VERSIONS, COOKIE });
    const auto cookie = retryRequest.extensions.find(COOKIE);
    if (cookie == retryRequest.extensions.end()) throw TlsFailure(ILLEGAL_PARAMETER);

    Reader reader(cookie->second.data(), cookie->second.size());
    const Bytes rv = reader.vector(2).rest();
    reader.requireEnd();
    if (rv.empty()) throw TlsFailure(DECODE_ERROR);
    return rv;
}   //  read_cookie

static void agree_key (
        const ServerHello& serverHello,
        const ClientHello& hello,
        SecretBA& sharedSecret
)
{
    check_extensions(serverHello.extensions, hello, { SUPPORTED_VERSIONS, KEY_SHARE });
    const auto key_share = serverHello.extensions.find(KEY_SHARE);
    if (key_share == serverHello.extensions.end()) throw TlsFailure(MISSING_EXTENSION);

    Reader reader(key_share->second.data(), key_share->second.size());
    const uint32_t group = reader.number(2);
    const Bytes public_key = reader.vector(2).rest();
    reader.requireEnd();
    if ((group != SECP256R1) || !hello.key.agree(public_key, sharedSecret)) throw TlsFailure(ILLEGAL_PARAMETER);
}   //  agree_key

static void check_encrypted_extensions (
        const Bytes& message,
        const ClientHello& hello
)
{
    Reader reader = body_of(message);
    const Extensions extensions = read_extensions(reader.vector(2));
    reader.requireEnd();
    check_extensions(extensions, hello, { SERVER_NAME, SUPPORTED_GROUPS });
}   //  check_encrypted_extensions

//  4.4.2: the context is empty during the handshake
static void check_certificate_request (
        const Bytes& message
)
{
    Reader reader = body_of(message);
    if (reader.number(1) != 0) throw TlsFailure(ILLEGAL_PARAMETER);
    const Extensions extensions = read_extensions(reader.vector(2));
    reader.requireEnd();
    if (extensions.count(SIGNATURE_ALGORITHMS) == 0) throw TlsFailure(MISSING_EXTENSION);
}   //  check_certificate_request

//  4.5.1
static vector<Bytes> read_certificates (
        const Bytes& message,
        const ClientHello& hello
)
{
    Reader reader = body_of(message);
    if (reader.number(1) != 0) throw TlsFailure(ILLEGAL_PARAMETER);
    Reader list = reader.vector(3);
    reader.requireEnd();

    vector<Bytes> rv;
    while (!list.empty()) {
        rv.push_back(list.vector(3).rest());
        if (rv.back().empty()) throw TlsFailure(DECODE_ERROR);
        check_extensions(read_extensions(list.vector(2)), hello, set<uint16_t>());
    }
    if (rv.empty()) throw TlsFailure(DECODE_ERROR);
    return rv;
}   //  read_certificates

static ServerProof proof_of (
        const string& host,
        const vector<Bytes>& certificates,
        const Bytes& signedData,
        Reader signature
)
{
    ServerProof rv;
    rv.host = host;
    rv.certificates = certificates;
    rv.signedData = signedData;
    rv.signatureScheme = (uint16_t)signature.number(2);
    rv.signature = signature.vector(2).rest();
    signature.requireEnd();
    return rv;
}   //  proof_of


//  TLS 1.2 (RFC 5246)

static void check_server_hello12 (
        const ServerHello& serverHello,
        const ClientHello& hello
)
{
    if (serverHello.version != VERSION_TLS12) throw TlsFailure(PROTOCOL_VERSION, Error::TLS_VERSION);

    //  RFC 9846, 4.2.3: the server supports TLS 1.3, so somebody on the way has changed ClientHello
    const auto random_end = serverHello.random.end() - sizeof(DOWNGRADE_TO_TLS12);
    if (
        equal(random_end, serverHello.random.end(), DOWNGRADE_TO_TLS12) || equal(random_end, serverHello.random.end(), DOWNGRADE_TO_TLS11)
    ) throw TlsFailure(ILLEGAL_PARAMETER);

    //  The identifier of the client is random (the compatibility mode of TLS 1.3): there is no session to resume
    if (
        (serverHello.sessionId == hello.sessionId) || (serverHello.compression != 0) ||
        ((serverHello.cipherSuite != TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) && (serverHello.cipherSuite != TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256))
    ) throw TlsFailure(ILLEGAL_PARAMETER);

    check_extensions(serverHello.extensions, hello, { SERVER_NAME, EC_POINT_FORMATS, EXTENDED_MAIN_SECRET, RENEGOTIATION_INFO });

    //  RFC 5746, 3.4: the field of the first connection is empty; RFC 9325, 3.5: a server without the extension is refused
    const auto renegotiation_info = serverHello.extensions.find(RENEGOTIATION_INFO);
    if ((renegotiation_info == serverHello.extensions.end()) || (renegotiation_info->second != Bytes(1, 0))) {
        throw TlsFailure(HANDSHAKE_FAILURE);
    }
}   //  check_server_hello12

//  7.4.2
static vector<Bytes> read_certificates12 (
        const Bytes& message
)
{
    Reader reader = body_of(message);
    Reader list = reader.vector(3);
    reader.requireEnd();

    vector<Bytes> rv;
    while (!list.empty()) {
        rv.push_back(list.vector(3).rest());
        if (rv.back().empty()) throw TlsFailure(DECODE_ERROR);
    }
    if (rv.empty()) throw TlsFailure(DECODE_ERROR);
    return rv;
}   //  read_certificates12

//  RFC 8422, 5.4: ServerECDHParams; the reader stays at the signature
static Bytes read_server_key12 (
        Reader& reader
)
{
    const uint8_t NAMED_CURVE = 3;
    if ((reader.number(1) != NAMED_CURVE) || (reader.number(2) != SECP256R1)) throw TlsFailure(ILLEGAL_PARAMETER);
    return reader.vector(1).rest();
}   //  read_server_key12

static Bytes verify_data12 (
        const SecretBA& mainSecret,
        const char* label,
        const Bytes& transcript
)
{
    SecretBA verify_data;
    prf12(mainSecret.get(), label, sha256(transcript), VERIFY_DATA_SIZE12, verify_data);
    const uint8_t* buf = ba_get_buf_const(verify_data.get());
    return Bytes(buf, buf + VERIFY_DATA_SIZE12);
}   //  verify_data12


static HandshakeType type_of (
        const Bytes& message
)
{
    return (HandshakeType)message[0];
}   //  type_of

static void require_type (
        const Bytes& message,
        const HandshakeType type
)
{
    if (type_of(message) != type) throw TlsFailure(UNEXPECTED_MESSAGE);
}   //  require_type

static void require_finished (
        const Bytes& message,
        const Bytes& verifyData
)
{
    require_type(message, FINISHED);
    Reader reader = body_of(message);
    const Bytes received = reader.bytes(verifyData.size());
    reader.requireEnd();
    if (!is_equal_const_time(received, verifyData)) throw TlsFailure(DECRYPT_ERROR);
}   //  require_finished


TlsClient::TlsClient (Stream& transport)
    : m_Transport(transport)
    , m_IsTls12(false)
    , m_DataOffset(0)
    , m_IsHandshakeDone(false)
    , m_IsKeyUpdateAsked(false)
    , m_IsServerFinished(false)
    , m_IsWriteClosed(false)
{
}

TlsClient::~TlsClient (void)
{
    //  6.1: the client tells of the end before it closes the connection
    sendAlert(CLOSE_NOTIFY);
}

void TlsClient::handshake (const string& host, const bool isName, const ServerCheck& checkServer, const Waiting& waiting)
{
    try {
        shakeHands(host, isName, checkServer, waiting);
    }
    catch (const TlsFailure& failure) {
        sendAlert(failure.alert);
        throw;
    }
}

void TlsClient::shakeHands (const string& host, const bool isName, const ServerCheck& checkServer, const Waiting& waiting)
{
    ClientHello hello(isName ? host : string());
    Bytes message = hello.encode();
    sendRecords(HANDSHAKE, message, waiting);
    m_Transcript = message;

    message = receiveMessage(waiting);
    require_type(message, SERVER_HELLO);
    ServerHello server_hello = read_server_hello(message);
    if (!server_hello.isTls13()) {
        check_server_hello12(server_hello, hello);
        append(m_Transcript, message);
        shakeHands12(host, hello, server_hello, checkServer, waiting);
        return;
    }

    check_server_hello(server_hello, hello);
    const bool is_retry = server_hello.isRetryRequest();
    if (is_retry) {
        hello.cookie = read_cookie(server_hello, hello);
        //  4.1: the hash of the first ClientHello takes its place
        m_Transcript = message_of(MESSAGE_HASH, sha256(m_Transcript));
        append(m_Transcript, message);

        message = hello.encode();
        sendChangeCipherSpec(waiting);
        sendRecords(HANDSHAKE, message, waiting);
        append(m_Transcript, message);

        message = receiveMessage(waiting);
        require_type(message, SERVER_HELLO);
        server_hello = read_server_hello(message);
        check_server_hello(server_hello, hello);
        if (server_hello.isRetryRequest()) throw TlsFailure(UNEXPECTED_MESSAGE);
    }
    append(m_Transcript, message);

    SecretBA shared_secret, client_secret, server_secret;
    KeySchedule key_schedule;
    agree_key(server_hello, hello, shared_secret);
    key_schedule.toHandshakeSecret(shared_secret.get());
    Bytes transcript_hash = sha256(m_Transcript);
    key_schedule.deriveSecret("c hs traffic", transcript_hash, client_secret);
    key_schedule.deriveSecret("s hs traffic", transcript_hash, server_secret);
    requireEndOfRecord();
    if (!is_retry) {
        sendChangeCipherSpec(waiting);
    }
    //  The server has the keys from now on, so even an alert to it is encrypted
    m_ReadProtection.setSecret(server_secret);
    m_WriteProtection.setSecret(client_secret);

    message = receiveMessage(waiting);
    require_type(message, ENCRYPTED_EXTENSIONS);
    check_encrypted_extensions(message, hello);
    append(m_Transcript, message);

    message = receiveMessage(waiting);
    const bool is_certificate_asked = (type_of(message) == CERTIFICATE_REQUEST);
    if (is_certificate_asked) {
        check_certificate_request(message);
        append(m_Transcript, message);
        message = receiveMessage(waiting);
    }

    require_type(message, CERTIFICATE);
    const vector<Bytes> certificates = read_certificates(message, hello);
    append(m_Transcript, message);

    //  4.5.2
    const string context = string(64, ' ') + "TLS 1.3, server CertificateVerify" + '\x00';
    Bytes signed_data(context.begin(), context.end());
    append(signed_data, sha256(m_Transcript));
    message = receiveMessage(waiting);
    require_type(message, CERTIFICATE_VERIFY);
    if (!checkServer(proof_of(host, certificates, signed_data, body_of(message)))) throw TlsFailure(BAD_CERTIFICATE, Error::TLS_SERVER);
    append(m_Transcript, message);

    //  Whether the server is checked or not, the handshake itself must be confirmed
    const Bytes server_verify_data = m_ReadProtection.verifyData(sha256(m_Transcript));
    message = receiveMessage(waiting);
    require_finished(message, server_verify_data);
    requireEndOfRecord();
    append(m_Transcript, message);

    key_schedule.toMainSecret();
    transcript_hash = sha256(m_Transcript);
    key_schedule.deriveSecret("c ap traffic", transcript_hash, client_secret);
    key_schedule.deriveSecret("s ap traffic", transcript_hash, server_secret);
    m_ReadProtection.setSecret(server_secret);

    if (is_certificate_asked) {
        //  4.5.1: a client without a certificate sends the message with an empty list
        message = message_of(CERTIFICATE, Bytes(4, 0));
        sendRecords(HANDSHAKE, message, waiting);
        append(m_Transcript, message);
    }
    message = message_of(FINISHED, m_WriteProtection.verifyData(sha256(m_Transcript)));
    sendRecords(HANDSHAKE, message, waiting);
    m_WriteProtection.setSecret(client_secret);
    m_Transcript.clear();
    m_IsHandshakeDone = true;
}

//  RFC 5246, 7.3: the full handshake after ServerHello
void TlsClient::shakeHands12 (const string& host, const ClientHello& hello, const ServerHello& serverHello,
    const ServerCheck& checkServer, const Waiting& waiting)
{
    m_IsTls12 = true;

    Bytes message = receiveMessage(waiting);
    require_type(message, CERTIFICATE);
    const vector<Bytes> certificates = read_certificates12(message);
    append(m_Transcript, message);

    message = receiveMessage(waiting);
    require_type(message, SERVER_KEY_EXCHANGE);
    Reader reader = body_of(message);
    const size_t body_size = reader.size();
    const Bytes server_public_key = read_server_key12(reader);
    const size_t params_size = body_size - reader.size();
    //  RFC 8422, 5.4: ClientHello.random + ServerHello.random + ServerKeyExchange.params
    Bytes signed_data = hello.random;
    append(signed_data, serverHello.random);
    append(signed_data, body_of(message).bytes(params_size));
    if (!checkServer(proof_of(host, certificates, signed_data, reader))) throw TlsFailure(BAD_CERTIFICATE, Error::TLS_SERVER);
    append(m_Transcript, message);

    message = receiveMessage(waiting);
    const bool is_certificate_asked = (type_of(message) == CERTIFICATE_REQUEST);
    if (is_certificate_asked) {
        append(m_Transcript, message);
        message = receiveMessage(waiting);
    }
    require_type(message, SERVER_HELLO_DONE);
    body_of(message).requireEnd();
    requireEndOfRecord();
    append(m_Transcript, message);

    SecretBA shared_secret, main_secret, key_block;
    if (!hello.key.agree(server_public_key, shared_secret)) throw TlsFailure(ILLEGAL_PARAMETER);

    if (is_certificate_asked) {
        //  7.4.6: a client without a certificate sends the message with an empty list
        message = message_of(CERTIFICATE, Bytes(3, 0));
        sendRecords(HANDSHAKE, message, waiting);
        append(m_Transcript, message);
    }
    //  RFC 8422, 5.7
    Bytes client_public_key;
    append_vector(client_public_key, hello.key.publicKey(), 1);
    message = message_of(CLIENT_KEY_EXCHANGE, client_public_key);
    sendRecords(HANDSHAKE, message, waiting);
    append(m_Transcript, message);

    //  RFC 7627, 4, if the server supports it, otherwise 8.1
    if (serverHello.extensions.count(EXTENDED_MAIN_SECRET) > 0) {
        prf12(shared_secret.get(), "extended master secret", sha256(m_Transcript), MAIN_SECRET_SIZE12, main_secret);
    }
    else {
        Bytes randoms = hello.random;
        append(randoms, serverHello.random);
        prf12(shared_secret.get(), "master secret", randoms, MAIN_SECRET_SIZE12, main_secret);
    }

    //  6.3: client_write_key, server_write_key, client_write_IV, server_write_IV
    const size_t KEY_SIZE = RecordProtection12::KEY_SIZE, SALT_SIZE = RecordProtection12::SALT_SIZE;
    Bytes key_seed = serverHello.random;
    append(key_seed, hello.random);
    prf12(main_secret.get(), "key expansion", key_seed, 2 * (KEY_SIZE + SALT_SIZE), key_block);
    const uint8_t* keys = ba_get_buf_const(key_block.get());
    const uint8_t* salts = keys + 2 * KEY_SIZE;

    sendChangeCipherSpec(waiting);
    m_WriteProtection12.setKeys(keys, salts);
    message = message_of(FINISHED, verify_data12(main_secret, "client finished", m_Transcript));
    sendRecords(HANDSHAKE, message, waiting);
    append(m_Transcript, message);

    receiveChangeCipherSpec12(waiting);
    m_ReadProtection12.setKeys(keys + KEY_SIZE, salts + SALT_SIZE);
    require_finished(receiveMessage(waiting), verify_data12(main_secret, "server finished", m_Transcript));
    requireEndOfRecord();
    m_Transcript.clear();
    m_IsHandshakeDone = true;
}

//  7.1: the only place where it may come, otherwise the keys could be changed too early
void TlsClient::receiveChangeCipherSpec12 (const Waiting& waiting)
{
    Record record = receiveRecord(waiting);
    while (record.type == ALERT) {
        processAlert(record.content);
        if (m_IsServerFinished) throw Failure(Error::CUT);
        record = receiveRecord(waiting);
    }
    if ((record.type != CHANGE_CIPHER_SPEC) || (record.content != Bytes(1, 1))) throw TlsFailure(UNEXPECTED_MESSAGE);
}

void TlsClient::send (const uint8_t* data, const size_t size, const Waiting& waiting)
{
    //  5.1, 6: no data without the keys of the handshake and after an alert about an error
    if (!m_IsHandshakeDone || m_IsWriteClosed) throw Failure(Error::CONNECTION_LOST);

    if (m_IsKeyUpdateAsked) {
        //  4.7.3: the answer to a request of the server goes before the next data, with the old key
        sendRecords(HANDSHAKE, message_of(KEY_UPDATE, Bytes(1, 0)), waiting);
        m_WriteProtection.update();
        m_IsKeyUpdateAsked = false;
    }
    sendRecords(APPLICATION_DATA, data, size, waiting);
}

size_t TlsClient::receive (uint8_t* buffer, const size_t size, const Waiting& waiting)
{
    if (!m_IsHandshakeDone || m_IsWriteClosed) throw Failure(Error::CONNECTION_LOST);

    try {
        while ((m_DataOffset == m_Data.size()) && !m_IsServerFinished) {
            receiveData(waiting);
        }
    }
    catch (const TlsFailure& failure) {
        sendAlert(failure.alert);
        throw;
    }

    const size_t rv = min(size, m_Data.size() - m_DataOffset);
    copy_n(m_Data.begin() + m_DataOffset, rv, buffer);
    m_DataOffset += rv;
    return rv;
}

void TlsClient::sendRecords (const uint8_t type, const Bytes& content, const Waiting& waiting)
{
    sendRecords(type, content.data(), content.size(), waiting);
}

void TlsClient::sendRecords (const uint8_t type, const uint8_t* content, const size_t size, const Waiting& waiting)
{
    for (size_t offset = 0; offset < size; offset += MAX_CONTENT_SIZE) {
        const uint8_t* part = content + offset;
        const size_t part_size = min(size - offset, MAX_CONTENT_SIZE);
        Bytes record;
        if (m_WriteProtection12.isOn()) {
            record = m_WriteProtection12.seal(type, part, part_size);
        }
        else if (m_WriteProtection.isOn()) {
            record = m_WriteProtection.seal(type, part, part_size);
        }
        else {
            //  5.1: the record of the first ClientHello has the version of TLS 1.0 for the sake of old equipment
            append_number(record, type, 1);
            append_number(record, m_Transcript.empty() ? VERSION_TLS10 : VERSION_TLS12, 2);
            append_vector(record, Bytes(part, part + part_size), 2);
        }
        m_Transport.send(record.data(), record.size(), waiting);
    }
}

//  In TLS 1.3 (E.4) it means nothing, only makes the handshake look like the one of TLS 1.2. One before the second flight of the client
void TlsClient::sendChangeCipherSpec (const Waiting& waiting)
{
    sendRecords(CHANGE_CIPHER_SPEC, Bytes(1, 1), waiting);
}

void TlsClient::sendAlert (const uint8_t alert)
{
    if (m_IsWriteClosed) return;

    m_IsWriteClosed = true;
    const uint8_t level = (alert == CLOSE_NOTIFY) ? 1 : 2;
    try {
        //  Without waiting: the connection is closed anyway
        sendRecords(ALERT, Bytes({ level, alert }), Waiting(0));
    }
    catch (...) {
    }
}

Bytes TlsClient::receiveExactly (const size_t size, const Waiting& waiting)
{
    Bytes rv(size);
    size_t offset = 0;
    while (offset < size) {
        const size_t received = m_Transport.receive(&rv[offset], size - offset, waiting);
        //  6.1: a connection closed without close_notify may be cut by anyone
        if (received == 0) throw Failure(Error::CUT);
        offset += received;
    }
    return rv;
}

Record TlsClient::receiveRecord (const Waiting& waiting)
{
    for (;;) {
        const Bytes header = receiveExactly(RECORD_HEADER_SIZE, waiting);
        const uint8_t type = header[0];
        const size_t size = ((size_t)header[3] << 8) | header[4];
        if ((type < CHANGE_CIPHER_SPEC) || (type > APPLICATION_DATA)) throw TlsFailure(UNEXPECTED_MESSAGE);
        const size_t max_size = m_ReadProtection12.isOn() ? MAX_ENCRYPTED_SIZE12
            : (type == APPLICATION_DATA) ? MAX_ENCRYPTED_SIZE : MAX_CONTENT_SIZE;
        if (size > max_size) throw TlsFailure(RECORD_OVERFLOW);

        Record rv = { type, receiveExactly(size, waiting) };
        if (m_ReadProtection12.isOn()) {
            const Bytes encrypted_record = std::move(rv.content);
            if (!m_ReadProtection12.open(header, encrypted_record, rv)) throw TlsFailure(BAD_RECORD_MAC);
        }
        else {
            //  5: dropped until the end of the handshake, a server sends it for the compatibility mode (E.4)
            if ((type == CHANGE_CIPHER_SPEC) && !m_IsTls12 && !m_IsHandshakeDone && (rv.content == Bytes(1, 1))) continue;

            if ((type == APPLICATION_DATA) != m_ReadProtection.isOn()) throw TlsFailure(UNEXPECTED_MESSAGE);
            if (m_ReadProtection.isOn()) {
                const Bytes encrypted_record = std::move(rv.content);
                if (!m_ReadProtection.open(header, encrypted_record, rv)) throw TlsFailure(BAD_RECORD_MAC);
            }
        }
        if (rv.content.empty() && (rv.type != APPLICATION_DATA)) throw TlsFailure(UNEXPECTED_MESSAGE);
        return rv;
    }
}

void TlsClient::processAlert (const Bytes& content)
{
    if (content.size() != 2) throw TlsFailure(DECODE_ERROR);

    //  6: only the description matters, every alert except these two is fatal
    const uint8_t description = content[1];
    //  RFC 5246, 7.2.2: a warning does not end a connection of TLS 1.2; before ServerHello the version is not known yet
    const bool is_warning12 = (content[0] == 1) && !m_ReadProtection.isOn();
    if (description == CLOSE_NOTIFY) {
        m_IsServerFinished = true;
    }
    else if ((description != USER_CANCELED) && !is_warning12) {
        m_IsWriteClosed = true;     //  6.2: nothing is sent any more
        throw Failure((description == PROTOCOL_VERSION) ? Error::TLS_VERSION : Error::TLS_ALERT);
    }
}

//  false - the message is not received completely yet
bool TlsClient::takeMessage (Bytes& message)
{
    if (m_Messages.size() < MESSAGE_HEADER_SIZE) return false;

    const size_t size = MESSAGE_HEADER_SIZE + (((size_t)m_Messages[1] << 16) | ((size_t)m_Messages[2] << 8) | m_Messages[3]);
    if (size > MAX_MESSAGE_SIZE) throw TlsFailure(ILLEGAL_PARAMETER, Error::TOO_LARGE);
    if (m_Messages.size() < size) return false;

    message.assign(m_Messages.begin(), m_Messages.begin() + size);
    m_Messages.erase(m_Messages.begin(), m_Messages.begin() + size);
    return true;
}

Bytes TlsClient::receiveMessage (const Waiting& waiting)
{
    Bytes rv;
    while (!takeMessage(rv)) {
        const Record record = receiveRecord(waiting);
        if (record.type == HANDSHAKE) {
            append(m_Messages, record.content);
        }
        else if (record.type == ALERT) {
            processAlert(record.content);
            if (m_IsServerFinished) throw Failure(Error::CUT);
        }
        else {
            throw TlsFailure(UNEXPECTED_MESSAGE);
        }
    }
    return rv;
}

//  5.1: a message before a change of the keys ends together with its record
void TlsClient::requireEndOfRecord (void) const
{
    if (!m_Messages.empty()) throw TlsFailure(UNEXPECTED_MESSAGE);
}

void TlsClient::receiveData (const Waiting& waiting)
{
    const Record record = receiveRecord(waiting);
    //  5.1: there are no other records between the parts of one message
    if ((record.type != HANDSHAKE) && !m_Messages.empty()) throw TlsFailure(UNEXPECTED_MESSAGE);

    Bytes message;
    switch (record.type) {
    case APPLICATION_DATA:
        m_Data = record.content;
        m_DataOffset = 0;
        break;
    case HANDSHAKE:
        append(m_Messages, record.content);
        while (takeMessage(message)) {
            processPostHandshake(message, waiting);
        }
        break;
    case ALERT:
        processAlert(record.content);
        break;
    default:
        throw TlsFailure(UNEXPECTED_MESSAGE);
    }
}

void TlsClient::processPostHandshake (const Bytes& message, const Waiting& waiting)
{
    if (m_IsTls12) {
        //  RFC 5246, 7.4.1.1, 7.2.2: a new handshake is refused, the connection goes on
        require_type(message, HELLO_REQUEST);
        body_of(message).requireEnd();
        const uint8_t WARNING = 1;
        sendRecords(ALERT, Bytes({ WARNING, NO_RENEGOTIATION }), waiting);
        return;
    }

    //  4.7.1: sessions are not resumed, so tickets are not needed
    if (type_of(message) == NEW_SESSION_TICKET) return;

    require_type(message, KEY_UPDATE);
    Reader reader = body_of(message);
    const uint32_t is_requested = reader.number(1);
    reader.requireEnd();
    if (is_requested > 1) throw TlsFailure(ILLEGAL_PARAMETER);
    requireEndOfRecord();
    m_ReadProtection.update();
    if (is_requested) {
        m_IsKeyUpdateAsked = true;
    }
}


}   //  end namespace Net

}   //  end namespace UapkiNS
