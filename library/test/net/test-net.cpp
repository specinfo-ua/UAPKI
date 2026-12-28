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

//  Checks of common/net without a network: HKDF by RFC 5869, the keys and the records of TLS 1.3 by the trace of RFC 8448,
//  the keys of TLS 1.3 and TLS 1.2 by the vectors of NIST ACVP, addresses, and the TLS client against servers in the memory
//  that break the rules of RFC 9846 (TLS 1.3) and RFC 5246 (TLS 1.2) one at a time
//
//      test-net <vectors.txt>

#include "ec.h"
#include "hkdf.h"
#include "http-url.h"
#include "tls-client.h"
#include <algorithm>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>


using namespace std;
using namespace UapkiNS;
using namespace UapkiNS::Net;


static size_t count_checks = 0, count_failed = 0;

static void check (
        const string& name,
        const bool isOk,
        const string& details = string()
)
{
    count_checks++;
    if (!isOk) {
        count_failed++;
        cout << "FAILED: " << name << (details.empty() ? "" : " - ") << details << endl;
    }
}

static Bytes from_hex (
        const string& hex
)
{
    Bytes rv;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        rv.push_back((uint8_t)stoi(hex.substr(i, 2), nullptr, 16));
    }
    return rv;
}

static map<string, Bytes> read_vectors (
        const char* fileName
)
{
    map<string, Bytes> rv;
    ifstream file(fileName);
    string line;
    while (getline(file, line)) {
        const size_t pos = line.find(" = ");
        if ((pos != string::npos) && (line[0] != '#')) {
            rv[line.substr(0, pos)] = from_hex(line.substr(pos + 3));
        }
    }
    return rv;
}

static Bytes operator+ (
        const Bytes& a,
        const Bytes& b
)
{
    Bytes rv = a;
    rv.insert(rv.end(), b.begin(), b.end());
    return rv;
}

static ByteArray* new_ba (
        const Bytes& data
)
{
    return data.empty() ? ba_alloc() : ba_alloc_from_uint8(data.data(), data.size());
}

static Bytes bytes_of (
        const ByteArray* ba
)
{
    return Bytes(ba_get_buf_const(ba), ba_get_buf_const(ba) + ba_get_len(ba));
}


//  HKDF, keys and records

static void test_hkdf (
        map<string, Bytes>& vectors
)
{
    for (int i = 1; i <= 7; i++) {
        const HashAlg hash_alg = (i <= 3) ? HASH_ALG_SHA256 : HASH_ALG_SHA1;
        const string name = "hkdf-" + to_string(i);
        SmartBA ikm, salt, info, prk, okm, derived;
        ikm.set(new_ba(vectors[name + "-ikm"]));
        salt.set(new_ba(vectors[name + "-salt"]));
        info.set(new_ba(vectors[name + "-info"]));
        const Bytes& expected = vectors[name + "-okm"];
        check(name + " extract", (hkdf_extract(hash_alg, salt.get(), ikm.get(), &prk) == RET_OK) && (bytes_of(prk.get()) == vectors[name + "-prk"]));
        check(name + " expand", (hkdf_expand(hash_alg, prk.get(), info.get(), expected.size(), &okm) == RET_OK) && (bytes_of(okm.get()) == expected));
        check(name + " derive", (hkdf_derive(hash_alg, salt.get(), ikm.get(), info.get(), expected.size(), &derived) == RET_OK) && (bytes_of(derived.get()) == expected));
    }
}

static Bytes prf_bytes (
        const Bytes& secret,
        const char* label,
        const Bytes& seed,
        const size_t len
)
{
    SmartBA sba_secret;
    SecretBA result;
    sba_secret.set(new_ba(secret));
    prf12(sba_secret.get(), label, seed, len, result);
    return bytes_of(result.get());
}

static void test_nist_vectors (
        map<string, Bytes>& vectors
)
{
    size_t i = 1;
    for (; vectors.count("extended12-" + to_string(i) + "-main-secret"); i++) {
        const string name = "extended12-" + to_string(i);
        const Bytes& main_secret = vectors[name + "-main-secret"];
        const Bytes& key_block = vectors[name + "-key-block"];
        check(name + " main secret", prf_bytes(vectors[name + "-shared-secret"], "extended master secret", vectors[name + "-session-hash"], 48) == main_secret);
        check(name + " key block", prf_bytes(main_secret, "key expansion", vectors[name + "-server-random"] + vectors[name + "-client-random"], key_block.size()) == key_block);
    }
    check("the vectors of the extended main secret", i > 5);

    for (i = 1; vectors.count("main12-" + to_string(i) + "-main-secret"); i++) {
        const string name = "main12-" + to_string(i);
        const Bytes& main_secret = vectors[name + "-main-secret"];
        const Bytes& key_block = vectors[name + "-key-block"];
        check(name + " main secret", prf_bytes(vectors[name + "-shared-secret"], "master secret", vectors[name + "-hello-client-random"] + vectors[name + "-hello-server-random"], 48) == main_secret);
        check(name + " key block", prf_bytes(main_secret, "key expansion", vectors[name + "-server-random"] + vectors[name + "-client-random"], key_block.size()) == key_block);
    }
    check("the vectors of the main secret", i > 5);

    for (i = 1; vectors.count("schedule13-" + to_string(i) + "-shared-secret"); i++) {
        const string name = "schedule13-" + to_string(i);
        const Bytes hello = vectors[name + "-hello-client-random"] + vectors[name + "-hello-server-random"];
        const Bytes finished = hello + vectors[name + "-finished-server-random"];
        SmartBA shared_secret;
        shared_secret.set(new_ba(vectors[name + "-shared-secret"]));
        KeySchedule schedule;
        const auto secret_of = [&schedule](const char* label, const Bytes& messages) {
            SecretBA secret;
            schedule.deriveSecret(label, sha256(messages), secret);
            return bytes_of(secret.get());
        };
        schedule.toHandshakeSecret(shared_secret.get());
        check(name + " handshake secrets", (secret_of("c hs traffic", hello) == vectors[name + "-client-handshake"]) && (secret_of("s hs traffic", hello) == vectors[name + "-server-handshake"]));
        schedule.toMainSecret();
        check(name + " application secrets", (secret_of("c ap traffic", finished) == vectors[name + "-client-application"]) && (secret_of("s ap traffic", finished) == vectors[name + "-server-application"]));
    }
    check("the vectors of the key schedule", i > 5);
}

static RecordProtection& protection_of (
        RecordProtection& protection,
        const Bytes& trafficSecret
)
{
    SecretBA secret;
    *secret.renew() = new_ba(trafficSecret);
    protection.setSecret(secret);
    return protection;
}

static Bytes header_of (const Bytes& record) { return Bytes(record.begin(), record.begin() + 5); }
static Bytes fragment_of (const Bytes& record) { return Bytes(record.begin() + 5, record.end()); }

static void test_trace (
        map<string, Bytes>& v
)
{
    //  RFC 9846, 4.1: the hash of the first ClientHello in the message message_hash
    Bytes transcript = Bytes({ 254, 0, 0, 32 }) + sha256(v["client-hello-1"]) + v["hello-retry-request"] + v["client-hello-2"] + v["server-hello"];
    check("the transcript with HelloRetryRequest", sha256(transcript) == v["hash-to-server-hello"]);

    const Bytes& server_key = v["server-public-key"];
    SmartBA d, qx, qy, z;
    const unique_ptr<EcCtx, void (*)(EcCtx*)> ec(ec_alloc_default(EC_PARAMS_ID_NIST_P256), ec_free);
    d.set(new_ba(v["client-private-key"]));
    qx.set(new_ba(Bytes(server_key.begin() + 1, server_key.begin() + 33)));
    qy.set(new_ba(Bytes(server_key.begin() + 33, server_key.end())));
    check("ECDH", (ec_dh(ec.get(), false, d.get(), qx.get(), qy.get(), &z, nullptr) == RET_OK) && (bytes_of(z.get()) == v["shared-secret"]));

    KeySchedule schedule;
    SecretBA client_secret, server_secret;
    schedule.toHandshakeSecret(z.get());
    schedule.deriveSecret("c hs traffic", sha256(transcript), client_secret);
    schedule.deriveSecret("s hs traffic", sha256(transcript), server_secret);
    check("client_handshake_traffic_secret", bytes_of(client_secret.get()) == v["client-handshake-secret"]);
    check("server_handshake_traffic_secret", bytes_of(server_secret.get()) == v["server-handshake-secret"]);
    SmartBA key, iv;
    expandLabel(server_secret.get(), "key", Bytes(), 16, &key);
    expandLabel(server_secret.get(), "iv", Bytes(), 12, &iv);
    check("server_write_key", bytes_of(key.get()) == v["server-handshake-key"]);
    check("server_write_iv", bytes_of(iv.get()) == v["server-handshake-iv"]);

    RecordProtection from_server, from_client;
    from_server.setSecret(server_secret);
    from_client.setSecret(client_secret);
    Record record;
    const Bytes& flight_record = v["server-flight-record"];
    const Bytes& finished = v["server-finished"];
    check("the record of the server is opened", from_server.open(header_of(flight_record), fragment_of(flight_record), record)
        && (record.type == 22) && (record.content == v["server-flight"]));
    const Bytes before_finished(v["server-flight"].begin(), v["server-flight"].end() - finished.size());
    check("Finished of the server", Bytes({ 20, 0, 0, 32 }) + from_server.verifyData(sha256(transcript + before_finished)) == finished);
    transcript = transcript + v["server-flight"];

    schedule.toMainSecret();
    check("the transcript to Finished", sha256(transcript) == v["hash-to-server-finished"]);
    schedule.deriveSecret("c ap traffic", sha256(transcript), client_secret);
    schedule.deriveSecret("s ap traffic", sha256(transcript), server_secret);
    check("client_application_traffic_secret_0", bytes_of(client_secret.get()) == v["client-application-secret"]);
    check("server_application_traffic_secret_0", bytes_of(server_secret.get()) == v["server-application-secret"]);

    const Bytes& client_finished = v["client-finished"];
    check("Finished of the client", Bytes({ 20, 0, 0, 32 }) + from_client.verifyData(sha256(transcript)) == client_finished);
    check("the record of the client", from_client.seal(22, client_finished.data(), client_finished.size()) == v["client-finished-record"]);

    static const Bytes CLOSE_NOTIFY = { 1, 0 };
    from_client.setSecret(client_secret);
    from_server.setSecret(server_secret);
    check("the alert of the client", from_client.seal(21, CLOSE_NOTIFY.data(), CLOSE_NOTIFY.size()) == v["client-alert-record"]);
    const Bytes& alert_record = v["server-alert-record"];
    check("the alert of the server", from_server.open(header_of(alert_record), fragment_of(alert_record), record)
        && (record.type == 21) && (record.content == CLOSE_NOTIFY));

    //  Each octet of a record is protected; the number of the record too
    RecordProtection protection;
    for (size_t i = 0; i < alert_record.size(); i++) {
        Bytes changed = alert_record;
        changed[i] ^= 1;
        check("a changed octet " + to_string(i), !protection_of(protection, v["server-application-secret"]).open(header_of(changed), fragment_of(changed), record));
    }
    protection_of(protection, v["server-application-secret"]).open(header_of(alert_record), fragment_of(alert_record), record);
    check("a repeated record", !protection.open(header_of(alert_record), fragment_of(alert_record), record));
    check("a record without a tag", !protection.open(Bytes({ 23, 3, 3, 0, 16 }), Bytes(16), record));
}


//  Addresses

static string url_text (
        const function<Url(void)>& make
)
{
    try {
        const Url url = make();
        return url.origin() + "|" + url.host + "|" + to_string(url.port) + "|" + url.target + (url.isAddress ? "|address" : "");
    }
    catch (const Failure& failure) {
        return (failure.error == Error::URL) ? "refused" : "?";
    }
}

static void test_urls (void)
{
    const vector<pair<string, string>> addresses = {
        { "http://ca.example.ua/a/b.crl", "http://ca.example.ua|ca.example.ua|80|/a/b.crl" },
        { "HTTPS://CA.Example.UA:443/A?b=C#d", "https://ca.example.ua|ca.example.ua|443|/A?b=C" },
        { "https://ca.example.ua:8443", "https://ca.example.ua:8443|ca.example.ua|8443|/" },
        { "http://ca.example.ua?a=http://b/", "http://ca.example.ua|ca.example.ua|80|/?a=http://b/" },
        { "http://ca.example.ua:/x", "http://ca.example.ua|ca.example.ua|80|/x" },
        { "ca.example.ua/x", "http://ca.example.ua|ca.example.ua|80|/x" },
        { "ca.example.ua:81/x", "http://ca.example.ua:81|ca.example.ua|81|/x" },
        { "http://10.0.0.1/", "http://10.0.0.1|10.0.0.1|80|/|address" },
        { "http://[::1]:81/", "http://[::1]:81|::1|81|/|address" },
        { "https://[fe80::1]/", "https://[fe80::1]|fe80::1|443|/|address" },
        { "http://a/b c\r\nX: \xD0\xAF", "http://a|a|80|/b%20c%0D%0AX:%20%D0%AF" },
        { "ftp://a/", "refused" }, { "file:///etc/passwd", "refused" }, { "http:///x", "refused" }, { "", "refused" },
        { "http://user:password@a/", "refused" }, { "http://a\r\nX: y/", "refused" }, { "http://a b/", "refused" },
        { "http://\xD0\xB0.ua/", "refused" }, { "http://a:0/", "refused" }, { "http://a:65536/", "refused" },
        { "http://a:99999999999/", "refused" }, { "http://a:8x/", "refused" }, { "http://a:-1/", "refused" },
        { "http://[::1/", "refused" }, { "http://[::1]x/", "refused" }, { "http://[]/", "refused" }, { "http://[g::1]/", "refused" }
    };
    for (const auto& it : addresses) {
        const string text = url_text([&it]() { return Url(it.first); });
        check("the address " + it.first, text == it.second, text);
    }

    const Url base("http://a.ua:81/b/c?d");
    const vector<pair<string, string>> references = {
        { "https://e.ua/f", "https://e.ua|e.ua|443|/f" }, { "//e.ua/f", "http://e.ua|e.ua|80|/f" },
        { "/f?g", "http://a.ua:81|a.ua|81|/f?g" }, { "f", "http://a.ua:81|a.ua|81|/b/f" },
        { "?h", "http://a.ua:81|a.ua|81|/b/c?h" }, { "f?u=http://x/", "http://a.ua:81|a.ua|81|/b/f?u=http://x/" },
        { "ftp://e.ua/", "refused" }, { "mailto:x", "refused" }, { "javascript:alert(1)", "refused" }
    };
    for (const auto& it : references) {
        const string text = url_text([&]() { return base.resolve(it.first); });
        check("the reference " + it.first, text == it.second, text);
    }

    //  RFC 3986, 5.4: the examples of the standard. The address of a request has no fragment and always has a path
    const Url example("http://a/b/c/d;p?q");
    const vector<pair<string, string>> examples = {
        { "g", "http://a/b/c/g" }, { "./g", "http://a/b/c/g" }, { "g/", "http://a/b/c/g/" }, { "/g", "http://a/g" }, { "//g", "http://g/" },
        { "?y", "http://a/b/c/d;p?y" }, { "g?y", "http://a/b/c/g?y" }, { "#s", "http://a/b/c/d;p?q" }, { "g#s", "http://a/b/c/g" },
        { "g?y#s", "http://a/b/c/g?y" }, { ";x", "http://a/b/c/;x" }, { "g;x", "http://a/b/c/g;x" }, { "g;x?y#s", "http://a/b/c/g;x?y" },
        { "", "http://a/b/c/d;p?q" }, { ".", "http://a/b/c/" }, { "./", "http://a/b/c/" }, { "..", "http://a/b/" }, { "../", "http://a/b/" },
        { "../g", "http://a/b/g" }, { "../..", "http://a/" }, { "../../", "http://a/" }, { "../../g", "http://a/g" },
        { "../../../g", "http://a/g" }, { "../../../../g", "http://a/g" }, { "/./g", "http://a/g" }, { "/../g", "http://a/g" },
        { "g.", "http://a/b/c/g." }, { ".g", "http://a/b/c/.g" }, { "g..", "http://a/b/c/g.." }, { "..g", "http://a/b/c/..g" },
        { "./../g", "http://a/b/g" }, { "./g/.", "http://a/b/c/g/" }, { "g/./h", "http://a/b/c/g/h" }, { "g/../h", "http://a/b/c/h" },
        { "g;x=1/./y", "http://a/b/c/g;x=1/y" }, { "g;x=1/../y", "http://a/b/c/y" }, { "g?y/./x", "http://a/b/c/g?y/./x" },
        { "g?y/../x", "http://a/b/c/g?y/../x" }, { "g#s/./x", "http://a/b/c/g" }, { "g#s/../x", "http://a/b/c/g" },
        //  5.2.2: the same with a scheme and with a host
        { "https://e.ua/f/../g", "https://e.ua/g" }, { "//e.ua/./f", "http://e.ua/f" }
    };
    for (const auto& it : examples) {
        const Url url = example.resolve(it.first);
        check("the example " + it.first, url.origin() + url.target == it.second, url.origin() + url.target);
    }
    //  RFC 9112, 2.2: a value with a CR inside
    check("the reference with CR", url_text([&]() { return example.resolve("/f\rg"); }) == "refused");
}


//  A server in the memory. It does everything by the rules except the thing named in "fault"

static Bytes number (const size_t value, const size_t octets)
{
    Bytes rv;
    for (size_t i = octets; i > 0; i--) {
        rv.push_back((uint8_t)(value >> (8 * (i - 1))));
    }
    return rv;
}
static Bytes vec (const Bytes& data, const size_t octets) { return number(data.size(), octets) + data; }
static Bytes extension (const size_t type, const Bytes& data) { return number(type, 2) + vec(data, 2); }
static Bytes message (const uint8_t type, const Bytes& body) { return Bytes(1, type) + vec(body, 3); }
static Bytes plain_record (const uint8_t type, const Bytes& content) { return Bytes({ type, 3, 3 }) + vec(content, 2); }

static const uint8_t CCS = 20, ALERT = 21, HANDSHAKE = 22, DATA = 23;
static const Bytes RETRY_RANDOM = from_hex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");
static const string ANSWER = "the answer of the server";

//  A server in the memory: "fault" is the name of the rule it breaks
class MemoryServer : public Stream {
public:
    string      fault;
    size_t      partSize;           //  octets the client gets at once
    string      serverName;         //  what the client has sent
    Bytes       clientData;
    int         clientAlert;        //  -1 - none
    int         clientAlertLevel = -1;
    bool        isClientFinished;
    bool        hasClientCertificate;
    Bytes       certificate;
    Bytes       signedData;         //  what the signature of the server covers

    MemoryServer (const string& iFault)
        : fault(iFault), partSize(100000), clientAlert(-1), isClientFinished(false), hasClientCertificate(false)
        , certificate(700, 0x30), m_IsClosed(false)
    {}

    void send (const uint8_t* data, const size_t size, const Waiting&) override {
        m_Input.insert(m_Input.end(), data, data + size);
        while ((m_Input.size() >= 5) && (m_Input.size() >= 5u + m_Input[3] * 256 + m_Input[4])) {
            const size_t record_size = 5u + m_Input[3] * 256 + m_Input[4];
            const Bytes record(m_Input.begin(), m_Input.begin() + record_size);
            m_Input.erase(m_Input.begin(), m_Input.begin() + record_size);
            receiveRecord(record);
        }
    }
    size_t receive (uint8_t* buffer, const size_t size, const Waiting&) override {
        const size_t rv = min(min(size, partSize), m_Output.size());
        copy_n(m_Output.begin(), rv, buffer);
        m_Output.erase(m_Output.begin(), m_Output.begin() + rv);
        if ((rv == 0) && !m_IsClosed) throw Failure(Error::TIMEOUT);
        return rv;
    }
    void output (const Bytes& octets) { m_Output.insert(m_Output.end(), octets.begin(), octets.end()); }
    void close (void) { m_IsClosed = true; }

    //  Numbers for random damages, the same in each run
    uint32_t seed = 0;
    uint32_t random (void) { seed = seed * 1103515245 + 12345; return (seed >> 16) & 0x7FFF; }

protected:
    Bytes       m_Transcript;

    bool is (const string& name) const { return fault == name; }
    //  Changes, removes or repeats some octets of a message before it is protected
    void damage (Bytes& data) {
        if (!is("damage") || (random() % 3 == 0)) return;
        const size_t pos = random() % data.size(), size = 1 + random() % 4;
        switch (random() % 4) {
        case 0: data[pos] = (uint8_t)random(); break;
        case 1: data[pos] ^= (uint8_t)(1 << (random() % 8)); break;
        case 2: data.erase(data.begin() + pos, data.begin() + min(pos + size, data.size())); break;
        default: data.insert(data.begin() + pos, size, (uint8_t)random()); break;
        }
    }
    virtual void receiveRecord (const Bytes& raw) = 0;

private:
    Bytes       m_Input, m_Output;
    bool        m_IsClosed;
};

static map<size_t, Bytes> extensions_of (
        const Bytes& hello,
        const size_t offset
)
{
    map<size_t, Bytes> rv;
    for (size_t i = offset; i < hello.size(); ) {
        const size_t type = hello[i] * 256u + hello[i + 1], size = hello[i + 2] * 256u + hello[i + 3];
        rv[type] = Bytes(hello.begin() + i + 4, hello.begin() + i + 4 + size);
        i += 4 + size;
    }
    return rv;
}

//  TLS 1.3
class TestServer : public MemoryServer {
public:
    bool        isRetried;
    int         countKeyUpdates;
    int         countChangeCipherSpecs = 0;

    TestServer (const string& iFault)
        : MemoryServer(iFault), isRetried(false), countKeyUpdates(0)
    {}

    //  Records after the handshake
    void write (const uint8_t type, const Bytes& content) { output(m_Write.seal(type, content.data(), content.size())); }
    void write (const string& text) { write(DATA, Bytes(text.begin(), text.end())); }
    void updateKeys (const uint8_t request) {
        write(HANDSHAKE, message(24, Bytes(1, request)));
        m_Write.update();
    }
    RecordProtection& protection (void) { return m_Write; }


private:
    EcdhKey     m_Key;
    KeySchedule m_Schedule;
    RecordProtection
                m_Read, m_Write;
    SecretBA    m_ClientSecret, m_ServerSecret;
    Bytes       m_FirstHello;

    void receiveRecord (const Bytes& raw) override {
        Record record = { raw[0], fragment_of(raw) };
        if (raw[0] == CCS) countChangeCipherSpecs++;
        if (raw[0] == CCS) return;
        //  A ClientHello with such a cookie cannot be made, whatever comes is not read
        if (is("retry: a cookie that does not fit") && !m_Transcript.empty() && (raw[0] == HANDSHAKE)) { isRetried = true; return; }
        //  The client may refuse ServerHello before it has the keys
        if (m_Read.isOn() && (raw[0] != ALERT)) {
            if (!m_Read.open(header_of(raw), fragment_of(raw), record)) throw runtime_error("the client sends a wrong record");
        }
        if (record.type == ALERT) {
            clientAlert = record.content[1];
            clientAlertLevel = record.content[0];
        }
        else if (record.type == DATA) {
            clientData = clientData + record.content;
        }
        else if (record.content[0] == 1) {
            receiveClientHello(raw, record.content);
        }
        else if (record.content[0] == 11) {
            hasClientCertificate = (record.content == Bytes({ 11, 0, 0, 4, 0, 0, 0, 0 }));
            m_Transcript = m_Transcript + record.content;
        }
        else if (record.content[0] == 20) {
            isClientFinished = (record.content == message(20, m_Read.verifyData(sha256(m_Transcript))));
            m_Read.setSecret(m_ClientSecret);
        }
        else if (record.content == message(24, Bytes(1, 0))) {
            countKeyUpdates++;
            m_Read.update();
        }
        else {
            throw runtime_error("the client sends a wrong message");
        }
    }

    void receiveClientHello (const Bytes& record, const Bytes& hello) {
        const bool is_second = !m_Transcript.empty();
        check("the version of the record with ClientHello", record[2] == (is_second ? 3 : 1));
        check("compatibility mode: the session identifier", hello[38] == 32);
        const Bytes session_id(hello.begin() + 39, hello.begin() + 71);

        check("the cipher suites", Bytes(hello.begin() + 71, hello.begin() + 79) == Bytes({ 0, 6, 0x13, 1, 0xC0, 0x2B, 0xC0, 0x2F }));
        map<size_t, Bytes> extensions = extensions_of(hello, 39 + 32 + 8 + 2 + 2);
        check("the versions", extensions[43] == Bytes({ 4, 3, 4, 3, 3 }));
        if (extensions.count(0)) serverName.assign(extensions[0].begin() + 5, extensions[0].end());
        const Bytes client_key(extensions[51].begin() + 6, extensions[51].end());
        check("key_share", client_key.size() == 65);

        if (is("an alert")) { output(plain_record(ALERT, { 2, 40 })); return; }
        if (is("an alert about the version")) { output(plain_record(ALERT, { 2, 70 })); return; }

        const bool is_retry = !is_second && (fault.compare(0, 5, "retry") == 0);
        if (is_second) {
            check("the cookie comes back", extensions[44] == vec(Bytes(20, 7), 2));
            isRetried = true;
            //  4.2.2: the same ClientHello, only the cookie is added
            map<size_t, Bytes> without_cookie = extensions;
            without_cookie.erase(44);
            check("the second ClientHello differs in the cookie only", (Bytes(hello.begin() + 4, hello.begin() + 81) == Bytes(m_FirstHello.begin() + 4, m_FirstHello.begin() + 81))
                && (without_cookie == extensions_of(m_FirstHello, 39 + 32 + 8 + 2 + 2)));
        }
        if (!is_second) m_FirstHello = hello;
        m_Transcript = is_retry ? message(254, sha256(hello)) : m_Transcript + hello;
        if (is_retry) {
            Bytes retry_extensions = extension(43, { 3, 4 });
            if (!is("retry without changes")) retry_extensions = retry_extensions + extension(44, vec(Bytes(20, 7), 2));
            if (is("retry: a cookie that does not fit")) retry_extensions = extension(43, { 3, 4 }) + extension(44, vec(Bytes(65400, 7), 2));
            if (is("retry: another group")) retry_extensions = retry_extensions + extension(51, { 0, 0x18 });
            if (is("retry: the same group")) retry_extensions = retry_extensions + extension(51, { 0, 0x17 });
            if (is("retry: an unknown extension")) retry_extensions = retry_extensions + extension(16, {});
            sendServerHello(RETRY_RANDOM, session_id, retry_extensions);
            output(plain_record(CCS, { 1 }));
            return;
        }
        if (is("retry twice")) {
            sendServerHello(RETRY_RANDOM, session_id, extension(43, { 3, 4 }) + extension(44, vec(Bytes(20, 7), 2)));
            return;
        }

        Bytes server_key = m_Key.publicKey(), group = { 0, 0x17 }, version = { 3, 4 };
        if (is("a point not on the curve")) server_key[64] ^= 1;
        if (is("a compressed point")) server_key = Bytes(server_key.begin(), server_key.begin() + 33);
        if (is("another group")) group = { 0, 0x1D };
        if (is("TLS 1.2 in supported_versions")) version = { 3, 3 };
        if (is("an octet after the version in supported_versions")) version = { 3, 4, 0 };
        if (is("a point with another first octet")) server_key[0] = 6;
        Bytes list = extension(51, group + vec(server_key, 2));
        if (is("no key_share")) list.clear();
        if (!is("TLS 1.2 with a cipher suite of TLS 1.3") && !is("retry, then TLS 1.2")) list = list + extension(43, version);
        if (is("an unknown extension in ServerHello")) list = list + extension(0x1234, {});
        if (is("server_name in ServerHello")) list = list + extension(0, {});
        if (is("a repeated extension")) list = list + extension(43, version);
        sendServerHello(Bytes(32, 5), session_id, list);

        SecretBA shared_secret, client_secret, server_secret;
        if (!m_Key.agree(client_key, shared_secret)) throw runtime_error("the key of the client is wrong");
        m_Schedule.toHandshakeSecret(shared_secret.get());
        m_Schedule.deriveSecret("c hs traffic", sha256(m_Transcript), client_secret);
        m_Schedule.deriveSecret("s hs traffic", sha256(m_Transcript), server_secret);
        m_Read.setSecret(client_secret);
        m_Write.setSecret(server_secret);
        if (is("a wrong change_cipher_spec")) output(plain_record(CCS, { 2 }));
        output(plain_record(CCS, { 1 }));
        sendFlight();
    }

    void sendServerHello (const Bytes& random, const Bytes& sessionId, const Bytes& extensions) {
        Bytes session_id = sessionId;
        if (is("another session identifier")) session_id[0] ^= 1;
        Bytes hello = message(2, Bytes({ 3, (uint8_t)(is("a wrong legacy_version") ? 4 : 3) }) + random + vec(session_id, 1)
            + Bytes({ 0x13, (uint8_t)(is("another cipher suite") ? 2 : 1), (uint8_t)(is("compression") ? 1 : 0) }) + vec(extensions, 2));
        if (is("an octet after ServerHello")) { hello.push_back(0); hello[3]++; }
        if (is("a wrong length inside")) hello[hello.size() - extensions.size() - 1]++;
        damage(hello);
        m_Transcript = m_Transcript + hello;
        if (hello.empty()) return;
        if (is("HTTP instead of TLS")) { const string text = "HTTP/1.1 400 Bad Request\r\n\r\n"; output(Bytes(text.begin(), text.end())); close(); return; }
        if (is("data before the keys")) output(plain_record(DATA, Bytes(30)));
        if (is("messages in one record with ServerHello")) hello = hello + message(8, { 0, 0 });
        if (is("EncryptedExtensions in the record of ServerHello")) hello = hello + message(8, vec(extension(0, {}) + extension(10, vec({ 0, 0x17 }, 2)), 2));
        if (is("a plain record that is too long")) { output(plain_record(HANDSHAKE, Bytes((1 << 14) + 1))); return; }
        if (is("retry: a cookie that does not fit")) {
            //  The message is longer than a record
            for (size_t i = 0; i < hello.size(); i += 1 << 14) output(plain_record(HANDSHAKE, Bytes(hello.begin() + i, hello.begin() + min(i + (1 << 14), hello.size()))));
            return;
        }
        if (is("ServerHello by octets")) {
            for (const uint8_t it : hello) output(plain_record(HANDSHAKE, Bytes(1, it)));
            return;
        }
        output(plain_record(HANDSHAKE, hello));
    }

    void add (const Bytes& data) { m_Transcript = m_Transcript + data; m_Flight = m_Flight + data; }
    Bytes m_Flight;

    void sendFlight (void) {
        Bytes list = extension(0, {}) + extension(10, vec({ 0, 0x17 }, 2));
        if (is("ALPN that was not asked for")) list = list + extension(16, vec(vec({ 'h', '2' }, 1), 2));
        if (is("key_share in EncryptedExtensions")) list = list + extension(51, {});
        if (serverName.empty()) list = is("server_name that was not sent") ? extension(0, {}) : Bytes();
        if (!is("no EncryptedExtensions")) add(message(8, vec(list, 2)));
        //  The message has gone without protection, see sendServerHello()
        if (is("EncryptedExtensions in the record of ServerHello")) m_Flight.clear();

        if (is("a request of a certificate")) add(message(13, Bytes(1, 0) + vec(extension(13, vec({ 4, 3 }, 2)) + extension(0x7777, { 1 }), 2)));
        if (is("a request with a context")) add(message(13, vec({ 1 }, 1) + vec(extension(13, vec({ 4, 3 }, 2)), 2)));
        if (is("a request without algorithms")) add(message(13, Bytes(1, 0) + vec({}, 2)));

        Bytes entry = vec(certificate, 3) + vec(is("an extension of a certificate") ? extension(5, { 1 }) : Bytes(), 2);
        if (is("no certificates")) entry.clear();
        if (is("an empty certificate")) entry = vec(Bytes(), 3) + vec(Bytes(), 2);
        if (is("a huge message")) { output(m_Write.seal(HANDSHAKE, Bytes({ 11, 0xFF, 0xFF, 0xFF }).data(), 4)); return; }
        const size_t certificate_at = m_Flight.size();
        if (!is("no Certificate")) add(message(11, Bytes(1, 0) + vec(entry + entry, 3)));
        if (is("a context in Certificate")) m_Flight[certificate_at + 4] = 1;
        const string context = "TLS 1.3, server CertificateVerify";
        signedData = Bytes(64, 0x20) + Bytes(context.begin(), context.end()) + Bytes(1, 0) + sha256(m_Transcript);
        if (!is("no CertificateVerify")) add(message(15, Bytes({ 4, 3 }) + vec(Bytes(70, 9), 2)));

        Bytes verify_data = m_Write.verifyData(sha256(m_Transcript));
        if (is("a wrong Finished")) verify_data[31] ^= 1;
        if (is("a short Finished")) verify_data.pop_back();
        add(message(20, verify_data));
        damage(m_Flight);
        if (is("a message after Finished")) m_Flight = m_Flight + message(4, Bytes(20));

        if (is("a changed record")) {
            Bytes record = m_Write.seal(HANDSHAKE, m_Flight.data(), m_Flight.size());
            record[100] ^= 1;
            output(record);
        }
        else if (is("a record that is too long")) {
            output(Bytes({ 23, 3, 3 }) + vec(Bytes((1 << 14) + 18), 2));
        }
        else if (is("a record of padding only")) {
            const Bytes zeros(20, 0);
            output(m_Write.seal(0, zeros.data(), zeros.size()));
        }
        else if (is("an empty record")) {
            output(m_Write.seal(HANDSHAKE, nullptr, 0));
        }
        else if (is("a protected change_cipher_spec")) {
            const uint8_t one = 1;
            output(m_Write.seal(CCS, &one, 1));
        }
        else if (is("application data before Finished")) {
            output(m_Write.seal(DATA, m_Flight.data(), 10));
        }
        else if (is("a plain record after the keys")) {
            output(plain_record(HANDSHAKE, m_Flight));
        }
        else if (is("a closed connection")) {
            close();
            return;
        }
        else if (is("close_notify in the handshake")) {
            const Bytes alert = { 1, 0 };
            output(m_Write.seal(ALERT, alert.data(), alert.size()));
        }
        else if (is("an encrypted alert")) {
            const Bytes alert = { 2, 80 };
            output(m_Write.seal(ALERT, alert.data(), alert.size()));
        }
        else {
            //  By small records with padding: the messages do not coincide with the records
            for (size_t i = 0; i < m_Flight.size(); i += 100) {
                Bytes part(m_Flight.begin() + i, m_Flight.begin() + min(i + 100, m_Flight.size()));
                part.push_back(HANDSHAKE);
                output(m_Write.seal(0, (part + Bytes(i % 7, 0)).data(), part.size() + i % 7));
            }
        }

        m_Schedule.toMainSecret();
        m_Schedule.deriveSecret("c ap traffic", sha256(m_Transcript), m_ClientSecret);
        m_Schedule.deriveSecret("s ap traffic", sha256(m_Transcript), m_ServerSecret);
        m_Write.setSecret(m_ServerSecret);
    }
};


static const Waiting WAITING(60000);

static bool accept_server (const ServerProof&) { return true; }

//  The result of a handshake: the error and the alert of the client
static pair<Error, int> shake_hands (
        MemoryServer& server,
        const ServerCheck& checkServer = accept_server
)
{
    Error error = Error::OK;
    {
        TlsClient client(server);
        try {
            client.handshake("ca.example.ua", server.fault != "server_name that was not sent", checkServer, WAITING);
        }
        catch (const Failure& failure) {
            error = failure.error;
        }
    }
    return make_pair(error, server.clientAlert);
}

static void test_handshake (void)
{
    for (const size_t part_size : { 1, 7, 100000 }) {
        TestServer server("");
        server.partSize = part_size;
        ServerProof proof;
        const auto result = shake_hands(server, [&proof](const ServerProof& iProof) { proof = iProof; return true; });
        check("a handshake by " + to_string(part_size), (result.first == Error::OK) && server.isClientFinished, errorToStr(result.first));
        check("close_notify at the end", result.second == 0, to_string(result.second));
        check("server_name", server.serverName == "ca.example.ua", server.serverName);
        check("no certificate of the client without a request", !server.hasClientCertificate);
        check("the proof of the server", (proof.host == "ca.example.ua") && (proof.certificates.size() == 2) && (proof.certificates[0] == server.certificate)
            && (proof.signatureScheme == 0x0403) && (proof.signature == Bytes(70, 9)) && (proof.signedData == server.signedData));
    }

    TestServer stranger("");
    const auto refused = shake_hands(stranger, [](const ServerProof&) { return false; });
    check("a server that is not accepted", (refused.first == Error::TLS_SERVER) && (refused.second == 42) && !stranger.isClientFinished);

    TestServer by_address("server_name that was not sent");
    check("the address in digits is not sent", (shake_hands(by_address) == make_pair(Error::TLS_PROTOCOL, 110)) && by_address.serverName.empty());

    struct { const char* fault; Error error; int alert; } const cases[] = {
        { "retry", Error::OK, 0 },
        { "a request of a certificate", Error::OK, 0 },
        { "ServerHello by octets", Error::OK, 0 },
        //  4.2.4, 4.3.8
        { "retry without changes", Error::TLS_PROTOCOL, 47 },
        { "retry: another group", Error::TLS_PROTOCOL, 47 },
        { "retry: the same group", Error::TLS_PROTOCOL, 47 },
        { "retry: an unknown extension", Error::TLS_PROTOCOL, 110 },
        { "retry twice", Error::TLS_PROTOCOL, 10 },
        { "retry, then TLS 1.2", Error::TLS_PROTOCOL, 47 },
        { "retry: a cookie that does not fit", Error::TLS_PROTOCOL, 47 },
        //  4.2.3, 4.3, 4.3.1, 4.3.8, E.1
        { "TLS 1.2 with a cipher suite of TLS 1.3", Error::TLS_PROTOCOL, 47 },
        { "TLS 1.2 in supported_versions", Error::TLS_PROTOCOL, 47 },
        { "an octet after the version in supported_versions", Error::TLS_PROTOCOL, 50 },
        { "a wrong legacy_version", Error::TLS_PROTOCOL, 70 },
        { "another session identifier", Error::TLS_PROTOCOL, 47 },
        { "another cipher suite", Error::TLS_PROTOCOL, 47 },
        { "compression", Error::TLS_PROTOCOL, 47 },
        { "a point not on the curve", Error::TLS_PROTOCOL, 47 },
        { "a compressed point", Error::TLS_PROTOCOL, 47 },
        { "a point with another first octet", Error::TLS_PROTOCOL, 47 },
        { "another group", Error::TLS_PROTOCOL, 47 },
        { "no key_share", Error::TLS_PROTOCOL, 109 },
        { "an unknown extension in ServerHello", Error::TLS_PROTOCOL, 110 },
        { "server_name in ServerHello", Error::TLS_PROTOCOL, 47 },
        { "a repeated extension", Error::TLS_PROTOCOL, 47 },
        { "an octet after ServerHello", Error::TLS_PROTOCOL, 50 },
        { "a wrong length inside", Error::TLS_PROTOCOL, 50 },
        { "messages in one record with ServerHello", Error::TLS_PROTOCOL, 10 },
        { "EncryptedExtensions in the record of ServerHello", Error::TLS_PROTOCOL, 10 },
        { "an alert", Error::TLS_ALERT, -1 },
        { "an alert about the version", Error::TLS_VERSION, -1 },
        //  4.4, 4.5
        { "ALPN that was not asked for", Error::TLS_PROTOCOL, 110 },
        { "key_share in EncryptedExtensions", Error::TLS_PROTOCOL, 47 },
        { "no EncryptedExtensions", Error::TLS_PROTOCOL, 10 },
        { "a request with a context", Error::TLS_PROTOCOL, 47 },
        { "a request without algorithms", Error::TLS_PROTOCOL, 109 },
        { "no certificates", Error::TLS_PROTOCOL, 50 },
        { "an empty certificate", Error::TLS_PROTOCOL, 50 },
        { "a context in Certificate", Error::TLS_PROTOCOL, 47 },
        { "an extension of a certificate", Error::TLS_PROTOCOL, 110 },
        { "no Certificate", Error::TLS_PROTOCOL, 10 },
        { "no CertificateVerify", Error::TLS_PROTOCOL, 10 },
        { "a wrong Finished", Error::TLS_PROTOCOL, 51 },
        { "a short Finished", Error::TLS_PROTOCOL, 50 },
        { "a message after Finished", Error::TLS_PROTOCOL, 10 },
        { "a huge message", Error::TOO_LARGE, 47 },
        //  5, 5.1, 5.2, 5.4
        { "a wrong change_cipher_spec", Error::TLS_PROTOCOL, 10 },
        { "a protected change_cipher_spec", Error::TLS_PROTOCOL, 10 },
        { "a changed record", Error::TLS_PROTOCOL, 20 },
        { "a record that is too long", Error::TLS_PROTOCOL, 22 },
        { "a plain record that is too long", Error::TLS_PROTOCOL, 22 },
        { "a record of padding only", Error::TLS_PROTOCOL, 10 },
        { "an empty record", Error::TLS_PROTOCOL, 10 },
        { "data before the keys", Error::TLS_PROTOCOL, 10 },
        { "application data before Finished", Error::TLS_PROTOCOL, 10 },
        { "a plain record after the keys", Error::TLS_PROTOCOL, 10 },
        { "HTTP instead of TLS", Error::TLS_PROTOCOL, 10 },
        //  6
        { "a closed connection", Error::CUT, 0 },
        { "close_notify in the handshake", Error::CUT, 0 },
        { "an encrypted alert", Error::TLS_ALERT, -1 }
    };
    for (const auto& it : cases) {
        TestServer server(it.fault);
        const auto result = shake_hands(server);
        check(it.fault, (result.first == it.error) && (result.second == it.alert), string(errorToStr(result.first)) + ", the alert " + to_string(result.second));
        check(string(it.fault) + ": Finished of the client", server.isClientFinished == (it.error == Error::OK));
        check(string(it.fault) + ": the second ClientHello", server.isRetried == ((it.fault == string("retry")) || (it.fault == string("retry twice")) || (it.fault == string("retry, then TLS 1.2"))));
        check(string(it.fault) + ": the certificate of the client", server.hasClientCertificate == (it.fault == string("a request of a certificate")));
    }
}

//  The data after the handshake: "script" is what the server sends, the result - the data the client gets and the error
template <class Server>
struct ExchangeWith {
    Server      server;
    string      data;
    Error       error;

    explicit ExchangeWith (const function<void(Server&)>& script, const size_t partSize = 100000)
        : server(""), error(Error::OK)
    {
        server.partSize = partSize;
        TlsClient client(server);
        try {
            client.handshake("ca.example.ua", true, accept_server, WAITING);
            const Bytes request(20, 'r');
            client.send(request.data(), request.size(), WAITING);
            script(server);
            uint8_t buffer[10];
            while (const size_t size = client.receive(buffer, sizeof(buffer), WAITING)) {
                data.append((const char*)buffer, size);
            }
            client.send(request.data(), request.size(), WAITING);
        }
        catch (const Failure& failure) {
            error = failure.error;
        }
    }
};

typedef ExchangeWith<TestServer> Exchange;

static const Bytes CLOSE_ALERT = { 1, 0 };

static void test_data (void)
{
    const auto finish = [](TestServer& server) { server.write(ALERT, CLOSE_ALERT); };

    for (const size_t part_size : { 1, 100000 }) {
        const Exchange simple([&](TestServer& server) { server.write(ANSWER); server.write(""); server.write(ANSWER); finish(server); server.write("ignored"); }, part_size);
        check("data", (simple.error == Error::OK) && (simple.data == ANSWER + ANSWER), errorToStr(simple.error));
        check("data of the client", simple.server.clientData == Bytes(40, 'r'));
        check("the last alert", simple.server.clientAlert == 0);
    }

    const Exchange tickets([&](TestServer& server) {
        const Bytes ticket = message(4, Bytes(300, 1));
        server.write(HANDSHAKE, ticket + ticket);
        server.write(ANSWER);
        server.write(HANDSHAKE, Bytes(ticket.begin(), ticket.begin() + 50));
        server.write(HANDSHAKE, Bytes(ticket.begin() + 50, ticket.end()));
        finish(server);
    });
    check("tickets are ignored", (tickets.error == Error::OK) && (tickets.data == ANSWER), errorToStr(tickets.error));

    //  4.7.3
    const Exchange updates([&](TestServer& server) {
        server.write(ANSWER);
        server.updateKeys(0);
        server.write(ANSWER);
        server.updateKeys(1);
        server.updateKeys(1);
        server.write(ANSWER);
        finish(server);
    });
    check("new keys of the server", (updates.error == Error::OK) && (updates.data == ANSWER + ANSWER + ANSWER), errorToStr(updates.error));
    check("new keys of the client: one answer to several requests", (updates.server.countKeyUpdates == 1) && (updates.server.clientData == Bytes(40, 'r')));

    const Exchange canceled([&](TestServer& server) { server.write(ALERT, { 1, 90 }); server.write(ANSWER); finish(server); });
    check("user_canceled", (canceled.error == Error::OK) && (canceled.data == ANSWER), errorToStr(canceled.error));

    struct { const char* name; function<void(TestServer&)> script; Error error; int alert; } const cases[] = {
        { "the end without close_notify", [](TestServer& s) { s.write(ANSWER); s.close(); }, Error::CUT, 0 },
        { "the end inside a record", [](TestServer& s) { s.output({ 23, 3, 3, 0, 40, 1, 2 }); s.close(); }, Error::CUT, 0 },
        { "a fatal alert", [](TestServer& s) { s.write(ALERT, { 2, 80 }); }, Error::TLS_ALERT, -1 },
        { "an unknown alert is fatal", [](TestServer& s) { s.write(ALERT, { 1, 200 }); }, Error::TLS_ALERT, -1 },
        { "two alerts in a record", [](TestServer& s) { s.write(ALERT, { 1, 0, 1, 0 }); }, Error::TLS_PROTOCOL, 50 },
        { "a request of a certificate after the handshake", [](TestServer& s) { s.write(HANDSHAKE, message(13, { 1, 1, 0, 0 })); }, Error::TLS_PROTOCOL, 10 },
        { "a wrong KeyUpdate", [](TestServer& s) { s.write(HANDSHAKE, message(24, Bytes(1, 2))); }, Error::TLS_PROTOCOL, 47 },
        { "an empty KeyUpdate", [](TestServer& s) { s.write(HANDSHAKE, message(24, {})); }, Error::TLS_PROTOCOL, 50 },
        { "a message after KeyUpdate", [](TestServer& s) { s.write(HANDSHAKE, message(24, Bytes(1, 0)) + message(4, Bytes(9))); }, Error::TLS_PROTOCOL, 10 },
        { "KeyUpdate without new keys", [](TestServer& s) { s.write(HANDSHAKE, message(24, Bytes(1, 0))); s.write(ANSWER); }, Error::TLS_PROTOCOL, 20 },
        { "new keys without KeyUpdate", [](TestServer& s) { s.protection().update(); s.write(ANSWER); }, Error::TLS_PROTOCOL, 20 },
        { "data inside a message", [](TestServer& s) { s.write(HANDSHAKE, { 4, 0, 0, 9 }); s.write(ANSWER); }, Error::TLS_PROTOCOL, 10 },
        { "change_cipher_spec after the handshake", [](TestServer& s) { s.output(plain_record(CCS, { 1 })); }, Error::TLS_PROTOCOL, 10 },
        { "plain data", [](TestServer& s) { s.output(plain_record(ALERT, CLOSE_ALERT)); }, Error::TLS_PROTOCOL, 10 },
        { "a record of padding only after the handshake", [](TestServer& s) { const Bytes zeros(20, 0); s.output(s.protection().seal(0, zeros.data(), zeros.size())); s.write(ANSWER); }, Error::TLS_PROTOCOL, 10 },
        { "a silent server", [](TestServer&) {}, Error::TIMEOUT, 0 }
    };
    for (const auto& it : cases) {
        const Exchange exchange(it.script);
        check(it.name, (exchange.error == it.error) && (exchange.server.clientAlert == it.alert)
            , string(errorToStr(exchange.error)) + ", the alert " + to_string(exchange.server.clientAlert));
    }

    //  A request greater than a record
    TestServer server("");
    TlsClient client(server);
    client.handshake("ca.example.ua", true, accept_server, WAITING);
    Bytes large(100000);
    for (size_t i = 0; i < large.size(); i++) {
        large[i] = (uint8_t)(i * 7);
    }
    client.send(large.data(), large.size(), WAITING);
    check("a large request", server.clientData == large);
}

//  Whatever the server sends, the client ends with an answer or with an error
template <class Server>
static void test_damages (void)
{
    size_t count_errors = 0;
    for (uint32_t i = 0; i < 1000; i++) {
        Server server("damage");
        server.seed = i;
        server.close();
        count_errors += (shake_hands(server).first != Error::OK) ? 1 : 0;

        const ExchangeWith<Server> exchange([i](Server& s) {
            s.seed = i;
            for (int j = 0; j < 5; j++) {
                Bytes message(1 + s.random() % 30);
                for (auto& it : message) it = (uint8_t)s.random();
                if (s.random() % 2) message[0] = (s.random() % 2) ? 4 : 24;
                if (message.size() > 3) message[1] = message[2] = 0;
                s.write((uint8_t)(20 + s.random() % 5), message);
            }
            s.write(ALERT, CLOSE_ALERT);
            s.close();
        });
        count_errors += (exchange.error != Error::OK) ? 1 : 0;
    }
    check("damaged messages are refused", (count_errors > 1000) && (count_errors < 2000), to_string(count_errors));
}


//  TLS 1.2 (RFC 5246): a full handshake with ECDHE on secp256r1 and AES-128-GCM
class TestServer12 : public MemoryServer {
public:
    vector<int> alerts;

    TestServer12 (const string& iFault)
        : MemoryServer(iFault), m_CountClientRecords(0), m_HasExtendedSecret(iFault != "no extended main secret")
    {}

    void write (const uint8_t type, const Bytes& content) { output(seal(type, content)); }
    void write (const string& text) { write(DATA, Bytes(text.begin(), text.end())); }
    Bytes seal (const uint8_t type, const Bytes& content) { return m_Write.seal(type, content.data(), content.size()); }

private:
    EcdhKey     m_Key;
    RecordProtection12
                m_Read, m_Write;
    uint8_t     m_CountClientRecords;
    bool        m_HasExtendedSecret;
    Bytes       m_ClientRandom, m_ServerRandom, m_MainSecret, m_KeyBlock;

    void add (Bytes& flight, const Bytes& message) { m_Transcript = m_Transcript + message; flight = flight + message; }

    void receiveRecord (const Bytes& raw) override {
        Record record = { raw[0], fragment_of(raw) };
        if (m_Read.isOn()) {
            check("the explicit part of the nonce", Bytes(raw.begin() + 5, raw.begin() + 13) == Bytes({ 0, 0, 0, 0, 0, 0, 0, m_CountClientRecords }));
            m_CountClientRecords++;
            if (!m_Read.open(header_of(raw), fragment_of(raw), record)) {
                //  After a damaged ServerHello or ServerKeyExchange the keys may be different
                if (is("damage")) { close(); return; }
                throw runtime_error("the client sends a wrong record");
            }
        }
        if (record.type == CCS) {
            check("change_cipher_spec of the client", !m_Read.isOn() && (record.content == Bytes(1, 1)));
            m_Read.setKeys(&m_KeyBlock[0], &m_KeyBlock[32]);
        }
        else if (record.type == ALERT) {
            clientAlert = record.content[1];
            alerts.push_back(clientAlert);
        }
        else if (record.type == DATA) {
            clientData = clientData + record.content;
        }
        else if (record.content[0] == 1) {
            receiveClientHello(record.content);
        }
        else if (record.content[0] == 11) {
            hasClientCertificate = (record.content == Bytes({ 11, 0, 0, 3, 0, 0, 0 }));
            m_Transcript = m_Transcript + record.content;
        }
        else if (record.content[0] == 16) {
            receiveClientKey(record.content);
        }
        else if (record.content[0] == 20) {
            isClientFinished = (record.content == message(20, prf_bytes(m_MainSecret, "client finished", sha256(m_Transcript), 12)));
            m_Transcript = m_Transcript + record.content;
            sendFinished();
        }
        else {
            throw runtime_error("the client sends a wrong message");
        }
    }

    void receiveClientHello (const Bytes& hello) {
        m_Transcript = hello;
        m_ClientRandom = Bytes(hello.begin() + 6, hello.begin() + 38);
        map<size_t, Bytes> extensions = extensions_of(hello, 39 + 32 + 8 + 2 + 2);
        serverName.assign(extensions[0].begin() + 5, extensions[0].end());
        check("the extensions for TLS 1.2", (extensions[11] == Bytes({ 1, 0 })) && extensions.count(23) && extensions[23].empty() && (extensions[0xFF01] == Bytes(1, 0)));

        m_ServerRandom = Bytes(32, 5);
        const Bytes downgrade = from_hex("444F574E47524400");
        if (is("a server with TLS 1.3") || is("a server with TLS 1.2 chooses TLS 1.1")) copy(downgrade.begin(), downgrade.end(), m_ServerRandom.end() - 8);
        if (is("a server with TLS 1.3")) m_ServerRandom.back() = 1;

        Bytes session_id(32, 9);
        if (is("no session identifier")) session_id.clear();
        if (is("the session of the client")) session_id.assign(hello.begin() + 39, hello.begin() + 71);
        if (is("a session identifier of 33 octets")) session_id = Bytes(33, 9);
        if (is("a warning before ServerHello")) output(plain_record(ALERT, { 1, 112 }));
        Bytes list = extension(0, {}) + extension(11, { 1, 0 });
        if (!is("no renegotiation_info")) list = list + extension(0xFF01, is("renegotiation_info of an old connection") ? Bytes(13, 12) : Bytes(1, 0));
        if (m_HasExtendedSecret) list = list + extension(23, {});
        if (is("ALPN that was not asked for")) list = list + extension(16, vec(vec({ 'h', '2' }, 1), 2));
        if (is("a session ticket that was not asked for")) list = list + extension(35, {});
        if (is("key_share")) list = list + extension(51, { 0, 0x17 });
        Bytes suite = { 0xC0, (uint8_t)((partSize == 7) ? 0x2B : 0x2F) };
        if (is("AES-256")) suite = { 0xC0, 0x30 };
        if (is("RSA key exchange")) suite = { 0, 0x9C };

        Bytes flight;
        add(flight, message(2, Bytes({ 3, (uint8_t)(is("TLS 1.1") ? 2 : 3) }) + m_ServerRandom + vec(session_id, 1) + suite
            + Bytes(1, is("compression") ? 1 : 0) + (is("no extensions") ? Bytes() : vec(list, 2))));
        if (is("change_cipher_spec before the keys")) {
            output(plain_record(HANDSHAKE, flight) + plain_record(CCS, { 1 }));
            return;
        }

        Bytes certificates = vec(certificate, 3) + vec(certificate, 3);
        if (is("no certificates")) certificates.clear();
        if (is("an empty certificate")) certificates = vec(certificate, 3) + vec(Bytes(), 3);
        if (!is("no Certificate")) add(flight, message(11, vec(certificates, 3)));

        Bytes public_key = m_Key.publicKey();
        if (is("a point not on the curve")) public_key[64] ^= 1;
        if (is("a compressed point")) public_key.resize(33);
        Bytes params = Bytes({ 3, 0, 0x17 }) + vec(public_key, 1);
        if (is("another group")) params[2] = 0x1D;
        if (is("an explicit curve")) params[0] = 1;
        signedData = m_ClientRandom + m_ServerRandom + params;
        Bytes key_exchange = params + Bytes({ 4, 3 }) + vec(Bytes(70, 9), 2);
        if (is("an octet after the signature")) key_exchange.push_back(0);
        if (!is("no ServerKeyExchange")) add(flight, message(12, key_exchange));

        if (is("a request of a certificate")) add(flight, message(13, vec({ 1, 64 }, 1) + vec({ 4, 3, 8, 4 }, 2) + vec(vec(Bytes(10, 1), 2), 2)));
        if (is("change_cipher_spec before ServerHelloDone")) {
            output(plain_record(HANDSHAKE, flight) + plain_record(CCS, { 1 }));
            return;
        }
        if (is("Finished instead of ServerHelloDone")) add(flight, message(20, Bytes(12)));
        add(flight, message(14, is("an octet in ServerHelloDone") ? Bytes(1, 0) : Bytes()));
        if (is("a message after ServerHelloDone")) flight = flight + message(0, {});
        if (is("the start of Finished in the record of ServerHelloDone")) flight = flight + Bytes({ 20, 0 });

        damage(flight);
        for (size_t i = 0; i < flight.size(); i += 100) {
            output(plain_record(HANDSHAKE, Bytes(flight.begin() + i, flight.begin() + min(i + 100, flight.size()))));
        }
    }

    void receiveClientKey (const Bytes& key_exchange) {
        m_Transcript = m_Transcript + key_exchange;
        SecretBA shared_secret;
        check("ClientKeyExchange", (key_exchange.size() == 4 + 1 + 65) && (key_exchange[4] == 65));
        if (!m_Key.agree(Bytes(key_exchange.begin() + 5, key_exchange.end()), shared_secret)) throw runtime_error("the key of the client is wrong");
        m_MainSecret = m_HasExtendedSecret ? prf_bytes(bytes_of(shared_secret.get()), "extended master secret", sha256(m_Transcript), 48)
            : prf_bytes(bytes_of(shared_secret.get()), "master secret", m_ClientRandom + m_ServerRandom, 48);
        m_KeyBlock = prf_bytes(m_MainSecret, "key expansion", m_ServerRandom + m_ClientRandom, 40);
    }

    void sendFinished (void) {
        if (is("an alert instead of change_cipher_spec")) { output(plain_record(ALERT, { 2, 40 })); return; }
        if (is("close_notify instead of change_cipher_spec")) { output(plain_record(ALERT, { 1, 0 })); return; }
        if (is("a ticket that was not asked for")) output(plain_record(HANDSHAKE, message(4, Bytes(20))));
        if (is("a warning before change_cipher_spec")) output(plain_record(ALERT, { 1, 112 }));
        m_Write.setKeys(&m_KeyBlock[16], &m_KeyBlock[36]);

        if (is("a wrong change_cipher_spec")) output(plain_record(CCS, { 2 }));
        else if (is("a long change_cipher_spec")) output(plain_record(CCS, { 1, 1 }));
        else if (!is("no change_cipher_spec")) output(plain_record(CCS, { 1 }));

        Bytes verify_data = prf_bytes(m_MainSecret, "server finished", sha256(m_Transcript), 12);
        if (is("a wrong Finished")) verify_data[11] ^= 1;
        if (is("a short Finished")) verify_data.pop_back();
        if (is("Finished of the client")) verify_data = prf_bytes(m_MainSecret, "client finished", sha256(m_Transcript), 12);
        Bytes finished = message(20, verify_data) + (is("a message after Finished") ? message(0, {}) : Bytes());
        if (is("the start of Finished in the record of ServerHelloDone")) finished.erase(finished.begin(), finished.begin() + 2);
        damage(finished);
        Bytes record = seal(HANDSHAKE, finished);
        if (is("a changed record")) record[20] ^= 1;
        if (is("a changed nonce")) record[12] ^= 1;
        if (is("a changed tag")) record.back() ^= 1;
        if (is("a changed type")) record[0] = DATA;
        if (is("a plain Finished")) record = plain_record(HANDSHAKE, finished);
        if (is("a record without the tag")) record = Bytes({ HANDSHAKE, 3, 3 }) + vec(Bytes(23), 2);
        if (is("a record that is too long")) record = Bytes({ HANDSHAKE, 3, 3 }) + vec(Bytes((1 << 14) + 25), 2);
        output(record);
    }
};

static void test_tls12 (void)
{
    for (const size_t part_size : { 1, 7, 100000 }) {
        TestServer12 server("");
        server.partSize = part_size;
        ServerProof proof;
        const auto result = shake_hands(server, [&proof](const ServerProof& iProof) { proof = iProof; return true; });
        check("TLS 1.2: a handshake by " + to_string(part_size), (result == make_pair(Error::OK, 0)) && server.isClientFinished, errorToStr(result.first));
        check("TLS 1.2: server_name", server.serverName == "ca.example.ua", server.serverName);
        check("TLS 1.2: the proof of the server", (proof.host == "ca.example.ua") && (proof.certificates.size() == 2) && (proof.certificates[0] == server.certificate)
            && (proof.signatureScheme == 0x0403) && (proof.signature == Bytes(70, 9)) && (proof.signedData == server.signedData));
    }

    TestServer12 stranger("");
    check("TLS 1.2: a server that is not accepted", (shake_hands(stranger, [](const ServerProof&) { return false; }) == make_pair(Error::TLS_SERVER, 42)) && !stranger.isClientFinished);

    struct { const char* fault; Error error; int alert; } const cases[] = {
        { "no extended main secret", Error::OK, 0 },
        { "no session identifier", Error::OK, 0 },
        { "a request of a certificate", Error::OK, 0 },
        //  7.2.2: a warning (here unrecognized_name of RFC 6066, 3) does not end the connection
        { "a warning before ServerHello", Error::OK, 0 },
        { "a warning before change_cipher_spec", Error::OK, 0 },
        //  RFC 9846, 4.2.3, E.1
        { "TLS 1.1", Error::TLS_VERSION, 70 },
        { "a server with TLS 1.3", Error::TLS_PROTOCOL, 47 },
        { "a server with TLS 1.2 chooses TLS 1.1", Error::TLS_PROTOCOL, 47 },
        //  7.4.1.3, 7.4.1.4; RFC 5746, 3.4; RFC 9325, 3.5
        { "the session of the client", Error::TLS_PROTOCOL, 47 },
        { "a session identifier of 33 octets", Error::TLS_PROTOCOL, 50 },
        { "AES-256", Error::TLS_PROTOCOL, 47 },
        { "RSA key exchange", Error::TLS_PROTOCOL, 47 },
        { "compression", Error::TLS_PROTOCOL, 47 },
        { "no renegotiation_info", Error::TLS_PROTOCOL, 40 },
        { "renegotiation_info of an old connection", Error::TLS_PROTOCOL, 40 },
        { "no extensions", Error::TLS_PROTOCOL, 40 },
        { "ALPN that was not asked for", Error::TLS_PROTOCOL, 110 },
        { "a session ticket that was not asked for", Error::TLS_PROTOCOL, 110 },
        { "key_share", Error::TLS_PROTOCOL, 47 },
        //  7.4.2, 7.4.3, 7.4.5; RFC 8422, 5.4, 5.11
        { "no Certificate", Error::TLS_PROTOCOL, 10 },
        { "no certificates", Error::TLS_PROTOCOL, 50 },
        { "an empty certificate", Error::TLS_PROTOCOL, 50 },
        { "no ServerKeyExchange", Error::TLS_PROTOCOL, 10 },
        { "a point not on the curve", Error::TLS_PROTOCOL, 47 },
        { "a compressed point", Error::TLS_PROTOCOL, 47 },
        { "another group", Error::TLS_PROTOCOL, 47 },
        { "an explicit curve", Error::TLS_PROTOCOL, 47 },
        { "an octet after the signature", Error::TLS_PROTOCOL, 50 },
        { "an octet in ServerHelloDone", Error::TLS_PROTOCOL, 50 },
        { "Finished instead of ServerHelloDone", Error::TLS_PROTOCOL, 10 },
        { "a message after ServerHelloDone", Error::TLS_PROTOCOL, 10 },
        { "the start of Finished in the record of ServerHelloDone", Error::TLS_PROTOCOL, 10 },
        //  7.1, 7.4.9
        { "change_cipher_spec before the keys", Error::TLS_PROTOCOL, 10 },
        { "change_cipher_spec before ServerHelloDone", Error::TLS_PROTOCOL, 10 },
        { "no change_cipher_spec", Error::TLS_PROTOCOL, 10 },
        { "a wrong change_cipher_spec", Error::TLS_PROTOCOL, 10 },
        { "a long change_cipher_spec", Error::TLS_PROTOCOL, 10 },
        { "a ticket that was not asked for", Error::TLS_PROTOCOL, 10 },
        { "an alert instead of change_cipher_spec", Error::TLS_ALERT, -1 },
        { "close_notify instead of change_cipher_spec", Error::CUT, 0 },
        { "a wrong Finished", Error::TLS_PROTOCOL, 51 },
        { "a short Finished", Error::TLS_PROTOCOL, 50 },
        { "Finished of the client", Error::TLS_PROTOCOL, 51 },
        { "a message after Finished", Error::TLS_PROTOCOL, 10 },
        //  6.2.3.3; RFC 5288, 3
        { "a plain Finished", Error::TLS_PROTOCOL, 20 },
        { "a changed record", Error::TLS_PROTOCOL, 20 },
        { "a changed nonce", Error::TLS_PROTOCOL, 20 },
        { "a changed tag", Error::TLS_PROTOCOL, 20 },
        { "a changed type", Error::TLS_PROTOCOL, 20 },
        { "a record without the tag", Error::TLS_PROTOCOL, 20 },
        { "a record that is too long", Error::TLS_PROTOCOL, 22 }
    };
    for (const auto& it : cases) {
        TestServer12 server(it.fault);
        const auto result = shake_hands(server);
        check(string("TLS 1.2: ") + it.fault, result == make_pair(it.error, it.alert), string(errorToStr(result.first)) + ", the alert " + to_string(result.second));
        check(string("TLS 1.2: ") + it.fault + ": the certificate of the client", server.hasClientCertificate == (it.fault == string("a request of a certificate")));
    }

    typedef ExchangeWith<TestServer12> Exchange12;
    for (const size_t part_size : { 1, 100000 }) {
        const Exchange12 simple([](TestServer12& s) { s.write(ANSWER); s.write(""); s.write(ANSWER); s.write(ALERT, CLOSE_ALERT); s.write("ignored"); }, part_size);
        check("TLS 1.2: data", (simple.error == Error::OK) && (simple.data == ANSWER + ANSWER), errorToStr(simple.error));
        check("TLS 1.2: data of the client", (simple.server.clientData == Bytes(40, 'r')) && (simple.server.alerts == vector<int>({ 0 })));
    }

    const Exchange12 renegotiation([](TestServer12& s) { s.write(ANSWER); s.write(HANDSHAKE, message(0, {})); s.write(ANSWER); s.write(ALERT, CLOSE_ALERT); });
    check("TLS 1.2: a renegotiation is refused", (renegotiation.error == Error::OK) && (renegotiation.data == ANSWER + ANSWER) && (renegotiation.server.alerts == vector<int>({ 100, 0 })), errorToStr(renegotiation.error));

    const Exchange12 warning([](TestServer12& s) { s.write(ALERT, { 1, 112 }); s.write(ANSWER); s.write(ALERT, CLOSE_ALERT); });
    check("TLS 1.2: a warning, then data", (warning.error == Error::OK) && (warning.data == ANSWER), errorToStr(warning.error));

    const Exchange12 greatest([](TestServer12& s) { s.write(string(1 << 14, 'x')); s.write(ALERT, CLOSE_ALERT); });
    check("TLS 1.2: a record of the greatest size", (greatest.error == Error::OK) && (greatest.data == string(1 << 14, 'x')), errorToStr(greatest.error));

    struct { const char* name; function<void(TestServer12&)> script; Error error; int alert; } const data_cases[] = {
        { "the end without close_notify", [](TestServer12& s) { s.write(ANSWER); s.close(); }, Error::CUT, 0 },
        { "a fatal alert", [](TestServer12& s) { s.write(ALERT, { 2, 80 }); }, Error::TLS_ALERT, -1 },
        { "a repeated record", [](TestServer12& s) { const Bytes record = s.seal(DATA, Bytes(9)); s.output(record + record); }, Error::TLS_PROTOCOL, 20 },
        { "a lost record", [](TestServer12& s) { (void)s.seal(DATA, Bytes(9)); s.write(ANSWER); }, Error::TLS_PROTOCOL, 20 },
        { "plain data", [](TestServer12& s) { s.output(plain_record(DATA, Bytes(40))); }, Error::TLS_PROTOCOL, 20 },
        { "a plain alert", [](TestServer12& s) { s.output(plain_record(ALERT, CLOSE_ALERT)); }, Error::TLS_PROTOCOL, 20 },
        { "KeyUpdate of TLS 1.3", [](TestServer12& s) { s.write(HANDSHAKE, message(24, Bytes(1, 0))); }, Error::TLS_PROTOCOL, 10 },
        { "change_cipher_spec after the handshake", [](TestServer12& s) { s.write(CCS, Bytes(1, 1)); }, Error::TLS_PROTOCOL, 10 },
        { "an empty handshake record", [](TestServer12& s) { s.write(HANDSHAKE, Bytes()); }, Error::TLS_PROTOCOL, 10 },
        { "a silent server", [](TestServer12&) {}, Error::TIMEOUT, 0 }
    };
    for (const auto& it : data_cases) {
        const Exchange12 exchange(it.script);
        check(string("TLS 1.2: ") + it.name, (exchange.error == it.error) && (exchange.server.clientAlert == it.alert)
            , string(errorToStr(exchange.error)) + ", the alert " + to_string(exchange.server.clientAlert));
    }

    TestServer12 server("");
    TlsClient client(server);
    client.handshake("ca.example.ua", true, accept_server, WAITING);
    const Bytes large(100000, 7);
    client.send(large.data(), large.size(), WAITING);
    check("TLS 1.2: a large request", server.clientData == large);
}

//  What the client itself sends. RFC 6066, 3: the name of the server has no dot at its end. RFC 9846, 6: close_notify is
//  a warning, an alert about an error is fatal. RFC 9846, E.4: one change_cipher_spec before the second flight
static void test_client_records (void)
{
    TestServer server("");
    {
        TlsClient client(server);
        client.handshake("ca.example.ua.", true, accept_server, WAITING);
    }
    check("server_name without the dot at the end", server.serverName == "ca.example.ua", server.serverName);
    check("close_notify is a warning", (server.clientAlert == 0) && (server.clientAlertLevel == 1), to_string(server.clientAlertLevel));
    check("one change_cipher_spec of the client", server.countChangeCipherSpecs == 1, to_string(server.countChangeCipherSpecs));

    TestServer retry("retry");
    shake_hands(retry);
    check("one change_cipher_spec of the client after a retry", retry.countChangeCipherSpecs == 1, to_string(retry.countChangeCipherSpecs));

    TestServer wrong("a wrong Finished");
    shake_hands(wrong);
    check("an alert about an error is fatal", (wrong.clientAlert == 51) && (wrong.clientAlertLevel == 2), to_string(wrong.clientAlertLevel));
}

static Error error_of (
        const function<void(void)>& action
)
{
    try {
        action();
    }
    catch (const Failure& failure) {
        return failure.error;
    }
    return Error::OK;
}

//  RFC 9846, 5.1, 6, 6.2: no data goes without a handshake and after an alert about an error
template <class Server>
static void test_closed (
        const string& version
)
{
    const Bytes request(20, 'r');
    uint8_t buffer[10];
    const auto handshake = [](TlsClient& client) { return error_of([&]() { client.handshake("ca.example.ua", true, accept_server, WAITING); }); };
    const auto send = [&](TlsClient& client) { return error_of([&]() { client.send(request.data(), request.size(), WAITING); }); };
    const auto receive = [&](TlsClient& client) { return error_of([&]() { client.receive(buffer, sizeof(buffer), WAITING); }); };
    const auto is_closed = [&](TlsClient& client, const Server& server) {
        return (send(client) == Error::CONNECTION_LOST) && (receive(client) == Error::CONNECTION_LOST) && server.clientData.empty();
    };

    Server unused("");
    TlsClient idle(unused);
    check(version + ": no data without a handshake", is_closed(idle, unused));

    Server refused("no Certificate");
    TlsClient failed(refused);
    check(version + ": no data after a handshake that failed", (handshake(failed) == Error::TLS_PROTOCOL) && is_closed(failed, refused));

    Server alerting("");
    TlsClient alerted(alerting);
    check(version + ": a handshake", handshake(alerted) == Error::OK);
    alerting.write(ALERT, { 2, 80 });
    alerting.write(ANSWER);
    check(version + ": no data after an alert of the server", (receive(alerted) == Error::TLS_ALERT) && is_closed(alerted, alerting));

    Server forging("");
    TlsClient deceived(forging);
    check(version + ": a handshake", handshake(deceived) == Error::OK);
    forging.output(plain_record(DATA, Bytes(40)));
    forging.write(ANSWER);
    check(version + ": no data after an alert of the client", (receive(deceived) == Error::TLS_PROTOCOL) && (forging.clientAlert == 20) && is_closed(deceived, forging));
}


//  TLS 1.2: a connection of more than 255 records. The number of a record takes 8 octets, it is the explicit part of
//  the nonce of the client (RFC 5288, 3) and a part of the additional data (RFC 5246, 6.2.3.3)
class LongServer12 : public MemoryServer {
public:
    size_t      countClientRecords;

    LongServer12 (void)
        : MemoryServer(""), countClientRecords(0)
    {}

    void write (const uint8_t type, const Bytes& content) { output(m_Write.seal(type, content.data(), content.size())); }

private:
    EcdhKey     m_Key;
    RecordProtection12
                m_Read, m_Write;
    Bytes       m_ClientRandom, m_MainSecret, m_KeyBlock;

    void receiveRecord (const Bytes& raw) override {
        Record record = { raw[0], fragment_of(raw) };
        if (m_Read.isOn()) {
            check("TLS 1.2: the number of a record in the nonce", Bytes(raw.begin() + 5, raw.begin() + 13) == Bytes(4, 0) + number(countClientRecords, 4));
            if (countClientRecords == 256) {
                //  With a number of one octet in the additional data this record would be opened as the first one
                RecordProtection12 first;
                first.setKeys(&m_KeyBlock[0], &m_KeyBlock[32]);
                check("TLS 1.2: the number of a record in the additional data", !first.open(header_of(raw), fragment_of(raw), record));
            }
            countClientRecords++;
            if (!m_Read.open(header_of(raw), fragment_of(raw), record)) throw runtime_error("the client sends a wrong record");
        }
        if (record.type == CCS) {
            m_Read.setKeys(&m_KeyBlock[0], &m_KeyBlock[32]);
        }
        else if (record.type == ALERT) {
            clientAlert = record.content[1];
        }
        else if (record.type == DATA) {
            clientData = clientData + record.content;
        }
        else if (record.content[0] == 1) {
            m_ClientRandom = Bytes(record.content.begin() + 6, record.content.begin() + 38);
            const Bytes flight = message(2, Bytes({ 3, 3 }) + Bytes(32, 5) + vec(Bytes(32, 9), 1) + Bytes({ 0xC0, 0x2F, 0 }) + vec(extension(0xFF01, Bytes(1, 0)) + extension(23, {}), 2))
                + message(11, vec(vec(certificate, 3), 3))
                + message(12, Bytes({ 3, 0, 0x17 }) + vec(m_Key.publicKey(), 1) + Bytes({ 4, 3 }) + vec(Bytes(70, 9), 2))
                + message(14, {});
            m_Transcript = record.content + flight;
            output(plain_record(HANDSHAKE, flight));
        }
        else if (record.content[0] == 16) {
            m_Transcript = m_Transcript + record.content;
            SecretBA shared_secret;
            if (!m_Key.agree(Bytes(record.content.begin() + 5, record.content.end()), shared_secret)) throw runtime_error("the key of the client is wrong");
            m_MainSecret = prf_bytes(bytes_of(shared_secret.get()), "extended master secret", sha256(m_Transcript), 48);
            m_KeyBlock = prf_bytes(m_MainSecret, "key expansion", Bytes(32, 5) + m_ClientRandom, 40);
        }
        else if (record.content[0] == 20) {
            m_Transcript = m_Transcript + record.content;
            output(plain_record(CCS, { 1 }));
            m_Write.setKeys(&m_KeyBlock[16], &m_KeyBlock[36]);
            write(HANDSHAKE, message(20, prf_bytes(m_MainSecret, "server finished", sha256(m_Transcript), 12)));
        }
        else {
            throw runtime_error("the client sends a wrong message");
        }
    }
};

static void test_long_connection12 (void)
{
    LongServer12 server;
    TlsClient client(server);
    client.handshake("ca.example.ua", true, accept_server, WAITING);

    const size_t count = 300;
    const Bytes request(20, 'r');
    string answers;
    uint8_t buffer[100];
    for (size_t i = 0; i < count; i++) {
        client.send(request.data(), request.size(), WAITING);
        server.write(DATA, Bytes(ANSWER.begin(), ANSWER.end()));
        answers.append((const char*)buffer, client.receive(buffer, sizeof(buffer), WAITING));
    }
    //  Finished of the client is its first protected record
    check("TLS 1.2: 300 records of the client", (server.countClientRecords == 1 + count) && (server.clientData == Bytes(count * request.size(), 'r')));
    check("TLS 1.2: 300 records of the server", answers.size() == count * ANSWER.size());
}


int main (int argc, char* argv[])
{
    if (argc != 2) {
        cout << "test-net <vectors.txt>" << endl;
        return 2;
    }
    map<string, Bytes> vectors = read_vectors(argv[1]);
    if (vectors.empty() || (uapkic_init(nullptr, nullptr) != RET_OK)) {
        cout << "no vectors or no random numbers" << endl;
        return 2;
    }

    test_hkdf(vectors);
    test_trace(vectors);
    test_nist_vectors(vectors);
    test_urls();
    test_handshake();
    test_data();
    test_tls12();
    test_damages<TestServer>();
    test_damages<TestServer12>();
    test_client_records();
    test_closed<TestServer>("TLS 1.3");
    test_closed<TestServer12>("TLS 1.2");
    test_long_connection12();

    uapkic_deinit();
    cout << (count_checks - count_failed) << " of " << count_checks << " checks are passed" << endl;
    return (count_failed == 0) ? 0 : 1;
}
