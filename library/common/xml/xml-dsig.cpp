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

#define FILE_MARKER "common/xml/xml-dsig.cpp"

#include "xml-dsig.h"
#include "byte-array.h"
#include "macros-internal.h"
#include "oid-utils.h"
#include "oids.h"
#include "uapkic-errors.h"
#include "uapki-errors.h"
#include <algorithm>
#include <cstring>
#include <set>


using namespace std;


namespace UapkiNS {

namespace XmlDsig {


const char* NS_DS                   = "http://www.w3.org/2000/09/xmldsig#";
const char* URI_ENVELOPED_SIGNATURE = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const char* URI_BASE64              = "http://www.w3.org/2000/09/xmldsig#base64";
const char* URI_XPATH               = "http://www.w3.org/TR/1999/REC-xpath-19991116";
const char* URI_XPATH_FILTER2       = "http://www.w3.org/2002/06/xmldsig-filter2";

#define URI_MORE_2001   "http://www.w3.org/2001/04/xmldsig-more#"
#define URI_MORE_2007   "http://www.w3.org/2007/05/xmldsig-more#"
#define URI_MORE_2021   "http://www.w3.org/2021/04/xmldsig-more#"
//  draft-eastlake-rfc9231bis-xmlsec-uris-09 (August 2026), 3.3.15 ML-DSA, 3.3.16 SLH-DSA: RFC 9231 has no identifiers of
//  them. To be compared with the RFC when it is published
#define URI_MORE_2026   "http://www.w3.org/2026/08/xmldsig-more#"
#define URI_XMLENC      "http://www.w3.org/2001/04/xmlenc#"

//  An algorithm of the library may have two identifiers: the first one is written, both are read
static const SignatureMethod SIGNATURE_METHODS[] = {
    { URI_MORE_2001 "dstu4145-dstu7564-256",    OID_DSTU4145_WITH_DSTU7564_256_PB,  HASH_ALG_DSTU7564_256,  false, false },
    { URI_MORE_2001 "dstu4145-dstu7564-384",    OID_DSTU4145_WITH_DSTU7564_384_PB,  HASH_ALG_DSTU7564_384,  false, false },
    { URI_MORE_2001 "dstu4145-dstu7564-512",    OID_DSTU4145_WITH_DSTU7564_512_PB,  HASH_ALG_DSTU7564_512,  false, false },
    { URI_MORE_2001 "dstu4145-gost34311",       OID_DSTU4145_PARAM_PB_LE,           HASH_ALG_GOST34311,     false, false },
    { "http://www.w3.org/2000/09/xmldsig#rsa-sha1", OID_RSA_WITH_SHA1,              HASH_ALG_SHA1,          false, false },
    { URI_MORE_2001 "rsa-sha224",               OID_RSA_WITH_SHA224,                HASH_ALG_SHA224,        false, false },
    { URI_MORE_2001 "rsa-sha256",               OID_RSA_WITH_SHA256,                HASH_ALG_SHA256,        false, false },
    { URI_MORE_2001 "rsa-sha384",               OID_RSA_WITH_SHA384,                HASH_ALG_SHA384,        false, false },
    { URI_MORE_2001 "rsa-sha512",               OID_RSA_WITH_SHA512,                HASH_ALG_SHA512,        false, false },
    { URI_MORE_2007 "sha1-rsa-MGF1",            OID_RSA_PSS,                        HASH_ALG_SHA1,          true,  false },
    { URI_MORE_2007 "sha224-rsa-MGF1",          OID_RSA_PSS,                        HASH_ALG_SHA224,        true,  false },
    { URI_MORE_2007 "sha256-rsa-MGF1",          OID_RSA_PSS,                        HASH_ALG_SHA256,        true,  false },
    { URI_MORE_2007 "sha384-rsa-MGF1",          OID_RSA_PSS,                        HASH_ALG_SHA384,        true,  false },
    { URI_MORE_2007 "sha512-rsa-MGF1",          OID_RSA_PSS,                        HASH_ALG_SHA512,        true,  false },
    { URI_MORE_2007 "sha3-224-rsa-MGF1",        OID_RSA_PSS,                        HASH_ALG_SHA3_224,      true,  false },
    { URI_MORE_2007 "sha3-256-rsa-MGF1",        OID_RSA_PSS,                        HASH_ALG_SHA3_256,      true,  false },
    { URI_MORE_2007 "sha3-384-rsa-MGF1",        OID_RSA_PSS,                        HASH_ALG_SHA3_384,      true,  false },
    { URI_MORE_2007 "sha3-512-rsa-MGF1",        OID_RSA_PSS,                        HASH_ALG_SHA3_512,      true,  false },
    { URI_MORE_2001 "ecdsa-sha1",               OID_ECDSA_WITH_SHA1,                HASH_ALG_SHA1,          false, true  },
    { URI_MORE_2001 "ecdsa-sha224",             OID_ECDSA_WITH_SHA224,              HASH_ALG_SHA224,        false, true  },
    { URI_MORE_2001 "ecdsa-sha256",             OID_ECDSA_WITH_SHA256,              HASH_ALG_SHA256,        false, true  },
    { URI_MORE_2001 "ecdsa-sha384",             OID_ECDSA_WITH_SHA384,              HASH_ALG_SHA384,        false, true  },
    { URI_MORE_2001 "ecdsa-sha512",             OID_ECDSA_WITH_SHA512,              HASH_ALG_SHA512,        false, true  },
    { URI_MORE_2021 "ecdsa-sha3-224",           OID_ECDSA_WITH_SHA3_224,            HASH_ALG_SHA3_224,      false, true  },
    { URI_MORE_2021 "ecdsa-sha3-256",           OID_ECDSA_WITH_SHA3_256,            HASH_ALG_SHA3_256,      false, true  },
    { URI_MORE_2021 "ecdsa-sha3-384",           OID_ECDSA_WITH_SHA3_384,            HASH_ALG_SHA3_384,      false, true  },
    { URI_MORE_2021 "ecdsa-sha3-512",           OID_ECDSA_WITH_SHA3_512,            HASH_ALG_SHA3_512,      false, true  },
    { URI_MORE_2021 "eddsa-ed25519",            OID_ED25519,                        HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2021 "eddsa-ed448",              OID_ED448,                          HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "ml-dsa-44",                OID_ML_DSA_44,                      HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "ml-dsa-65",                OID_ML_DSA_65,                      HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "ml-dsa-87",                OID_ML_DSA_87,                      HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-sha2-128s",        OID_SLH_DSA_SHA2_128S,              HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-sha2-128f",        OID_SLH_DSA_SHA2_128F,              HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-sha2-192s",        OID_SLH_DSA_SHA2_192S,              HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-sha2-192f",        OID_SLH_DSA_SHA2_192F,              HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-sha2-256s",        OID_SLH_DSA_SHA2_256S,              HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-sha2-256f",        OID_SLH_DSA_SHA2_256F,              HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-shake-128s",       OID_SLH_DSA_SHAKE_128S,             HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-shake-128f",       OID_SLH_DSA_SHAKE_128F,             HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-shake-192s",       OID_SLH_DSA_SHAKE_192S,             HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-shake-192f",       OID_SLH_DSA_SHAKE_192F,             HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-shake-256s",       OID_SLH_DSA_SHAKE_256S,             HASH_ALG_UNDEFINED,     false, false },
    { URI_MORE_2026 "slh-dsa-shake-256f",       OID_SLH_DSA_SHAKE_256F,             HASH_ALG_UNDEFINED,     false, false }
};

static const struct { const char* uri; HashAlg hashAlgo; } DIGEST_METHODS[] = {
    { URI_XMLENC "dstu7564-256",                HASH_ALG_DSTU7564_256 },
    { URI_XMLENC "dstu7564-384",                HASH_ALG_DSTU7564_384 },
    { URI_XMLENC "dstu7564-512",                HASH_ALG_DSTU7564_512 },
    { URI_XMLENC "gost34311",                   HASH_ALG_GOST34311 },
    { "http://www.w3.org/2000/09/xmldsig#sha1", HASH_ALG_SHA1 },
    { URI_MORE_2001 "sha224",                   HASH_ALG_SHA224 },
    { URI_XMLENC "sha256",                      HASH_ALG_SHA256 },
    { URI_MORE_2001 "sha384",                   HASH_ALG_SHA384 },
    { URI_XMLENC "sha512",                      HASH_ALG_SHA512 },
    { URI_MORE_2007 "sha3-224",                 HASH_ALG_SHA3_224 },
    { URI_MORE_2007 "sha3-256",                 HASH_ALG_SHA3_256 },
    { URI_MORE_2007 "sha3-384",                 HASH_ALG_SHA3_384 },
    { URI_MORE_2007 "sha3-512",                 HASH_ALG_SHA3_512 }
};


int errorOf (
        const Xml::Error error
)
{
    switch (error) {
    case Xml::Error::OK:            return RET_OK;
    case Xml::Error::TOO_BIG:
    case Xml::Error::TOO_DEEP:
    case Xml::Error::NOT_SUPPORTED: return RET_UAPKI_NOT_SUPPORTED;
    default:                        return RET_UAPKI_INVALID_STRUCT;
    }
}

static bool is_white_space (const char c)
{
    return (c == ' ') || (c == '\t') || (c == '\r') || (c == '\n');
}

static ByteArray* ba_from_string (const string& octets)
{
    return ba_alloc_from_uint8((const uint8_t*)octets.data(), octets.size());
}


const SignatureMethod* signatureMethodByUri (
        const string& uri
)
{
    for (const auto& it : SIGNATURE_METHODS) {
        if (uri == it.uri) return &it;
    }
    return nullptr;
}

const SignatureMethod* signatureMethodByAlgo (
        const string& signAlgo,
        const HashAlg hashAlgo
)
{
    for (const auto& it : SIGNATURE_METHODS) {
        if ((signAlgo == it.signAlgo) && (!it.isPss || (it.hashAlgo == hashAlgo))) return &it;
    }
    return nullptr;
}

HashAlg digestMethodByUri (
        const string& uri
)
{
    for (const auto& it : DIGEST_METHODS) {
        if (uri == it.uri) return it.hashAlgo;
    }
    return HASH_ALG_UNDEFINED;
}

const char* digestMethodUri (
        const HashAlg hashAlgo
)
{
    for (const auto& it : DIGEST_METHODS) {
        if (hashAlgo == it.hashAlgo) return it.uri;
    }
    return nullptr;
}

bool decodeBase64 (
        const string& text,
        ByteArray** baData
)
{
    string compact;
    compact.reserve(text.size());
    size_t padding = 0;
    for (const char c : text) {
        if (is_white_space(c)) continue;
        const bool is_digit = ((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) || ((c >= '0') && (c <= '9')) || (c == '+') || (c == '/');
        if (c == '=') padding++;
        else if (!is_digit || (padding > 0)) return false;
        compact += c;
    }
    if (compact.empty() || (compact.size() % 4 != 0) || (padding > 2)) return false;

    *baData = ba_alloc_from_base64(compact.c_str());
    return (*baData != nullptr);
}

string encodeBase64 (
        const ByteArray* baData
)
{
    static const char* DIGITS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const uint8_t* buf = ba_get_buf_const(baData);
    const size_t len = ba_get_len(baData);
    string rv;
    rv.reserve((len + 2) / 3 * 4);
    for (size_t i = 0; i < len; i += 3) {
        const size_t n = (len - i < 3) ? (len - i) : 3;
        const uint32_t v = ((uint32_t)buf[i] << 16) | ((n > 1) ? ((uint32_t)buf[i + 1] << 8) : 0) | ((n > 2) ? buf[i + 2] : 0);
        rv += DIGITS[(v >> 18) & 0x3F];
        rv += DIGITS[(v >> 12) & 0x3F];
        rv += (n > 1) ? DIGITS[(v >> 6) & 0x3F] : '=';
        rv += (n > 2) ? DIGITS[v & 0x3F] : '=';
    }
    return rv;
}

int digest (
        const HashAlg hashAlgo,
        const string& octets,
        ByteArray** baHash
)
{
    SmartBA sba_octets;
    if (!sba_octets.set(ba_from_string(octets))) return RET_UAPKI_GENERAL_ERROR;
    return ::hash(hashAlgo, sba_octets.get(), baHash);
}

int ecdsaValueToDer (
        const ByteArray* baValue,
        ByteArray** baDer
)
{
    const uint8_t* buf = ba_get_buf_const(baValue);
    const size_t len = ba_get_len(baValue);
    if (!buf || (len < 2) || (len % 2 != 0)) return RET_UAPKI_INVALID_STRUCT;

    vector<uint8_t> body;
    for (size_t half = 0; half < 2; half++) {
        const uint8_t* p = buf + half * (len / 2);
        size_t n = len / 2;
        while ((n > 1) && (*p == 0)) { p++; n--; }
        const bool pad = (*p & 0x80) != 0;
        const size_t int_len = n + (pad ? 1 : 0);
        if (int_len > 0x7F) return RET_UAPKI_INVALID_STRUCT;
        body.push_back(0x02);
        body.push_back((uint8_t)int_len);
        if (pad) body.push_back(0x00);
        body.insert(body.end(), p, p + n);
    }
    vector<uint8_t> der;
    der.push_back(0x30);
    if (body.size() > 0xFF) return RET_UAPKI_INVALID_STRUCT;
    if (body.size() > 0x7F) der.push_back(0x81);
    der.push_back((uint8_t)body.size());
    der.insert(der.end(), body.begin(), body.end());
    *baDer = ba_alloc_from_uint8(der.data(), der.size());
    return (*baDer) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

int ecdsaValueFromDer (
        const ByteArray* baDer,
        const size_t orderSize,
        ByteArray** baValue
)
{
    const uint8_t* buf = ba_get_buf_const(baDer);
    const size_t len = ba_get_len(baDer);
    if (!buf || (len < 8) || (buf[0] != 0x30)) return RET_UAPKI_INVALID_STRUCT;

    //  The signature is one the library made: SEQUENCE of two INTEGER in DER
    size_t pos = (buf[1] == 0x81) ? 3 : 2;
    vector<uint8_t> value(2 * orderSize, 0);
    for (size_t half = 0; half < 2; half++) {
        if ((pos + 2 > len) || (buf[pos] != 0x02) || (buf[pos + 1] > 0x7F)) return RET_UAPKI_INVALID_STRUCT;
        size_t n = buf[pos + 1];
        pos += 2;
        if ((n == 0) || (n > len - pos)) return RET_UAPKI_INVALID_STRUCT;
        const uint8_t* p = buf + pos;
        pos += n;
        while ((n > 0) && (*p == 0)) { p++; n--; }
        if (n > orderSize) return RET_UAPKI_INVALID_STRUCT;
        if (n > 0) memcpy(value.data() + (half + 1) * orderSize - n, p, n);
    }
    if (pos != len) return RET_UAPKI_INVALID_STRUCT;

    *baValue = ba_alloc_from_uint8(value.data(), value.size());
    return (*baValue) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

string algorithmOf (
        const Xml::Node* parent,
        const char* namespaceUri,
        const char* localName
)
{
    const Xml::Node* node = parent ? parent->child(namespaceUri, localName) : nullptr;
    const string* algorithm = node ? node->attribute("Algorithm") : nullptr;
    return algorithm ? *algorithm : string();
}

int parseDigest (
        const Xml::Node* parent,
        HashAlg& hashAlgo,
        ByteArray** baValue
)
{
    const Xml::Node* value = parent ? parent->child(NS_DS, "DigestValue") : nullptr;
    const string algorithm = algorithmOf(parent, NS_DS, "DigestMethod");
    string text;
    if (algorithm.empty() || !value || !value->textContent(text) || !decodeBase64(text, baValue)) return RET_UAPKI_INVALID_STRUCT;

    hashAlgo = digestMethodByUri(algorithm);
    return (hashAlgo != HASH_ALG_UNDEFINED) ? RET_OK : RET_UAPKI_UNSUPPORTED_ALG;
}

int parseC14nMethod (
        const Xml::Node* node,
        Xml::C14nAlgorithm& algorithm
)
{
    const string* uri = node ? node->attribute("Algorithm") : nullptr;
    if (!uri) return RET_UAPKI_INVALID_STRUCT;

    algorithm = Xml::C14nAlgorithm();
    if (!algorithm.setUri(*uri)) return RET_UAPKI_UNSUPPORTED_ALG;

    const Xml::Node* inclusive = (algorithm.method == Xml::C14nMethod::EXCLUSIVE) ? node->child(Xml::URI_C14N_EXCLUSIVE, "InclusiveNamespaces") : nullptr;
    const string* prefix_list = inclusive ? inclusive->attribute("PrefixList") : nullptr;
    if (prefix_list) {
        string prefix;
        for (size_t i = 0; i <= prefix_list->size(); i++) {
            if ((i < prefix_list->size()) && !is_white_space((*prefix_list)[i])) {
                prefix += (*prefix_list)[i];
                continue;
            }
            if (!prefix.empty()) algorithm.inclusivePrefixes.push_back((prefix == "#default") ? string() : prefix);
            prefix.clear();
        }
    }
    return RET_OK;
}

int canonicalizeElement (
        const Xml::Node* element,
        const Xml::C14nAlgorithm& algorithm,
        string& canonical,
        Xml::Budget* budget
)
{
    if (!element) return RET_UAPKI_INVALID_STRUCT;
    return errorOf(Xml::canonicalize(Xml::NodeSet(element, true), algorithm, canonical, budget));
}


int Reference::parse (
        const Xml::Node* iNode
)
{
    node = iNode;
    const string* s_uri = node->attribute("URI");
    const string* s_id = node->attribute("Id");
    const string* s_type = node->attribute("Type");
    hasUri = (s_uri != nullptr);
    if (s_uri) uri = *s_uri;
    if (s_id) id = *s_id;
    if (s_type) type = *s_type;

    const Xml::Node* node_transforms = node->child(NS_DS, "Transforms");
    if (node_transforms) {
        for (const auto& it : node_transforms->children) {
            if (!it->isElement()) continue;
            if (!it->isNamed(NS_DS, "Transform") || (transforms.size() == MAX_TRANSFORMS)) return RET_UAPKI_INVALID_STRUCT;
            transforms.push_back(it.get());
        }
    }
    return parseDigest(node, hashAlgo, &digestValue);
}

int resolveReference (
        const Xml::Document& document,
        const string& uri,
        Xml::NodeSet& nodeSet
)
{
    static const string XPOINTER_ROOT = "#xpointer(/)";
    static const string XPOINTER_ID = "#xpointer(id(";

    //  XML Signature, 4.4.3.3: a bare name and an empty URI - the node-set without comments
    nodeSet = Xml::NodeSet(document.document(), false);
    if (uri.empty()) return RET_OK;
    if (uri == XPOINTER_ROOT) {
        nodeSet.withComments = true;
        return RET_OK;
    }
    if (uri[0] != '#') return RET_UAPKI_NOT_SUPPORTED;

    string id = uri.substr(1);
    if (uri.compare(0, XPOINTER_ID.size(), XPOINTER_ID) == 0) {
        //  #xpointer(id('ID')) or #xpointer(id("ID"))
        const size_t start = XPOINTER_ID.size();
        if (uri.size() < start + 5) return RET_UAPKI_NOT_SUPPORTED;
        const char quote = uri[start];
        const size_t end = uri.size() - 3;
        if (((quote != '\'') && (quote != '"')) || (uri[end] != quote) || (uri.compare(end + 1, 2, "))") != 0)) return RET_UAPKI_NOT_SUPPORTED;
        id = uri.substr(start + 1, end - start - 1);
        nodeSet.withComments = true;
    }
    else if (id.compare(0, 9, "xpointer(") == 0) {
        return RET_UAPKI_NOT_SUPPORTED;
    }

    const vector<const Xml::Node*>& elements = document.elementsById(id);
    if (elements.size() != 1) return elements.empty() ? RET_UAPKI_CONTENT_NOT_PRESENT : RET_UAPKI_INVALID_COUNT_ITEMS;
    nodeSet.apex = elements[0];
    return RET_OK;
}


namespace {

//  The state between the transforms: octets or a node-set. A node-set of octets has its own document
struct TransformData {
    const Xml::Document*
                document;
    Xml::NodeSet
                nodeSet;
    bool        isNodeSet;
    string      octets;
    unique_ptr<Xml::Document>
                parsed;
    Xml::Budget&
                budget;

    explicit TransformData (Xml::Budget& iBudget) : document(nullptr), isNodeSet(false), budget(iBudget) {}

    int toOctets (const Xml::C14nAlgorithm& algorithm)
    {
        if (!isNodeSet) return RET_OK;
        isNodeSet = false;
        return errorOf(Xml::canonicalize(nodeSet, algorithm, octets, &budget));
    }

    int toNodeSet (void)
    {
        if (isNodeSet) return RET_OK;
        if (!budget.spend(octets.size())) return RET_UAPKI_NOT_SUPPORTED;
        unique_ptr<Xml::Document> doc(new Xml::Document());
        const Xml::Error error = doc->parse((const uint8_t*)octets.data(), octets.size(), Xml::ParseMode::GENERAL);
        if (error != Xml::Error::OK) return errorOf(error);
        parsed = std::move(doc);
        document = parsed.get();
        nodeSet = Xml::NodeSet(document->document(), true);
        isNodeSet = true;
        octets.clear();
        return RET_OK;
    }
};

//  The expression without white space
string xpath_of (const Xml::Node* node)
{
    string text, rv;
    if (!node || !node->textContent(text)) return rv;
    for (const char c : text) {
        if (!is_white_space(c)) rv += c;
    }
    return rv;
}

//  The expression is before + "prefix:Signature" + after, where the prefix is of XML Signature
bool is_signature_xpath (const Xml::Node* node, const string& xpath, const string& before, const string& after)
{
    static const string NAME = ":Signature";
    if ((xpath.size() <= before.size() + NAME.size() + after.size()) || (xpath.compare(0, before.size(), before) != 0)) return false;
    const size_t end = xpath.size() - after.size();
    if ((xpath.compare(end, after.size(), after) != 0) || (xpath.compare(end - NAME.size(), NAME.size(), NAME) != 0)) return false;
    const string* uri = node->namespaceOf(xpath.substr(before.size(), end - NAME.size() - before.size()));
    return uri && (*uri == NS_DS);
}

//  The XPath transforms are supported in the forms that exclude the signatures: all of them (the document may be
//  signed by several signers) or, as the enveloped signature transform does, the one of the reference
int apply_xpath (const Xml::Node* transform, const bool isFilter2, const Xml::Node* signature, TransformData& data)
{
    const string ns_xpath = isFilter2 ? URI_XPATH_FILTER2 : NS_DS;
    const vector<const Xml::Node*> expressions = transform->childElements(ns_xpath.c_str(), "XPath");
    if (expressions.empty() || (!isFilter2 && (expressions.size() != 1))) return RET_UAPKI_INVALID_STRUCT;

    const bool same_document = data.isNodeSet && !data.parsed;
    const int ret = data.toNodeSet();
    if (ret != RET_OK) return ret;

    for (const auto& it : expressions) {
        const string xpath = xpath_of(it);
        bool all = false, own = false;
        if (isFilter2) {
            const string* filter = it->attribute("Filter");
            if (!filter || (*filter != "subtract")) return RET_UAPKI_NOT_SUPPORTED;
            all = is_signature_xpath(it, xpath, "/descendant::", "") || is_signature_xpath(it, xpath, "//", "");
            own = is_signature_xpath(it, xpath, "here()/ancestor::", "[1]");
        }
        else {
            all = is_signature_xpath(it, xpath, "not(ancestor-or-self::", ")");
        }
        if (all) {
            data.nodeSet.excludedNamespace = NS_DS;
            data.nodeSet.excludedName = "Signature";
        }
        else if (own && same_document) {
            data.nodeSet.excluded.push_back(signature);
        }
        else {
            return RET_UAPKI_NOT_SUPPORTED;
        }
    }
    return RET_OK;
}

//  XML Signature, 6.6.2: of a node-set - the characters of its text nodes
void append_text (const Xml::NodeSet& nodeSet, const Xml::Node* node, string& text)
{
    const set<const Xml::Node*> excluded(nodeSet.excluded.begin(), nodeSet.excluded.end());
    vector<const Xml::Node*> stack(1, node);
    while (!stack.empty()) {
        const Xml::Node* it = stack.back();
        stack.pop_back();
        if ((excluded.count(it) > 0) || nodeSet.isExcludedByName(*it)) continue;
        if (it->type == Xml::NodeType::TEXT) text += it->text;
        for (size_t i = it->children.size(); i > 0; i--) {
            stack.push_back(it->children[i - 1].get());
        }
    }
}

int apply_base64 (TransformData& data)
{
    if (data.isNodeSet) {
        data.octets.clear();
        if (!data.nodeSet.isEmpty()) append_text(data.nodeSet, data.nodeSet.apex, data.octets);
        data.isNodeSet = false;
    }
    if (!data.budget.spend(data.octets.size())) return RET_UAPKI_NOT_SUPPORTED;
    SmartBA sba_decoded;
    if (std::all_of(data.octets.begin(), data.octets.end(), is_white_space)) {
        //  An object without data
        data.octets.clear();
        return RET_OK;
    }
    if (!decodeBase64(data.octets, &sba_decoded)) return RET_UAPKI_INVALID_STRUCT;
    data.octets.assign((const char*)ba_get_buf_const(sba_decoded.get()), sba_decoded.size());
    return RET_OK;
}

}   //  end anonymous namespace


int processReference (
        const Xml::Document& document,
        const Xml::Node* signature,
        const Reference& reference,
        const ByteArray* external,
        string& octets,
        const Xml::C14nAlgorithm& nodeSetC14n,
        string* notSupported,
        Xml::Budget* budget,
        bool* isTargetExcluded
)
{
    int ret = RET_OK;
    Xml::Budget unlimited;
    TransformData data(budget ? *budget : unlimited);
    string unused;
    string& subject = notSupported ? *notSupported : unused;    //  what is processed

    if (reference.isExternal()) {
        if (!external) return RET_UAPKI_CONTENT_NOT_PRESENT;
        data.octets.assign((const char*)ba_get_buf_const(external), ba_get_len(external));
    }
    else {
        subject = reference.uri;
        ret = resolveReference(document, reference.uri, data.nodeSet);
        if (ret != RET_OK) return ret;
        data.document = &document;
        data.isNodeSet = true;
    }

    for (const auto& it : reference.transforms) {
        const string* algorithm = it->attribute("Algorithm");
        Xml::C14nAlgorithm c14n;
        if (!algorithm) return RET_UAPKI_INVALID_STRUCT;

        subject = *algorithm;
        if (*algorithm == URI_ENVELOPED_SIGNATURE) {
            //  XML Signature, 6.6.4: only for a node-set of the document of the signature
            if (!data.isNodeSet || data.parsed) return RET_UAPKI_INVALID_STRUCT;
            data.nodeSet.excluded.push_back(signature);
        }
        else if (c14n.setUri(*algorithm)) {
            ret = parseC14nMethod(it, c14n);
            if (ret == RET_OK) ret = data.toNodeSet();
            if (ret == RET_OK) ret = data.toOctets(c14n);
        }
        else if (*algorithm == URI_BASE64) {
            ret = apply_base64(data);
        }
        else if ((*algorithm == URI_XPATH) || (*algorithm == URI_XPATH_FILTER2)) {
            ret = apply_xpath(it, (*algorithm == URI_XPATH_FILTER2), signature, data);
        }
        else {
            ret = RET_UAPKI_NOT_SUPPORTED;
        }
        if (ret != RET_OK) return ret;

        if (isTargetExcluded && data.isNodeSet && !data.parsed) {
            //  Of the document - its root element; what is outside of it does not count
            Xml::NodeSet target = data.nodeSet;
            if (target.apex == document.document()) target.apex = document.root();
            *isTargetExcluded = target.isEmpty() || (std::find(target.excluded.begin(), target.excluded.end(), target.apex) != target.excluded.end());
        }
    }

    //  XML Signature, 4.4.3.2: a node-set is hashed in the form of Canonical XML 1.0. Canonical XML 1.1 of a time-stamp does not
    //  support an element that inherits xml:base
    subject = "xml:base";
    ret = data.toOctets(nodeSetC14n);
    if (ret == RET_OK) octets.swap(data.octets);
    return ret;
}


}   //  end namespace XmlDsig

}   //  end namespace UapkiNS
