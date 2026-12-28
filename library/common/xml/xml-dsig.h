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

#ifndef UAPKI_XML_DSIG_H
#define UAPKI_XML_DSIG_H


#include "xml-c14n.h"
#include "hash.h"
#include "uapki-ns.h"


namespace UapkiNS {

//  XML Signature Syntax and Processing (https://www.w3.org/TR/xmldsig-core1/): the identifiers of the algorithms,
//  the values and the processing of the references. XAdES is above it
namespace XmlDsig {

extern const char* NS_DS;
extern const char* URI_ENVELOPED_SIGNATURE;
extern const char* URI_BASE64;
extern const char* URI_XPATH;
extern const char* URI_XPATH_FILTER2;

static const size_t MAX_REFERENCES = 1000;
static const size_t MAX_TRANSFORMS = 10;

//  RFC 9231; the identifiers of DSTU 4145 are those of the trusted list of Ukraine and of the examples of the
//  central certification authority (https://czo.gov.ua/testexamples)
struct SignatureMethod {
    const char* uri;
    const char* signAlgo;
    HashAlg     hashAlgo;   //  HASH_ALG_UNDEFINED - the algorithm signs the message itself (EdDSA, ML-DSA, SLH-DSA)
    bool        isPss;      //  RSASSA-PSS: MGF1 and the salt of the hash
    bool        isEcdsa;    //  the value is r | s, not ECDSA-Sig-Value
};

const SignatureMethod* signatureMethodByUri (
    const std::string& uri
);
//  signAlgo - as in CMS; hashAlgo - the hash of RSASSA-PSS, for other algorithms the identifier names it
const SignatureMethod* signatureMethodByAlgo (
    const std::string& signAlgo,
    const HashAlg hashAlgo
);
//  HASH_ALG_UNDEFINED - not supported
HashAlg digestMethodByUri (
    const std::string& uri
);
//  nullptr - no identifier
const char* digestMethodUri (
    const HashAlg hashAlgo
);

//  The error code of the reader and of the canonicalization
int errorOf (
    const Xml::Error error
);

//  xs:base64Binary: the alphabet, white space and the padding at the end; false for anything else
bool decodeBase64 (
    const std::string& text,
    ByteArray** baData
);
std::string encodeBase64 (
    const ByteArray* baData
);
int digest (
    const HashAlg hashAlgo,
    const std::string& octets,
    ByteArray** baHash
);
//  The value of ECDSA: two integers of the size of the order of the curve (RFC 9231, 2.3.6) and ECDSA-Sig-Value
int ecdsaValueToDer (
    const ByteArray* baValue,
    ByteArray** baDer
);
int ecdsaValueFromDer (
    const ByteArray* baDer,
    const size_t orderSize,
    ByteArray** baValue
);

//  The attribute Algorithm of the child element; an empty string if there is none
std::string algorithmOf (
    const Xml::Node* parent,
    const char* namespaceUri,
    const char* localName
);
//  A pair ds:DigestMethod, ds:DigestValue
int parseDigest (
    const Xml::Node* parent,
    HashAlg& hashAlgo,
    ByteArray** baValue
);
//  ds:CanonicalizationMethod or a ds:Transform of canonicalization, with InclusiveNamespaces
int parseC14nMethod (
    const Xml::Node* node,
    Xml::C14nAlgorithm& algorithm
);
//  Exclusive canonicalization or another one, of an element
int canonicalizeElement (
    const Xml::Node* element,
    const Xml::C14nAlgorithm& algorithm,
    std::string& canonical,
    Xml::Budget* budget = nullptr
);

//  ds:Reference
struct Reference {
    const Xml::Node*
                node;
    std::string id;
    bool        hasUri;
    std::string uri;
    std::string type;
    HashAlg     hashAlgo;
    SmartBA     digestValue;
    std::vector<const Xml::Node*>
                transforms;

    Reference (void) : node(nullptr), hasUri(false), hashAlgo(HASH_ALG_UNDEFINED) {}

    int parse (
        const Xml::Node* iNode
    );
    //  The data are not in the document of the signature
    bool isExternal (void) const { return !hasUri || (!uri.empty() && (uri[0] != '#')); }
};

//  What a same-document reference names: the whole document or the one element with the identifier.
//  RET_UAPKI_CONTENT_NOT_PRESENT - no such element, RET_UAPKI_INVALID_COUNT_ITEMS - more than one of them,
//  RET_UAPKI_NOT_SUPPORTED - another XPointer
int resolveReference (
    const Xml::Document& document,
    const std::string& uri,
    Xml::NodeSet& nodeSet
);

//  The octets that are hashed. signature - the ds:Signature of the reference; external - the data of an external
//  reference. RET_UAPKI_NOT_SUPPORTED - a transform the library does not have (XSLT, XPath other than the
//  exclusion of signatures), notSupported - its identifier or the URI of the reference; RET_UAPKI_INVALID_STRUCT - the
//  transforms cannot be applied to these data. nodeSetC14n - of a node-set the last transform gives: Canonical XML 1.0
//  for the digest of the reference, the algorithm of a time-stamp for its message imprint
int processReference (
    const Xml::Document& document,
    const Xml::Node* signature,
    const Reference& reference,
    const ByteArray* external,
    std::string& octets,
    const Xml::C14nAlgorithm& nodeSetC14n = Xml::C14nAlgorithm(Xml::C14nMethod::INCLUSIVE_10),
    std::string* notSupported = nullptr,
    Xml::Budget* budget = nullptr,
    bool* isTargetExcluded = nullptr    //  the transforms leave out what is named (of the document - its root element): it is not signed
);

}   //  end namespace XmlDsig

}   //  end namespace UapkiNS


#endif
