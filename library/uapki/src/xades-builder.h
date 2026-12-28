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

#ifndef UAPKI_NS_XADES_BUILDER_H
#define UAPKI_NS_XADES_BUILDER_H


#include "xades-signature.h"


namespace UapkiNS {

//  A new XAdES signature (ETSI EN 319 132-1, baseline) and the unsigned properties added to a signature. The document
//  is a string: the elements are inserted into it, its other octets are not changed
namespace Xades {

enum class Packaging : uint32_t {
    UNDEFINED   = 0,
    ENVELOPED   = 1,    //  the signature is the last child of the root element of the signed document
    ENVELOPING  = 2,    //  the data are in the signature: ds:Object with Base64
    DETACHED    = 3     //  the data are apart: the reference has their URI
};

//  An empty string is ENVELOPED
Packaging packagingFromString (
    const std::string& str
);

struct SignatureParams {
    Packaging   packaging;
    //  ENVELOPED. false: the reference excludes all the signatures of the document (XPath Filter 2.0) - other persons
    //  may sign it too; true: only this signature is excluded (the transform enveloped-signature, as trusted lists have
    //  it, ETSI TS 119 612) - any signature added later breaks this one
    bool        isEnvelopedSignatureTransform;
    std::string signAlgo;
    HashAlg     hashSignature;  //  of RSASSA-PSS
    HashAlg     hashDigest;
    const ByteArray*
                baSignerCert;
    uint64_t    signingTime;
    std::string signaturePolicyId;
    HashAlg     hashSignaturePolicy;
    SmartBA     signaturePolicyDigest;

    SignatureParams (void)
        : packaging(Packaging::ENVELOPED)
        , isEnvelopedSignatureTransform(false)
        , hashSignature(HASH_ALG_UNDEFINED)
        , hashDigest(HASH_ALG_UNDEFINED)
        , baSignerCert(nullptr)
        , signingTime(0)
        , hashSignaturePolicy(HASH_ALG_UNDEFINED)
    {}
};

//  The document with a signature that has no value yet. contents - the data: the XML document for ENVELOPED, else one
//  or more objects; baContentTimeStamp - a token over them (Signature::messageImprint), or nullptr; id - of the new
//  signature, an empty one is generated
int createSignature (
    const SignatureParams& params,
    const ExternalContents& contents,
    const ByteArray* baContentTimeStamp,
    std::string& id,
    std::string& document
);

//  The signature with this Id: its index in the document
int findSignature (
    const SignedDocument& signedDocument,
    const std::string& id,
    size_t& index
);

//  baSignature - as in CMS (ECDSA-Sig-Value for ECDSA), it is verified with the certificate of ds:KeyInfo
int setSignatureValue (
    std::string& document,
    const std::string& id,
    const ByteArray* baSignature
);

//  Where an unsigned property is added
struct PropertyPlace {
    enum class Kind { FIRST, AFTER_TIMESTAMP, LAST } kind;
    size_t      indexTimeStamp;     //  AFTER_TIMESTAMP: in Signature::timeStamps

    explicit PropertyPlace (const Kind iKind = Kind::LAST, const size_t iIndex = 0) : kind(iKind), indexTimeStamp(iIndex) {}
};

//  A child of xades:UnsignedSignatureProperties of the signature. attributes - with a space before each; content - its
//  elements, with the prefixes ds and xades
int addUnsignedProperty (
    std::string& document,
    const size_t indexSignature,
    const PropertyPlace& place,
    const char* namespaceUri,
    const char* localName,
    const std::string& attributes,
    const std::string& content
);

//  The content of a time-stamp property, of xades:CertificateValues, of xades:RevocationValues
std::string timeStampContent (
    const ByteArray* baToken
);
std::string certificateValues (
    const std::vector<const ByteArray*>& certs
);
std::string revocationValues (
    const std::vector<const ByteArray*>& crls,
    const std::vector<const ByteArray*>& ocspResponses
);

//  " Id=\"...\"" with a random value
int randomId (
    const char* prefix,
    std::string& attribute
);

//  The canonicalization of a new signature: exclusive, without comments
extern const Xml::C14nAlgorithm C14N_NEW;

}   //  end namespace Xades

}   //  end namespace UapkiNS


#endif
