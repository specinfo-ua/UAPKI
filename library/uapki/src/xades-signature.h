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

#ifndef UAPKI_NS_XADES_SIGNATURE_H
#define UAPKI_NS_XADES_SIGNATURE_H


#include "attribute-helper.h"
#include "content-hasher.h"
#include "verify-status.h"
#include "xml-dsig.h"
#include <functional>
#include <map>
#include <set>


namespace UapkiNS {

//  XAdES (ETSI EN 319 132-1 V1.3.1): what a signature of an XML document has - the references, the signed and the
//  unsigned properties - and the values computed over it. The verification is doc-verify, one with CAdES
namespace Xades {

extern const char* NS_XADES_132;
extern const char* NS_XADES_141;
extern const char* TYPE_SIGNED_PROPERTIES;

//  The data outside of the document of the signature (a detached signature)
struct ExternalContent {
    std::string uri;            //  as in ds:Reference; empty - of the only external reference
    std::string mimeType;       //  for a new signature
    bool        isDigest;
    HashAlg     digestAlgo;     //  isDigest: HASH_ALG_UNDEFINED - told by the length
    ContentHasher
                hasher;
    mutable bool
                isUsed;         //  a reference names it
    mutable bool
                isCounted;      //  Work::addExternal()

    ExternalContent (void) : isDigest(false), digestAlgo(HASH_ALG_UNDEFINED), isUsed(false), isCounted(false) {}
};

//  The digest that is given is of this algorithm: by its name, else by its length
bool isDigestOf (
    const ExternalContent& content,
    const HashAlg hashAlgo
);

class ExternalContents {
    std::vector<std::unique_ptr<ExternalContent>>
                m_Items;
public:
    ExternalContent& add (void);
    bool empty (void) const { return m_Items.empty(); }
    const std::vector<std::unique_ptr<ExternalContent>>& items (void) const { return m_Items; }
    //  nullptr - no content for the reference. isOnly - the signature names one external object. hashAlgo - of the reference: of several digests
    //  of the object the one of this algorithm
    const ExternalContent* find (
        const std::string& uri,
        const bool isOnly,
        const HashAlg hashAlgo = HASH_ALG_UNDEFINED
    ) const;
};


struct Reference : public XmlDsig::Reference {
    std::string key;                    //  a hash, equal for the references that give the same octets
    const Xml::Node*
                target;                 //  what is named: an element, the whole document; nullptr - external data, not found
    bool        isSignedProperties;     //  the target is the xades:SignedProperties of this signature
    bool        isKeyInfo;              //  the target is the ds:KeyInfo of this signature
    std::string mimeType;               //  xades:DataObjectFormat
    std::string description;
    DigestVerifyStatus
                status;
    const Reference*
                manifest;               //  the reference to the ds:Manifest this one is in; nullptr - it is of ds:SignedInfo
    int         error;                  //  why the digest is not computed
    std::string notSupported;           //  RET_UAPKI_NOT_SUPPORTED: what exactly
    bool        isEmpty;                //  the transforms leave out what is named: it is not signed

    Reference (void)
        : target(nullptr), isSignedProperties(false), isKeyInfo(false), status(DigestVerifyStatus::UNDEFINED), manifest(nullptr), error(RET_OK), isEmpty(false) {}
};

struct TimeStamp {
    enum class Kind : uint32_t {
        ALL_DATA_OBJECTS        = 0,
        INDIVIDUAL_DATA_OBJECTS = 1,
        SIGNATURE               = 2,
        ARCHIVE                 = 3,
        ARCHIVE_OLD             = 4     //  of the namespace v1.3.2: its message imprint is computed in another way
    };
    Kind        kind;
    const Xml::Node*
                node;
    Xml::C14nAlgorithm
                c14n;
    std::string unknownC14n;            //  the identifier of a canonicalization the library does not have
    VectorBA    tokens;

    TimeStamp (const Kind iKind, const Xml::Node* iNode) : kind(iKind), node(iNode), c14n(Xml::C14nMethod::INCLUSIVE_10) {}
};

//  A certificate the signature has: of ds:KeyInfo or of an unsigned property (the property - a child of
//  xades:UnsignedSignatureProperties, nullptr for ds:KeyInfo)
struct CertValue {
    SmartBA     encoded;
    const Xml::Node*
                property;

    explicit CertValue (const Xml::Node* iProperty) : property(iProperty) {}
};

//  What is done for all the signatures of a document: a small document may name the same data thousands of times. What is over a
//  limit is not supported
struct Work {
    static const uint64_t MAX_KEPT      = 64 * 1024 * 1024;
    //  Of all the signatures, with the ones of the manifests: each is a record of the answer, and many signatures may name one manifest
    static const size_t MAX_REFERENCES  = 20000;
    //  Of a document, and one more for every 1024 octets of it: each signature is a record of the answer
    static const size_t MAX_SIGNATURES  = 1000;

    Xml::Budget budget;                 //  octets to be canonicalized and hashed
    uint64_t    maxReturned;
    uint64_t    returned;               //  octets of the signed data in the answer
    uint64_t    kept;
    uint64_t    maxSignedInfo;
    uint64_t    signedInfo;             //  octets of ds:SignedInfo of all the signatures, they are kept to the end
    size_t      references;
    //  The octets of the references, by the key of the reference and the canonicalization: every archive time-stamp is over all of them,
    //  and the signatures of a document sign the same data
    struct Octets {
        std::shared_ptr<const std::string>
                    value;
        bool        isTargetExcluded;
    };
    std::map<std::string, Octets>
                octets;

    Work (void) : maxReturned(UINT64_MAX), returned(0), kept(0), maxSignedInfo(UINT64_MAX), signedInfo(0), references(0) {}

    //  The whole document may be hashed hundreds of times: for each of its signatures and their time-stamps
    void setDocument (const uint64_t size) {
        budget.left = 256 * 1024 * 1024 + 256 * size;
        budget.maxOutput = 32 * 1024 * 1024 + 4 * size;
        maxReturned = 16 * 1024 * 1024 + 8 * size;
        maxSignedInfo = 32 * 1024 * 1024 + 4 * size;
    }
    //  Also the external data that are transformed
    void addExternal (const uint64_t size) {
        budget.left += 256 * size;
        budget.maxOutput += 4 * size;
    }
};

class Signature {
    const Xml::Document&
                m_Document;
    Work&       m_Work;
    const Xml::Node*
                m_Node;
    const Xml::Node*
                m_SignedInfo;
    const Xml::Node*
                m_QualifyingProperties;
    const Xml::Node*
                m_SignedProperties;
    const Xml::Node*
                m_UnsignedSignatureProperties;
    Xml::C14nAlgorithm
                m_C14n;
    std::map<std::string, Reference*>
                m_ReferencesById;       //  by "#" and the attribute Id
    std::map<std::string, Reference*>
                m_ManifestReferencesById;
    std::set<std::string>
                m_ExternalNames;        //  of the references to external data
    size_t      m_CountTokens;
    mutable std::string
                m_NotSupported;
    mutable bool
                m_IsTargetExcluded;       //  of the last reference processed: the transforms leave out the root element

public:
    static const size_t MAX_TIME_STAMPS = 500;

    const XmlDsig::SignatureMethod*
                method;
    SmartBA     signatureValue;         //  as in the library: ECDSA-Sig-Value for ECDSA
    bool        isValueMalformed;       //  it has not the form of a value of the algorithm
    std::vector<std::unique_ptr<Reference>>
                references;
    std::vector<std::unique_ptr<Reference>>
                manifestReferences;     //  of the ds:Manifest elements that are signed
    bool        hasUnreadManifest;      //  what a signed manifest names is not known
    //  The signed properties are signed; false - the signature is not XAdES, the properties are not used
    bool        isXades;
    uint64_t    signingTime;
    bool        hasSigningCertificate;
    std::vector<EssCertId>
                signingCertificates;
    std::string signaturePolicyId;
    std::vector<std::unique_ptr<TimeStamp>>
                timeStamps;             //  in document order, the signed ones first
    std::vector<std::unique_ptr<CertValue>>
                certValues;
    VectorBA    crlValues;              //  the validation data of the signature
    VectorBA    ocspValues;             //  OCSPResponse
    VectorBA    tsCrlValues;            //  of the time-stamps (xadesv141:TimeStampValidationData)
    VectorBA    tsOcspValues;
    std::vector<std::pair<const ByteArray*, const Xml::Node*>>
                ocspProperties;         //  the property of every OCSP response
    std::vector<std::pair<const ByteArray*, const Xml::Node*>>
                crlProperties;          //  the property of every CRL
    std::vector<std::string>
                warnings;

    Signature (
        const Xml::Document& document,
        const Xml::Node* node,
        Work& work
    );

    int parse (void);

    const Xml::Node* node (void) const { return m_Node; }
    const Xml::Document& document (void) const { return m_Document; }
    const Xml::Node* qualifyingProperties (void) const { return m_QualifyingProperties; }
    const Xml::Node* unsignedSignatureProperties (void) const { return m_UnsignedSignatureProperties; }
    std::string id (void) const;
    //  The first reference that is not the one of the signed properties; the signature has no other one - the first
    const Reference* dataReference (void) const;
    //  The whole document (or its root element) is named
    bool isDocument (
        const Reference& reference
    ) const;
    //  The certificates of ds:KeyInfo are signed
    bool isKeyInfoSigned (void) const;
    //  The properties and the elements of XAdES-B-B (EN 319 132-1, 6.3, table 2); in place of SigningCertificateV2 also the old
    //  SigningCertificate, which the table does not allow
    bool isBaseline (void) const;
    //  What the last RET_UAPKI_NOT_SUPPORTED was about
    const std::string& notSupported (void) const { return m_NotSupported; }

    //  The octets that are signed
    int canonicalSignedInfo (
        std::string& canonical
    ) const;
    //  The octets a reference gives, for a reference in the document
    int referencedOctets (
        const Reference& reference,
        std::shared_ptr<const std::string>& octets
    ) const;
    //  The octets are added to the answer; false - Work::MAX_RETURNED is exceeded
    bool takeReturned (
        const size_t size
    ) const;
    //  The digest of the data of a reference. RET_UAPKI_CONTENT_NOT_PRESENT - the external data are not given
    int digestReference (
        const Reference& reference,
        const ExternalContents& contents,
        ByteArray** baHash
    ) const;
    //  The digests of all the references; the status of all of them
    DigestVerifyStatus verifyReferences (
        const ExternalContents& contents
    );
    //  The message imprint of a time-stamp the signature has. RET_UAPKI_CONTENT_NOT_PRESENT - the external data
    //  are not given (or only their digest is), RET_UAPKI_NOT_SUPPORTED - it cannot be computed by the library
    int messageImprint (
        const TimeStamp& timeStamp,
        const HashAlg hashAlgo,
        const ExternalContents& contents,
        ByteArray** baHash
    ) const;
    //  The message imprint of a time-stamp to be added as the last unsigned property (SIGNATURE, ARCHIVE)
    int messageImprint (
        const TimeStamp::Kind kind,
        const Xml::C14nAlgorithm& c14n,
        const HashAlg hashAlgo,
        const ExternalContents& contents,
        ByteArray** baHash
    ) const;
    //  xadesv141:TimeStampValidationData of the time-stamp: next to it, or with its URI
    bool hasValidationData (
        const size_t indexTimeStamp
    ) const;
    //  The data (a certificate, a CRL, an OCSP response) are in ds:KeyInfo or in the unsigned properties before this
    //  one: as a value, in another value (a certificate in an OCSP response) or in a time-stamp token
    bool hasDataBefore (
        const ByteArray* baData,
        const Xml::Node* property
    ) const;

private:
    void addWarning (
        const std::string& warning
    );
    bool isBefore (
        const Xml::Node* property,
        const Xml::Node* other
    ) const;
    //  What is named, how it is transformed
    void resolve (
        Reference& reference
    ) const;
    bool addReference (void);
    int parseReferences (void);
    int parseManifest (
        const Reference& reference
    );
    int parseSignedProperties (void);
    void parseSigningCertificate (
        const Xml::Node* property
    );
    int parseUnsignedProperties (void);
    int parseTimeStamp (
        const TimeStamp::Kind kind,
        const Xml::Node* node
    );
    void parseValidationData (
        const Xml::Node* values,
        const Xml::Node* property,
        VectorBA& crls,
        VectorBA& ocspResponses
    );
    int computeImprint (
        const TimeStamp::Kind kind,
        const Xml::Node* timeStamp,
        const Xml::C14nAlgorithm& c14n,
        const HashAlg hashAlgo,
        const ExternalContents& contents,
        ByteArray** baHash
    ) const;
    int octetsOf (
        const Reference& reference,
        const Xml::C14nAlgorithm& c14n,
        const ExternalContents& contents,
        std::shared_ptr<const std::string>& octets
    ) const;
    //  false - the limit is exceeded (RET_UAPKI_NOT_SUPPORTED)
    bool addWork (
        const uint64_t size
    ) const;
    int updateByOctets (
        HashCtx* hashCtx,
        const std::string& octets
    ) const;
    int updateByElement (
        HashCtx* hashCtx,
        const Xml::Node* element,
        const Xml::C14nAlgorithm& c14n
    ) const;
    int updateByReference (
        HashCtx* hashCtx,
        const Reference& reference,
        const Xml::C14nAlgorithm& c14n,
        const ExternalContents& contents
    ) const;
};

//  An XML document with signatures: of all its ds:Signature except the countersignatures (they are of the signature
//  that has them), in document order
struct SignedDocument {
    Xml::Document
                document;
    Work        work;
    std::vector<std::unique_ptr<Signature>>
                signatures;

    int parse (
        const uint8_t* data,
        const size_t size
    );
};

//  The data are an XML document: the first character, after a byte order mark and white space, is '<'
bool isXmlDocument (
    const ByteArray* baData
);

}   //  end namespace Xades

}   //  end namespace UapkiNS


#endif
