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

#define FILE_MARKER "uapki/xades-signature.cpp"

#include "xades-signature.h"
#include "macros-internal.h"
#include "oid-utils.h"
#include "time-util.h"
#include "uapki-errors.h"
#include <algorithm>


using namespace std;


namespace UapkiNS {

namespace Xades {


const char* NS_XADES_132            = "http://uri.etsi.org/01903/v1.3.2#";
const char* NS_XADES_141            = "http://uri.etsi.org/01903/v1.4.1#";
const char* TYPE_SIGNED_PROPERTIES  = "http://uri.etsi.org/01903#SignedProperties";
static const char* TYPE_MANIFEST    = "http://www.w3.org/2000/09/xmldsig#Manifest";
static const char* TYPE_COUNTERSIGNED
                                    = "http://uri.etsi.org/01903#CountersignedSignature";
static const char* URI_ENCODING     = "http://uri.etsi.org/01903/v1.2.2#";
static const char* WARN_MANIFEST_NOT_VERIFIED
                                    = "THE REFERENCES OF A MANIFEST ARE NOT VERIFIED";


static string trimmed (const string& text)
{
    static const char* WHITE_SPACE = " \t\r\n";
    const size_t first = text.find_first_not_of(WHITE_SPACE);
    return (first == string::npos) ? string() : text.substr(first, text.find_last_not_of(WHITE_SPACE) - first + 1);
}

//  The character data of a child element; an empty string if it is absent
static string child_text (const Xml::Node* parent, const char* namespaceUri, const char* localName)
{
    const Xml::Node* node = parent ? parent->child(namespaceUri, localName) : nullptr;
    string text;
    return (node && node->textContent(text)) ? trimmed(text) : string();
}

//  EncapsulatedPKIDataType (EN 319 132-1, 5.1.3): DER in Base64, also BER and CER; not PER and XER
static int decode_encapsulated (const Xml::Node* node, VectorBA& values)
{
    const string* encoding = node->attribute("Encoding");
    string text;
    SmartBA sba_value;
    if (encoding && (*encoding != string(URI_ENCODING) + "DER") && (*encoding != string(URI_ENCODING) + "BER") && (*encoding != string(URI_ENCODING) + "CER")) {
        return RET_UAPKI_NOT_SUPPORTED;
    }
    if (!node->textContent(text) || !XmlDsig::decodeBase64(text, &sba_value)) return RET_UAPKI_INVALID_STRUCT;
    values.push_back(sba_value.pop());
    return RET_OK;
}

//  "%D1%84.xml" - the octets the escapes stand for
static string percent_decoded (const string& uri)
{
    const auto hex_digit = [](const char c) -> int {
        if ((c >= '0') && (c <= '9')) return c - '0';
        if ((c >= 'A') && (c <= 'F')) return c - 'A' + 10;
        if ((c >= 'a') && (c <= 'f')) return c - 'a' + 10;
        return -1;
    };
    string rv;
    for (size_t i = 0; i < uri.size(); i++) {
        if ((uri[i] == '%') && (i + 2 < uri.size()) && (hex_digit(uri[i + 1]) >= 0) && (hex_digit(uri[i + 2]) >= 0)) {
            rv += (char)(hex_digit(uri[i + 1]) * 16 + hex_digit(uri[i + 2]));
            i += 2;
        }
        else {
            rv += uri[i];
        }
    }
    return rv;
}


ExternalContent& ExternalContents::add (void)
{
    m_Items.push_back(unique_ptr<ExternalContent>(new ExternalContent()));
    return *m_Items.back();
}

const ExternalContent* ExternalContents::find (
        const string& uri,
        const bool isOnly,
        const HashAlg hashAlgo
) const
{
    //  By the same name, by the name without the escapes; the content without a name is of the only external object
    const std::function<bool(const ExternalContent&)> conditions[] = {
        [&uri](const ExternalContent& it) { return !it.uri.empty() && (it.uri == uri); },
        [&uri](const ExternalContent& it) { return !it.uri.empty() && (percent_decoded(it.uri) == percent_decoded(uri)); },
        [isOnly](const ExternalContent& it) { return it.uri.empty() && isOnly; }
    };
    for (const auto& is_named : conditions) {
        const ExternalContent* rv_item = nullptr;
        for (const auto& it : m_Items) {
            if (!is_named(*it)) continue;
            //  Several digests of one object are of different algorithms
            if (!rv_item || (rv_item->isDigest && !isDigestOf(*rv_item, hashAlgo) && isDigestOf(*it, hashAlgo))) rv_item = it.get();
        }
        if (rv_item) {
            rv_item->isUsed = true;
            return rv_item;
        }
    }
    return nullptr;
}

bool isDigestOf (
        const ExternalContent& content,
        const HashAlg hashAlgo
)
{
    if (!content.isDigest || (hashAlgo == HASH_ALG_UNDEFINED)) return false;
    if (content.digestAlgo != HASH_ALG_UNDEFINED) return (content.digestAlgo == hashAlgo);
    SmartBA sba_digest;
    return (content.hasher.getBytes(&sba_digest) == RET_OK) && (sba_digest.size() == hash_get_size(hashAlgo));
}


Signature::Signature (
        const Xml::Document& document,
        const Xml::Node* node,
        Work& work
)
    : m_Document(document)
    , m_Work(work)
    , m_Node(node)
    , m_SignedInfo(nullptr)
    , m_QualifyingProperties(nullptr)
    , m_SignedProperties(nullptr)
    , m_UnsignedSignatureProperties(nullptr)
    , m_CountTokens(0)
    , m_IsTargetExcluded(false)
    , method(nullptr)
    , isValueMalformed(false)
    , hasUnreadManifest(false)
    , isXades(false)
    , signingTime(0)
    , hasSigningCertificate(false)
{
}

string Signature::id (void) const
{
    const string* value = m_Node->attribute("Id");
    return value ? *value : string();
}

const Reference* Signature::dataReference (void) const
{
    for (const auto& it : references) {
        if (!it->isSignedProperties) return it.get();
    }
    return references[0].get();
}

bool Signature::isDocument (
        const Reference& reference
) const
{
    return reference.target && ((reference.target == m_Document.document()) || (reference.target == m_Document.root()));
}

bool Signature::isKeyInfoSigned (void) const
{
    return std::any_of(references.begin(), references.end(), [](const unique_ptr<Reference>& it) { return it->isKeyInfo; });
}

bool Signature::isBaseline (void) const
{
    if ((signingTime == 0) || !hasSigningCertificate || (references.size() < 2)) return false;
    for (const auto& it : references) {
        //  4.4.2: the type of the reference to the signed properties
        if (it->isSignedProperties) {
            if (it->type != TYPE_SIGNED_PROPERTIES) return false;
        }
        //  Requirements k), l): DataObjectFormat with MimeType of every signed data object, but not of a countersigned signature; of
        //  a ds:Manifest - of itself or of all the objects it names (NOTE 8)
        else if (!it->isKeyInfo && (it->type != TYPE_COUNTERSIGNED) && it->mimeType.empty()) {
            const Reference* manifest = it.get();
            size_t count = 0, count_formats = 0;
            for (const auto& item : manifestReferences) {
                if (item->manifest != manifest) continue;
                count++;
                count_formats += item->mimeType.empty() ? 0 : 1;
            }
            if ((count == 0) || (count_formats < count)) return false;
        }
    }
    return true;
}

void Signature::addWarning (
        const string& warning
)
{
    if (std::find(warnings.begin(), warnings.end(), warning) == warnings.end()) {
        warnings.push_back(warning);
    }
}

int Signature::parse (void)
{
    int ret = RET_OK;
    string text;

    //  Of two such elements only one would be verified
    for (const char* name : { "SignedInfo", "SignatureValue", "KeyInfo" }) {
        if (m_Node->childElements(XmlDsig::NS_DS, name).size() > 1) {
            addWarning(string("THE SIGNATURE HAS MORE THAN ONE ELEMENT ") + name);
            return RET_UAPKI_INVALID_STRUCT;
        }
    }

    m_SignedInfo = m_Node->child(XmlDsig::NS_DS, "SignedInfo");
    if (!m_SignedInfo) return RET_UAPKI_INVALID_STRUCT;
    ret = XmlDsig::parseC14nMethod(m_SignedInfo->child(XmlDsig::NS_DS, "CanonicalizationMethod"), m_C14n);
    if (ret != RET_OK) return ret;

    text = XmlDsig::algorithmOf(m_SignedInfo, XmlDsig::NS_DS, "SignatureMethod");
    if (text.empty()) return RET_UAPKI_INVALID_STRUCT;
    method = XmlDsig::signatureMethodByUri(text);
    if (!method) return RET_UAPKI_UNSUPPORTED_ALG;

    if (!XmlDsig::decodeBase64(child_text(m_Node, XmlDsig::NS_DS, "SignatureValue"), &signatureValue)) {
        isValueMalformed = true;
        (void)signatureValue.reset(ba_alloc_by_len(0));
    }
    else if (method->isEcdsa) {
        SmartBA sba_der;
        isValueMalformed = (XmlDsig::ecdsaValueToDer(signatureValue.get(), &sba_der) != RET_OK);
        if (!isValueMalformed) {
            (void)signatureValue.reset(sba_der.pop());
        }
    }

    //  The certificates of ds:KeyInfo
    const Xml::Node* key_info = m_Node->child(XmlDsig::NS_DS, "KeyInfo");
    if (key_info) {
        for (const auto& it_data : key_info->childElements(XmlDsig::NS_DS, "X509Data")) {
            for (const auto& it : it_data->childElements(XmlDsig::NS_DS, "X509Certificate")) {
                unique_ptr<CertValue> value(new CertValue(nullptr));
                if (it->textContent(text) && XmlDsig::decodeBase64(text, &value->encoded)) {
                    certValues.push_back(std::move(value));
                }
                else {
                    addWarning("A CERTIFICATE OF KEYINFO IS NOT DECODED AND IS NOT USED");
                }
            }
        }
    }

    //  All the qualifying properties are in one xades:QualifyingProperties of a ds:Object of the signature
    //  (EN 319 132-1, 4.4.1), its Target is the signature
    for (const auto& it_object : m_Node->childElements(XmlDsig::NS_DS, "Object")) {
        for (const auto& it : it_object->childElements(NS_XADES_132, "QualifyingProperties")) {
            if (m_QualifyingProperties) {
                addWarning("THE SIGNATURE HAS MORE THAN ONE ELEMENT QualifyingProperties");
                return RET_UAPKI_INVALID_STRUCT;
            }
            m_QualifyingProperties = it;
        }
    }
    if (m_QualifyingProperties) {
        const string* target = m_QualifyingProperties->attribute("Target");
        if (target && !target->empty() && (*target != "#" + id())) {
            addWarning("THE TARGET OF THE QUALIFYING PROPERTIES IS NOT THE SIGNATURE: " + *target);
            return RET_UAPKI_INVALID_STRUCT;
        }
        m_SignedProperties = m_QualifyingProperties->child(NS_XADES_132, "SignedProperties");
    }

    ret = parseReferences();
    if ((ret != RET_OK) || !isXades) return ret;
    ret = parseSignedProperties();
    return (ret == RET_OK) ? parseUnsignedProperties() : ret;
}

//  The octets that are signed are the element itself: the transforms are canonicalizations
static bool is_canonicalized_only (const Reference& reference)
{
    for (const auto& it : reference.transforms) {
        const string* algorithm = it->attribute("Algorithm");
        Xml::C14nAlgorithm c14n;
        if (!algorithm || !c14n.setUri(*algorithm)) return false;
    }
    return true;
}

//  The namespaces of the prefixes in an XPath expression: "ds:Signature", not "ancestor::"
static string prefixes_of (const Xml::Node& node, const string& expression)
{
    static const char* NOT_NAME = " \t\r\n:()[]/|@,.'\"=<>+*$";
    string rv;
    for (size_t pos = expression.find(':'); pos != string::npos; pos = expression.find(':', pos + 1)) {
        if ((pos + 1 < expression.size()) && (expression[pos + 1] == ':')) {
            pos++;
            continue;
        }
        const size_t before = (pos > 0) ? expression.find_last_of(NOT_NAME, pos - 1) : string::npos;
        const size_t start = (before == string::npos) ? 0 : before + 1;
        const string* uri = node.namespaceOf(expression.substr(start, pos - start));
        rv += "{" + (uri ? *uri : string()) + "}";
    }
    return rv;
}

void Signature::resolve (
        Reference& reference
) const
{
    Xml::NodeSet node_set;
    if (!reference.isExternal() && (XmlDsig::resolveReference(m_Document, reference.uri, node_set) == RET_OK)) {
        reference.target = node_set.apex;
    }

    //  The URI and the transforms; of an XPath expression - also what the prefixes in it are. The enveloped signature transform and here()
    //  are about this signature
    string key = reference.hasUri ? "URI=" : "";
    bool is_of_signature = false;
    Xml::escapeAttribute(reference.isExternal() ? percent_decoded(reference.uri) : reference.uri, key);
    for (const auto& it : reference.transforms) {
        string canonical;
        const string* algorithm = it->attribute("Algorithm");
        const int ret = XmlDsig::canonicalizeElement(it, Xml::C14nAlgorithm(Xml::C14nMethod::EXCLUSIVE), canonical, &m_Work.budget);
        key += (ret == RET_OK) ? canonical : std::to_string((uintptr_t)it);
        is_of_signature = is_of_signature || (algorithm && (*algorithm == XmlDsig::URI_ENVELOPED_SIGNATURE));
        for (const auto& it_child : it->children) {
            string expression;
            if (!it_child->isElement() || !it_child->textContent(expression)) continue;
            is_of_signature = is_of_signature || (expression.find("here") != string::npos);
            key += prefixes_of(*it_child, expression);
        }
    }
    if (is_of_signature) key += "#" + std::to_string((uintptr_t)m_Node);

    SmartBA sba_hash;
    if (XmlDsig::digest(HASH_ALG_SHA256, key, &sba_hash) == RET_OK) {
        key.assign((const char*)sba_hash.buf(), sba_hash.size());
    }
    reference.key = key;
}

//  false - more of them than are supported, in the signature or in the document
bool Signature::addReference (void)
{
    if (references.size() + manifestReferences.size() >= XmlDsig::MAX_REFERENCES) {
        addWarning("THE SIGNATURE HAS MORE THAN " + std::to_string(XmlDsig::MAX_REFERENCES) + " REFERENCES");
        return false;
    }
    if (m_Work.references >= (size_t)Work::MAX_REFERENCES) {
        addWarning("THE SIGNATURES OF THE DOCUMENT HAVE MORE THAN " + std::to_string((size_t)Work::MAX_REFERENCES) + " REFERENCES");
        return false;
    }
    m_Work.references++;
    return true;
}

int Signature::parseReferences (void)
{
    const Xml::Node* key_info = m_Node->child(XmlDsig::NS_DS, "KeyInfo");
    for (const auto& it : m_SignedInfo->childElements(XmlDsig::NS_DS, "Reference")) {
        if (!addReference()) return RET_UAPKI_NOT_SUPPORTED;
        unique_ptr<Reference> reference(new Reference());
        int ret = reference->parse(it);
        if (ret != RET_OK) return ret;
        resolve(*reference);
        if (reference->isExternal()) m_ExternalNames.insert(percent_decoded(reference->uri));

        //  The signed properties count only when it is the element of this signature that is signed, as it is: the
        //  transforms are canonicalizations. A reference of this type to another element is an error
        if (reference->target && is_canonicalized_only(*reference)) {
            reference->isSignedProperties = (reference->target == m_SignedProperties);
            reference->isKeyInfo = (reference->target == key_info);
            isXades = isXades || reference->isSignedProperties;
        }
        if ((reference->type == TYPE_SIGNED_PROPERTIES) && !reference->isSignedProperties) {
            addWarning("THE REFERENCE TO THE SIGNED PROPERTIES IS NOT TO THE ONES OF THIS SIGNATURE: " + reference->uri);
            //  Several elements with the identifier: verifyReferences() tells of it, the properties are not used
            if (reference->isExternal() || (m_Document.elementsById(reference->uri.substr(std::min((size_t)1, reference->uri.size()))).size() < 2)) return RET_UAPKI_INVALID_STRUCT;
        }
        if (reference->type == TYPE_MANIFEST) {
            ret = parseManifest(*reference);
            if (ret != RET_OK) return ret;
        }
        else if (reference->target && reference->target->isNamed(XmlDsig::NS_DS, "Manifest")) {
            //  Signed as any other element
            addWarning(WARN_MANIFEST_NOT_VERIFIED);
        }
        if (!reference->id.empty()) {
            m_ReferencesById["#" + reference->id] = reference.get();
        }
        references.push_back(std::move(reference));
    }
    if (references.empty()) return RET_UAPKI_INVALID_STRUCT;

    if (m_QualifyingProperties && !isXades) {
        addWarning("THE QUALIFYING PROPERTIES ARE NOT SIGNED AND ARE NOT USED");
    }
    return RET_OK;
}

//  The data that a signed ds:Manifest names are signed too: their digests are verified with the ones of ds:SignedInfo
//  (EN 319 102-1, 5.1.3: "checks of hashes of individual data objects that have been signed indirectly")
int Signature::parseManifest (
        const Reference& reference
)
{
    if (!reference.target || !is_canonicalized_only(reference) || !reference.target->isNamed(XmlDsig::NS_DS, "Manifest")) {
        hasUnreadManifest = true;
        addWarning(WARN_MANIFEST_NOT_VERIFIED);
        return RET_OK;
    }

    for (const auto& it : reference.target->childElements(XmlDsig::NS_DS, "Reference")) {
        if (!addReference()) return RET_UAPKI_NOT_SUPPORTED;
        unique_ptr<Reference> item(new Reference());
        const int ret = item->parse(it);
        if (ret != RET_OK) return ret;
        resolve(*item);
        item->manifest = &reference;
        if (!item->id.empty()) {
            m_ManifestReferencesById["#" + item->id] = item.get();
        }
        if (item->isExternal()) m_ExternalNames.insert(percent_decoded(item->uri));
        if (item->type == TYPE_MANIFEST) {
            hasUnreadManifest = true;
            addWarning(WARN_MANIFEST_NOT_VERIFIED);
        }
        manifestReferences.push_back(std::move(item));
    }
    return RET_OK;
}

int Signature::parseSignedProperties (void)
{
    int ret = RET_OK;
    const Xml::Node* signature_props = m_SignedProperties->child(NS_XADES_132, "SignedSignatureProperties");
    const Xml::Node* data_props = m_SignedProperties->child(NS_XADES_132, "SignedDataObjectProperties");

    if (signature_props) {
        const string s_time = child_text(signature_props, NS_XADES_132, "SigningTime");
        if (!s_time.empty() && (TimeUtil::xsdToMtime(s_time, signingTime) != RET_OK)) {
            signingTime = 0;
            addWarning("THE SIGNING TIME IS NOT DECODED AND IS NOT USED");
        }

        const Xml::Node* signing_cert = signature_props->child(NS_XADES_132, "SigningCertificateV2");
        parseSigningCertificate(signing_cert ? signing_cert : signature_props->child(NS_XADES_132, "SigningCertificate"));

        const Xml::Node* policy = signature_props->child(NS_XADES_132, "SignaturePolicyIdentifier");
        const Xml::Node* policy_id = policy ? policy->child(NS_XADES_132, "SignaturePolicyId") : nullptr;
        if (policy_id) {
            static const string URN_OID = "urn:oid:";
            signaturePolicyId = child_text(policy_id->child(NS_XADES_132, "SigPolicyId"), NS_XADES_132, "Identifier");
            if (signaturePolicyId.compare(0, URN_OID.size(), URN_OID) == 0) signaturePolicyId.erase(0, URN_OID.size());
        }
    }

    if (data_props) {
        for (const auto& it : data_props->children) {
            if (it->isNamed(NS_XADES_132, "DataObjectFormat")) {
                const string* object_ref = it->attribute("ObjectReference");
                for (const auto* references_by_id : { &m_ReferencesById, &m_ManifestReferencesById }) {
                    const auto reference = references_by_id->find(object_ref ? *object_ref : string());
                    if (reference != references_by_id->end()) {
                        reference->second->mimeType = child_text(it.get(), NS_XADES_132, "MimeType");
                        reference->second->description = child_text(it.get(), NS_XADES_132, "Description");
                    }
                }
            }
            else if (it->isNamed(NS_XADES_132, "AllDataObjectsTimeStamp")) {
                ret = parseTimeStamp(TimeStamp::Kind::ALL_DATA_OBJECTS, it.get());
            }
            else if (it->isNamed(NS_XADES_132, "IndividualDataObjectsTimeStamp")) {
                ret = parseTimeStamp(TimeStamp::Kind::INDIVIDUAL_DATA_OBJECTS, it.get());
            }
            if (ret != RET_OK) return ret;
        }
    }
    return RET_OK;
}

//  xades:SigningCertificateV2, xades:SigningCertificate. A reference that is not read is not used. The first one is of the signing
//  certificate (EN 319 132-1, 5.2.2): without it the signer is not identified (EN 319 102-1, 5.2.3.4)
void Signature::parseSigningCertificate (
        const Xml::Node* property
)
{
    hasSigningCertificate = (property != nullptr);
    if (!property) return;

    const vector<const Xml::Node*> certs = property->childElements(NS_XADES_132, "Cert");
    size_t count = 0;
    signingCertificates.resize(certs.size());
    for (const auto& it : certs) {
        HashAlg hash_algo = HASH_ALG_UNDEFINED;
        SmartBA sba_digest, sba_issuer;
        if (XmlDsig::parseDigest(it->child(NS_XADES_132, "CertDigest"), hash_algo, &sba_digest) != RET_OK) {
            addWarning("A REFERENCE TO A CERTIFICATE IS NOT USED: ITS DIGEST IS NOT DECODED OR IS OF AN ALGORITHM THAT IS NOT SUPPORTED");
            if (count == 0) break;
            continue;
        }
        EssCertId& cert_id = signingCertificates[count++];
        cert_id.hashAlgorithm.algorithm = string(hash_to_oid(hash_algo));
        cert_id.baHashValue = sba_digest.pop();

        //  IssuerSerialV2 - DER of IssuerSerial (RFC 5035); the names of ds:X509IssuerSerialType of the old property are
        //  not compared: the certificate is identified by its digest (EN 319 132-1, 5.2.2, NOTE 2)
        const string s_issuer = child_text(it, NS_XADES_132, "IssuerSerialV2");
        if (!s_issuer.empty() && (
            !XmlDsig::decodeBase64(s_issuer, &sba_issuer) ||
            (AttributeHelper::decodeIssuerSerial(sba_issuer.get(), cert_id.issuerSerial) != RET_OK)
        )) {
            addWarning("THE ISSUER AND THE SERIAL NUMBER OF A REFERENCE TO A CERTIFICATE ARE NOT DECODED AND ARE NOT USED");
        }
    }
    signingCertificates.resize(count);
}

//  A property that is not decoded is as if absent (EN 319 102-1, 5.2.8.4.1), with a remark
int Signature::parseUnsignedProperties (void)
{
    int ret = RET_OK;
    const Xml::Node* unsigned_props = m_QualifyingProperties->child(NS_XADES_132, "UnsignedProperties");
    m_UnsignedSignatureProperties = unsigned_props ? unsigned_props->child(NS_XADES_132, "UnsignedSignatureProperties") : nullptr;
    if (!m_UnsignedSignatureProperties) return RET_OK;

    for (const auto& it : m_UnsignedSignatureProperties->children) {
        const Xml::Node* node = it.get();
        if (node->isNamed(NS_XADES_132, "SignatureTimeStamp")) {
            ret = parseTimeStamp(TimeStamp::Kind::SIGNATURE, node);
        }
        else if (node->isNamed(NS_XADES_141, "ArchiveTimeStamp")) {
            ret = parseTimeStamp(TimeStamp::Kind::ARCHIVE, node);
        }
        else if (node->isNamed(NS_XADES_132, "ArchiveTimeStamp")) {
            ret = parseTimeStamp(TimeStamp::Kind::ARCHIVE_OLD, node);
        }
        else if (node->isNamed(NS_XADES_132, "CertificateValues") || node->isNamed(NS_XADES_132, "RevocationValues")) {
            parseValidationData(node, node, crlValues, ocspValues);
        }
        else if (node->isNamed(NS_XADES_141, "AnyValidationData")) {
            for (const auto& it_values : node->children) {
                parseValidationData(it_values.get(), node, crlValues, ocspValues);
            }
        }
        else if (node->isNamed(NS_XADES_141, "TimeStampValidationData")) {
            for (const auto& it_values : node->children) {
                parseValidationData(it_values.get(), node, tsCrlValues, tsOcspValues);
            }
        }
        else if (
            node->isNamed(NS_XADES_141, "SigAndRefsTimeStampV2") || node->isNamed(NS_XADES_141, "RefsOnlyTimeStampV2") ||
            node->isNamed(NS_XADES_132, "SigAndRefsTimeStamp") || node->isNamed(NS_XADES_132, "RefsOnlyTimeStamp")
        ) {
            addWarning("A TIME-STAMP OF THE REFERENCES TO VALIDATION DATA (" + node->local + ") IS NOT VERIFIED AND IS NOT USED");
        }
        else if (node->isNamed(NS_XADES_132, "CounterSignature")) {
            //  EN 319 102-1, 5.2.8.4.2.6: a countersignature may be verified, its result is not the one of the signature
            addWarning("A COUNTERSIGNATURE IS NOT VERIFIED");
        }
        if (ret != RET_OK) return ret;
    }
    return RET_OK;
}

int Signature::parseTimeStamp (
        const TimeStamp::Kind kind,
        const Xml::Node* node
)
{
    unique_ptr<TimeStamp> time_stamp(new TimeStamp(kind, node));
    const Xml::Node* c14n_method = node->child(XmlDsig::NS_DS, "CanonicalizationMethod");
    if (c14n_method && (XmlDsig::parseC14nMethod(c14n_method, time_stamp->c14n) != RET_OK)) {
        const string* algorithm = c14n_method->attribute("Algorithm");
        time_stamp->unknownC14n = algorithm ? *algorithm : string("CanonicalizationMethod");
    }
    for (const auto& it : node->childElements(NS_XADES_132, "EncapsulatedTimeStamp")) {
        if (++m_CountTokens > MAX_TIME_STAMPS) {
            addWarning("THE SIGNATURE HAS MORE THAN " + std::to_string(MAX_TIME_STAMPS) + " TIME-STAMPS");
            return RET_UAPKI_NOT_SUPPORTED;
        }
        //  A value that is not a time-stamp token: as a time-stamp attribute of CMS that is not decoded
        if (decode_encapsulated(it, time_stamp->tokens) != RET_OK) {
            time_stamp->tokens.push_back(ba_alloc_by_len(0));
        }
    }
    timeStamps.push_back(std::move(time_stamp));
    return RET_OK;
}

//  xades:CertificateValues, xades:RevocationValues; property - the unsigned property they are, or are in
void Signature::parseValidationData (
        const Xml::Node* values,
        const Xml::Node* property,
        VectorBA& crls,
        VectorBA& ocspResponses
)
{
    const auto decode = [this](const Xml::Node* node, VectorBA& decoded) -> bool {
        const bool rv = (decode_encapsulated(node, decoded) == RET_OK);
        if (!rv) addWarning("A VALUE OF THE VALIDATION DATA (" + node->local + ") IS NOT DECODED AND IS NOT USED");
        return rv;
    };

    if (values->isNamed(NS_XADES_132, "CertificateValues")) {
        VectorBA encoded_certs;
        for (const auto& it : values->childElements(NS_XADES_132, "EncapsulatedX509Certificate")) {
            (void)decode(it, encoded_certs);
        }
        for (auto& it : encoded_certs) {
            unique_ptr<CertValue> value(new CertValue(property));
            (void)value->encoded.set(it);
            it = nullptr;
            certValues.push_back(std::move(value));
        }
    }
    else if (values->isNamed(NS_XADES_132, "RevocationValues")) {
        const Xml::Node* crl_values = values->child(NS_XADES_132, "CRLValues");
        const Xml::Node* ocsp_values = values->child(NS_XADES_132, "OCSPValues");
        if (crl_values) {
            for (const auto& it : crl_values->childElements(NS_XADES_132, "EncapsulatedCRLValue")) {
                if (decode(it, crls)) {
                    crlProperties.push_back(std::make_pair(crls.back(), property));
                }
            }
        }
        if (ocsp_values) {
            for (const auto& it : ocsp_values->childElements(NS_XADES_132, "EncapsulatedOCSPValue")) {
                if (decode(it, ocspResponses)) {
                    ocspProperties.push_back(std::make_pair(ocspResponses.back(), property));
                }
            }
        }
    }
}

int Signature::canonicalSignedInfo (
        string& canonical
) const
{
    const int ret = XmlDsig::canonicalizeElement(m_SignedInfo, m_C14n, canonical, &m_Work.budget);
    if (ret != RET_OK) return ret;
    m_Work.signedInfo += canonical.size();
    return (m_Work.signedInfo <= m_Work.maxSignedInfo) ? RET_OK : RET_UAPKI_NOT_SUPPORTED;
}

int Signature::referencedOctets (
        const Reference& reference,
        shared_ptr<const string>& octets
) const
{
    return octetsOf(reference, Xml::C14nAlgorithm(Xml::C14nMethod::INCLUSIVE_10), ExternalContents(), octets);
}

bool Signature::takeReturned (
        const size_t size
) const
{
    if (m_Work.returned + size > m_Work.maxReturned) return false;
    m_Work.returned += size;
    return true;
}

int Signature::digestReference (
        const Reference& reference,
        const ExternalContents& contents,
        ByteArray** baHash
) const
{
    m_IsTargetExcluded = false;
    const ExternalContent* content = reference.isExternal() ? contents.find(reference.uri, (m_ExternalNames.size() == 1), reference.hashAlgo) : nullptr;
    if (reference.isExternal() && !content) return RET_UAPKI_CONTENT_NOT_PRESENT;
    if (content && content->isDigest) {
        //  The digest is of the data as they are: it is not the one of the data after the transforms, and a digest of another algorithm
        //  is not compared (EN 319 102-1, 5.2.7.4)
        return (reference.transforms.empty() && isDigestOf(*content, reference.hashAlgo)) ? content->hasher.getBytes(baHash) : RET_UAPKI_CONTENT_NOT_PRESENT;
    }

    HashCtx* hash_ctx = hash_alloc(reference.hashAlgo);
    if (!hash_ctx) return RET_UAPKI_UNSUPPORTED_ALG;
    int ret = updateByReference(hash_ctx, reference, Xml::C14nAlgorithm(Xml::C14nMethod::INCLUSIVE_10), contents);
    if (ret == RET_OK) {
        ret = hash_final(hash_ctx, baHash);
    }
    hash_free(hash_ctx);
    return ret;
}

//  The Base64 transform of an element, or of the document, that has elements: their names and attributes are not signed
static bool is_text_only (const Reference& reference)
{
    if (!reference.target) return false;
    const bool has_base64 = std::any_of(reference.transforms.begin(), reference.transforms.end(), [](const Xml::Node* it) {
        const string* algorithm = it->attribute("Algorithm");
        return algorithm && (*algorithm == XmlDsig::URI_BASE64);
    });
    return has_base64 && std::any_of(reference.target->children.begin(), reference.target->children.end(), [](const unique_ptr<Xml::Node>& it) { return it->isElement(); });
}

DigestVerifyStatus Signature::verifyReferences (
        const ExternalContents& contents
)
{
    struct Digest {
        int     error;
        string  notSupported;
        bool    isEmpty;
        SmartBA value;
    };
    map<string, Digest> digests;        //  of equal references - one

    DigestVerifyStatus rv = hasUnreadManifest ? DigestVerifyStatus::INDETERMINATE : DigestVerifyStatus::VALID;
    vector<Reference*> all_references;
    for (auto& it : references) all_references.push_back(it.get());
    for (auto& it : manifestReferences) all_references.push_back(it.get());

    //  The certificate and the properties of the signature are not the data (EN 319 102-1, 5.2.7.4, 1))
    if (std::all_of(references.begin(), references.end(), [](const unique_ptr<Reference>& it) { return it->isSignedProperties || it->isKeyInfo; })) {
        rv = DigestVerifyStatus::INDETERMINATE;
        addWarning("THE SIGNATURE HAS NO REFERENCE TO SIGNED DATA");
    }

    for (auto& it : all_references) {
        const string key = std::to_string((uint32_t)it->hashAlgo) + it->key;
        const bool is_known = (digests.count(key) > 0);
        Digest& digest = digests[key];
        if (!is_known) {
            digest.error = digestReference(*it, contents, &digest.value);
            digest.notSupported = (digest.error == RET_UAPKI_NOT_SUPPORTED) ? m_NotSupported : string();
            digest.isEmpty = m_IsTargetExcluded;
        }
        it->error = digest.error;
        it->notSupported = digest.notSupported;

        switch (it->error) {
        case RET_OK:
            it->status = (ba_cmp(digest.value.get(), it->digestValue.get()) == 0) ? DigestVerifyStatus::VALID : DigestVerifyStatus::INVALID;
            if (digest.isEmpty) {
                it->isEmpty = true;
                addWarning(isDocument(*it) ? "THE TRANSFORMS OF A REFERENCE LEAVE NOTHING OF THE DOCUMENT: IT IS NOT SIGNED"
                    : "THE TRANSFORMS OF A REFERENCE LEAVE NOTHING OF THE ELEMENT: IT IS NOT SIGNED: " + it->uri);
            }
            else if (is_text_only(*it)) {
                addWarning("ONLY THE TEXT OF WHAT A REFERENCE NAMES IS SIGNED, WITHOUT THE ELEMENTS (BASE64): " + it->uri);
            }
            break;
        case RET_UAPKI_CONTENT_NOT_PRESENT: {
            it->status = DigestVerifyStatus::INDETERMINATE;
            const ExternalContent* content = it->isExternal() ? contents.find(it->uri, (m_ExternalNames.size() == 1), it->hashAlgo) : nullptr;
            if (content && content->isDigest && !isDigestOf(*content, it->hashAlgo)) {
                addWarning("THE GIVEN DIGEST IS OF ANOTHER ALGORITHM THAN THE SIGNATURE");
            }
            break;
        }
        case RET_UAPKI_NOT_SUPPORTED:
            //  Not proven to be wrong (TS 119 172-4, REQ-4.2-03 f))
            it->status = DigestVerifyStatus::INDETERMINATE;
            addWarning("A REFERENCE IS NOT VERIFIED, IS NOT SUPPORTED: " + it->notSupported);
            break;
        case RET_UAPKI_INVALID_COUNT_ITEMS:
            it->status = DigestVerifyStatus::INVALID;
            addWarning("SEVERAL ELEMENTS HAVE THE IDENTIFIER OF A REFERENCE: " + it->uri);
            break;
        case RET_UAPKI_INVALID_STRUCT:
            //  The transforms cannot be applied: it is not what was signed
            it->status = DigestVerifyStatus::INVALID;
            break;
        default:
            it->status = DigestVerifyStatus::FAILED;
            break;
        }

        //  One reference that is not valid makes the signature not valid (XML Signature, 3.2)
        if (it->status == DigestVerifyStatus::INVALID) rv = DigestVerifyStatus::INVALID;
        else if ((it->status == DigestVerifyStatus::FAILED) && (rv != DigestVerifyStatus::INVALID)) rv = DigestVerifyStatus::FAILED;
        else if ((it->status == DigestVerifyStatus::INDETERMINATE) && (rv == DigestVerifyStatus::VALID)) rv = DigestVerifyStatus::INDETERMINATE;
    }
    return rv;
}

//  The data of a reference in the document, or external data that are transformed
int Signature::octetsOf (
        const Reference& reference,
        const Xml::C14nAlgorithm& c14n,
        const ExternalContents& contents,
        shared_ptr<const string>& octets
) const
{
    string key = std::to_string((uint32_t)c14n.method) + (c14n.withComments ? "+" : "-") + reference.key;
    for (const auto& it : c14n.inclusivePrefixes) {
        key += ' ' + it;
    }
    const auto known = m_Work.octets.find(key);
    if (known != m_Work.octets.end()) {
        octets = known->second.value;
        m_IsTargetExcluded = known->second.isTargetExcluded;
        return RET_OK;
    }
    if (!addWork(0)) return RET_UAPKI_NOT_SUPPORTED;

    int ret = RET_OK;
    SmartBA sba_content;
    const shared_ptr<string> result = make_shared<string>();
    bool is_targetexcluded = false;
    if (reference.isExternal()) {
        const ExternalContent* content = contents.find(reference.uri, (m_ExternalNames.size() == 1));
        if (!content || content->isDigest) return RET_UAPKI_CONTENT_NOT_PRESENT;
        ret = content->hasher.getBytes(&sba_content);
        if (ret != RET_OK) return ret;
        if (!content->isCounted) {
            content->isCounted = true;
            m_Work.addExternal(sba_content.size());
        }
        if (!addWork(sba_content.size())) return RET_UAPKI_NOT_SUPPORTED;
    }
    ret = XmlDsig::processReference(m_Document, m_Node, reference, sba_content.get(), *result, c14n, &m_NotSupported, &m_Work.budget, &is_targetexcluded);
    if (!addWork(0)) return RET_UAPKI_NOT_SUPPORTED;
    if (ret != RET_OK) return ret;

    octets = result;
    m_IsTargetExcluded = is_targetexcluded;
    if (m_Work.kept + octets->size() <= Work::MAX_KEPT) {
        m_Work.kept += octets->size();
        m_Work.octets[key] = Work::Octets{ octets, is_targetexcluded };
    }
    return RET_OK;
}

bool Signature::addWork (
        const uint64_t size
) const
{
    if (m_Work.budget.spend(size)) return true;
    m_NotSupported = "THE DOCUMENT IS TO BE HASHED TOO MANY TIMES";
    return false;
}

int Signature::updateByOctets (
        HashCtx* hashCtx,
        const string& octets
) const
{
    if (octets.empty()) return RET_OK;
    if (!addWork(octets.size())) return RET_UAPKI_NOT_SUPPORTED;
    SmartBA sba_octets;
    if (!sba_octets.set(ba_alloc_from_uint8((const uint8_t*)octets.data(), octets.size()))) return RET_UAPKI_GENERAL_ERROR;
    return hash_update(hashCtx, sba_octets.get());
}

int Signature::updateByElement (
        HashCtx* hashCtx,
        const Xml::Node* element,
        const Xml::C14nAlgorithm& c14n
) const
{
    if (!addWork(0)) return RET_UAPKI_NOT_SUPPORTED;
    string canonical;
    const int ret = XmlDsig::canonicalizeElement(element, c14n, canonical, &m_Work.budget);
    if (!addWork(0)) return RET_UAPKI_NOT_SUPPORTED;
    if (ret == RET_UAPKI_NOT_SUPPORTED) {
        m_NotSupported = "xml:base";
    }
    return (ret == RET_OK) ? updateByOctets(hashCtx, canonical) : ret;
}

int Signature::updateByReference (
        HashCtx* hashCtx,
        const Reference& reference,
        const Xml::C14nAlgorithm& c14n,
        const ExternalContents& contents
) const
{
    if (reference.isExternal() && reference.transforms.empty()) {
        //  The data as they are, a file of any size
        const ExternalContent* content = contents.find(reference.uri, (m_ExternalNames.size() == 1));
        return (content && !content->isDigest) ? content->hasher.update(hashCtx) : RET_UAPKI_CONTENT_NOT_PRESENT;
    }
    shared_ptr<const string> octets;
    const int ret = octetsOf(reference, c14n, contents, octets);
    return (ret == RET_OK) ? updateByOctets(hashCtx, *octets) : ret;
}

int Signature::messageImprint (
        const TimeStamp& timeStamp,
        const HashAlg hashAlgo,
        const ExternalContents& contents,
        ByteArray** baHash
) const
{
    if (!timeStamp.unknownC14n.empty()) {
        m_NotSupported = timeStamp.unknownC14n;
        return RET_UAPKI_NOT_SUPPORTED;
    }
    return computeImprint(timeStamp.kind, timeStamp.node, timeStamp.c14n, hashAlgo, contents, baHash);
}

int Signature::messageImprint (
        const TimeStamp::Kind kind,
        const Xml::C14nAlgorithm& c14n,
        const HashAlg hashAlgo,
        const ExternalContents& contents,
        ByteArray** baHash
) const
{
    return computeImprint(kind, nullptr, c14n, hashAlgo, contents, baHash);
}

int Signature::computeImprint (
        const TimeStamp::Kind kind,
        const Xml::Node* timeStamp,
        const Xml::C14nAlgorithm& c14n,
        const HashAlg hashAlgo,
        const ExternalContents& contents,
        ByteArray** baHash
) const
{
    int ret = RET_OK;
    HashCtx* hash_ctx = nullptr;
    const bool has_include = timeStamp && timeStamp->child(NS_XADES_132, "Include");

    hash_ctx = hash_alloc(hashAlgo);
    if (!hash_ctx) return RET_UAPKI_UNSUPPORTED_ALG;

    m_NotSupported = "Include";
    switch (kind) {
    case TimeStamp::Kind::ALL_DATA_OBJECTS:
        //  EN 319 132-1, 5.2.8.1: the references in their order, except the one of the signed properties
        if (has_include) {
            SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
        }
        for (const auto& it : references) {
            if (it->isSignedProperties) continue;
            DO(updateByReference(hash_ctx, *it, c14n, contents));
        }
        break;

    case TimeStamp::Kind::INDIVIDUAL_DATA_OBJECTS:
        //  5.2.8.2: the references the elements Include name
        if (!has_include) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
        for (const auto& it_include : timeStamp->childElements(NS_XADES_132, "Include")) {
            const string* uri = it_include->attribute("URI");
            const string* referenced_data = it_include->attribute("referencedData");
            //  "within ds:SignedInfo or within a signed ds:Manifest"
            const Reference* reference = nullptr;
            for (const auto* references_by_id : { &m_ManifestReferencesById, &m_ReferencesById }) {
                const auto found = references_by_id->find(uri ? *uri : string());
                if (found != references_by_id->end()) reference = found->second;
            }
            if (!reference || !referenced_data || ((*referenced_data != "true") && (*referenced_data != "1"))) {
                m_NotSupported = "Include";
                SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
            }
            DO(updateByReference(hash_ctx, *reference, c14n, contents));
        }
        break;

    case TimeStamp::Kind::SIGNATURE:
        //  5.3
        if (has_include) {
            SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
        }
        DO(updateByElement(hash_ctx, m_Node->child(XmlDsig::NS_DS, "SignatureValue"), c14n));
        break;

    case TimeStamp::Kind::ARCHIVE:
        //  5.5.2.3 (the properties are not distributed)
        if (has_include) {
            SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
        }
        for (const auto& it : references) {
            DO(updateByReference(hash_ctx, *it, c14n, contents));
        }
        DO(updateByElement(hash_ctx, m_SignedInfo, c14n));
        DO(updateByElement(hash_ctx, m_Node->child(XmlDsig::NS_DS, "SignatureValue"), c14n));
        if (m_Node->child(XmlDsig::NS_DS, "KeyInfo")) {
            DO(updateByElement(hash_ctx, m_Node->child(XmlDsig::NS_DS, "KeyInfo"), c14n));
        }
        if (m_UnsignedSignatureProperties) {
            for (const auto& it : m_UnsignedSignatureProperties->children) {
                if (it.get() == timeStamp) break;
                if (!it->isElement()) continue;
                DO(updateByElement(hash_ctx, it.get(), c14n));
            }
        }
        for (const auto& it : m_Node->childElements(XmlDsig::NS_DS, "Object")) {
            if (it->contains(m_QualifyingProperties)) continue;
            DO(updateByElement(hash_ctx, it, c14n));
        }
        break;

    default:
        SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
    }

    DO(hash_final(hash_ctx, baHash));

cleanup:
    hash_free(hash_ctx);
    return ret;
}

bool Signature::hasValidationData (
        const size_t indexTimeStamp
) const
{
    if (!m_UnsignedSignatureProperties) return false;
    const Xml::Node* time_stamp = timeStamps[indexTimeStamp]->node;
    const string* id = time_stamp->attribute("Id");
    const Xml::Node* previous = nullptr;
    for (const auto& it : m_UnsignedSignatureProperties->children) {
        if (!it->isElement()) continue;
        if (it->isNamed(NS_XADES_141, "TimeStampValidationData")) {
            const string* uri = it->attribute("URI");
            if ((previous == time_stamp) || (id && uri && (*uri == "#" + *id))) return true;
        }
        previous = it.get();
    }
    return false;
}

bool Signature::hasDataBefore (
        const ByteArray* baData,
        const Xml::Node* property
) const
{
    const uint8_t* data = ba_get_buf_const(baData);
    const uint8_t* data_end = data + ba_get_len(baData);
    const auto has_data = [data, data_end](const ByteArray* baValue) -> bool {
        const uint8_t* value = ba_get_buf_const(baValue);
        const uint8_t* value_end = value + ba_get_len(baValue);
        return (std::search(value, value_end, data, data_end) != value_end);
    };

    for (const auto& it : certValues) {
        if (isBefore(it->property, property) && has_data(it->encoded.get())) return true;
    }
    for (const auto* properties : { &ocspProperties, &crlProperties }) {
        for (const auto& it : *properties) {
            if (isBefore(it.second, property) && has_data(it.first)) return true;
        }
    }
    for (const auto& it : timeStamps) {
        //  In document order, the ones of the signed properties are first
        if (it->node == property) break;
        for (const auto& it_token : it->tokens) {
            if (has_data(it_token)) return true;
        }
    }
    return false;
}

//  Of two unsigned properties; nullptr (ds:KeyInfo) is before any
bool Signature::isBefore (
        const Xml::Node* property,
        const Xml::Node* other
) const
{
    if (!property) return true;
    if (!m_UnsignedSignatureProperties) return false;
    for (const auto& it : m_UnsignedSignatureProperties->children) {
        if (it.get() == other) return false;
        if (it.get() == property) return true;
    }
    return false;
}


int SignedDocument::parse (
        const uint8_t* data,
        const size_t size
)
{
    const Xml::Error error = document.parse(data, size, Xml::ParseMode::GENERAL);
    if (error != Xml::Error::OK) return XmlDsig::errorOf(error);
    work.setDocument(size);

    for (const auto& it : document.elementsByName(XmlDsig::NS_DS, "Signature")) {
        if (it->parent && it->parent->isNamed(NS_XADES_132, "CounterSignature")) continue;
        signatures.push_back(unique_ptr<Signature>(new Signature(document, it, work)));
        if (signatures.size() > Work::MAX_SIGNATURES + size / 1024) return RET_UAPKI_NOT_SUPPORTED;
    }
    return signatures.empty() ? RET_UAPKI_INVALID_STRUCT : RET_OK;
}

bool isXmlDocument (
        const ByteArray* baData
)
{
    static const uint8_t BOM[3] = { 0xEF, 0xBB, 0xBF };
    const uint8_t* buf = ba_get_buf_const(baData);
    const size_t len = ba_get_len(baData);
    //  UTF-16: the parser tells that the encoding is not supported
    if ((len > 4) && (((buf[0] == 0xFE) && (buf[1] == 0xFF)) || ((buf[0] == 0xFF) && (buf[1] == 0xFE)) || ((buf[0] == 0x00) && (buf[1] == '<')))) return true;
    size_t pos = ((len > sizeof(BOM)) && std::equal(BOM, BOM + sizeof(BOM), buf)) ? sizeof(BOM) : 0;
    while ((pos < len) && ((buf[pos] == ' ') || (buf[pos] == '\t') || (buf[pos] == '\r') || (buf[pos] == '\n'))) pos++;
    return (pos < len) && (buf[pos] == '<');
}


}   //  end namespace Xades

}   //  end namespace UapkiNS
