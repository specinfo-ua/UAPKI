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

#define FILE_MARKER "uapki/xades-builder.cpp"

#include "xades-builder.h"
#include "cer-item.h"
#include "drbg.h"
#include "ec-default-params.h"
#include "macros-internal.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-verify.h"
#include <ctype.h>
#include <string.h>


using namespace std;


namespace UapkiNS {

namespace Xades {


const Xml::C14nAlgorithm C14N_NEW(Xml::C14nMethod::EXCLUSIVE);

static const char* C14N_METHOD  = "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>";
static const char* TRANSFORM_C14N
                                = "<ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>";
static const char* TYPE_OBJECT  = "http://www.w3.org/2000/09/xmldsig#Object";
//  A value to be replaced: r = 1, s = 1 for ECDSA
static const char* NO_VALUE     = "AQE=";


Packaging packagingFromString (
        const string& str
)
{
    if (str.empty() || (str == "ENVELOPED")) return Packaging::ENVELOPED;
    if (str == "ENVELOPING") return Packaging::ENVELOPING;
    if (str == "DETACHED") return Packaging::DETACHED;
    return Packaging::UNDEFINED;
}

static string text_to_xml (const string& text)
{
    string rv;
    Xml::escapeText(text, rv);
    return rv;
}

static string attribute_to_xml (const string& value)
{
    string rv;
    Xml::escapeAttribute(value, rv);
    return rv;
}

static string to_string (const ByteArray* ba)
{
    return string((const char*)ba_get_buf_const(ba), ba_get_len(ba));
}

static string digest_method_and_value (const HashAlg hashAlgo, const string& value)
{
    return string("<ds:DigestMethod Algorithm=\"") + XmlDsig::digestMethodUri(hashAlgo) + "\"/><ds:DigestValue>" + value + "</ds:DigestValue>";
}

static string no_digest (const HashAlg hashAlgo)
{
    SmartBA sba_zero;
    (void)sba_zero.set(ba_alloc_by_len(hash_get_size(hashAlgo)));
    (void)ba_set(sba_zero.get(), 0);
    return digest_method_and_value(hashAlgo, XmlDsig::encodeBase64(sba_zero.get()));
}

//  A URI reference (RFC 3986): the octets that no URI has are escaped - the name of a file may be given
static string to_uri (const string& uri)
{
    static const char* HEX = "0123456789ABCDEF";
    string rv;
    for (size_t i = 0; i < uri.size(); i++) {
        const uint8_t octet = (uint8_t)uri[i];
        const bool is_escape = (octet == '%') && (i + 2 < uri.size()) && isxdigit((uint8_t)uri[i + 1]) && isxdigit((uint8_t)uri[i + 2]);
        if ((octet <= ' ') || (octet >= 0x7F) || strchr("\"<>\\^`{|}", octet) || ((octet == '%') && !is_escape)) {
            rv += '%';
            rv += HEX[octet >> 4];
            rv += HEX[octet & 0x0F];
        }
        else {
            rv += (char)octet;
        }
    }
    return rv;
}

int randomId (
        const char* prefix,
        string& attribute
)
{
    static const char* HEX = "0123456789abcdef";
    SmartBA sba_random;
    if (!sba_random.set(ba_alloc_by_len(16))) return RET_UAPKI_GENERAL_ERROR;
    const int ret = drbg_random(sba_random.get());
    if (ret != RET_OK) return ret;
    attribute = string(" Id=\"") + prefix;
    for (size_t i = 0; i < sba_random.size(); i++) {
        attribute += HEX[sba_random.buf()[i] >> 4];
        attribute += HEX[sba_random.buf()[i] & 0x0F];
    }
    attribute += "\"";
    return RET_OK;
}

//  A string inserted as the last child of an element
static void insert_last_child (string& document, const Xml::Node* element, const string& text)
{
    const Xml::Position& position = element->position;
    if (!position.emptyTag) {
        document.insert(position.contentEnd, text);
        return;
    }
    //  <name .../> becomes <name ...>text</name>
    const size_t name_end = document.find_first_of(" \t\r\n/>", position.start);
    const string name = document.substr(position.start + 1, name_end - position.start - 1);
    document.replace(position.end - 2, 2, ">" + text + "</" + name + ">");
}

//  ds:Reference of a data object, number - from 1
static string data_reference (const SignatureParams& params, const string& id, const size_t number, const ExternalContent& content)
{
    const string suffix = id + "-" + std::to_string(number);
    string rv = "<ds:Reference Id=\"r-" + suffix + "\"";
    switch (params.packaging) {
    case Packaging::ENVELOPED:
        rv += " URI=\"\"><ds:Transforms>";
        rv += params.isEnvelopedSignatureTransform
            ? string("<ds:Transform Algorithm=\"") + XmlDsig::URI_ENVELOPED_SIGNATURE + "\"/>"
            : string("<ds:Transform Algorithm=\"") + XmlDsig::URI_XPATH_FILTER2 + "\"><dsig-filter2:XPath xmlns:dsig-filter2=\"" +
                XmlDsig::URI_XPATH_FILTER2 + "\" Filter=\"subtract\">/descendant::ds:Signature</dsig-filter2:XPath></ds:Transform>";
        rv += string(TRANSFORM_C14N) + "</ds:Transforms>";
        break;
    case Packaging::ENVELOPING:
        rv += string(" Type=\"") + TYPE_OBJECT + "\" URI=\"#o-" + suffix + "\"><ds:Transforms><ds:Transform Algorithm=\"" +
            XmlDsig::URI_BASE64 + "\"/></ds:Transforms>";
        break;
    default:
        //  One reference may have no URI: the application knows what the data are (XML Signature, 4.4.3)
        rv += content.uri.empty() ? ">" : " URI=\"" + attribute_to_xml(to_uri(content.uri)) + "\">";
        break;
    }
    return rv + no_digest(params.hashDigest) + "</ds:Reference>";
}

static int signature_xml (
        const SignatureParams& params,
        const ExternalContents& contents,
        const ByteArray* baContentTimeStamp,
        const string& id,
        string& xml
)
{
    int ret = RET_OK;
    const XmlDsig::SignatureMethod* method = XmlDsig::signatureMethodByAlgo(params.signAlgo, params.hashSignature);
    SmartBA sba_certdigest;
    if (!method || !XmlDsig::digestMethodUri(params.hashDigest)) return RET_UAPKI_UNSUPPORTED_ALG;
    //  SHA-1 is only for the signatures made before
    if ((method->hashAlgo == HASH_ALG_SHA1) || (params.hashDigest == HASH_ALG_SHA1)) return RET_UAPKI_UNSUPPORTED_ALG;

    DO(::hash(params.hashDigest, params.baSignerCert, &sba_certdigest));

    xml = string("<ds:Signature xmlns:ds=\"") + XmlDsig::NS_DS + "\" Id=\"" + id + "\"><ds:SignedInfo>" + C14N_METHOD +
        "<ds:SignatureMethod Algorithm=\"" + method->uri + "\"/>";
    for (size_t i = 0; i < contents.items().size(); i++) {
        xml += data_reference(params, id, i + 1, *contents.items()[i]);
    }
    xml += string("<ds:Reference Type=\"") + TYPE_SIGNED_PROPERTIES + "\" URI=\"#xades-" + id + "\"><ds:Transforms>" + TRANSFORM_C14N +
        "</ds:Transforms>" + no_digest(params.hashDigest) + "</ds:Reference></ds:SignedInfo>";
    xml += "<ds:SignatureValue Id=\"value-" + id + "\">" + NO_VALUE + "</ds:SignatureValue>";
    xml += "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>" + XmlDsig::encodeBase64(params.baSignerCert) +
        "</ds:X509Certificate></ds:X509Data></ds:KeyInfo>";

    xml += string("<ds:Object><xades:QualifyingProperties xmlns:xades=\"") + NS_XADES_132 + "\" Target=\"#" + id +
        "\"><xades:SignedProperties Id=\"xades-" + id + "\"><xades:SignedSignatureProperties>";
    xml += "<xades:SigningTime>" + TimeUtil::mtimeToXsd(params.signingTime) + "</xades:SigningTime>";
    xml += "<xades:SigningCertificateV2><xades:Cert><xades:CertDigest>" +
        digest_method_and_value(params.hashDigest, XmlDsig::encodeBase64(sba_certdigest.get())) +
        "</xades:CertDigest></xades:Cert></xades:SigningCertificateV2>";
    if (!params.signaturePolicyId.empty()) {
        //  The hash of the document of the policy is mandatory (EN 319 132-1, 5.2.9.1)
        if (!XmlDsig::digestMethodUri(params.hashSignaturePolicy) || (params.signaturePolicyDigest.size() != hash_get_size(params.hashSignaturePolicy))) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        xml += "<xades:SignaturePolicyIdentifier><xades:SignaturePolicyId><xades:SigPolicyId><xades:Identifier Qualifier=\"OIDAsURN\">urn:oid:" +
            text_to_xml(params.signaturePolicyId) + "</xades:Identifier></xades:SigPolicyId><xades:SigPolicyHash>" +
            digest_method_and_value(params.hashSignaturePolicy, XmlDsig::encodeBase64(params.signaturePolicyDigest.get())) +
            "</xades:SigPolicyHash></xades:SignaturePolicyId></xades:SignaturePolicyIdentifier>";
    }
    xml += "</xades:SignedSignatureProperties><xades:SignedDataObjectProperties>";
    for (size_t i = 0; i < contents.items().size(); i++) {
        const string& mime_type = contents.items()[i]->mimeType;
        xml += "<xades:DataObjectFormat ObjectReference=\"#r-" + id + "-" + std::to_string(i + 1) + "\"><xades:MimeType>" +
            text_to_xml(!mime_type.empty() ? mime_type : string((params.packaging == Packaging::ENVELOPED) ? "text/xml" : "application/octet-stream")) +
            "</xades:MimeType></xades:DataObjectFormat>";
    }
    if (baContentTimeStamp) {
        xml += "<xades:AllDataObjectsTimeStamp Id=\"cts-" + id + "\">" + timeStampContent(baContentTimeStamp) + "</xades:AllDataObjectsTimeStamp>";
    }
    xml += "</xades:SignedDataObjectProperties></xades:SignedProperties></xades:QualifyingProperties></ds:Object>";

    if (params.packaging == Packaging::ENVELOPING) {
        for (size_t i = 0; i < contents.items().size(); i++) {
            const ExternalContent& content = *contents.items()[i];
            SmartBA sba_content;
            DO(content.hasher.getBytes(&sba_content));
            xml += "<ds:Object Id=\"o-" + id + "-" + std::to_string(i + 1) + "\"";
            if (!content.mimeType.empty()) {
                xml += " MimeType=\"" + attribute_to_xml(content.mimeType) + "\"";
            }
            xml += string(" Encoding=\"") + XmlDsig::URI_BASE64 + "\">" + XmlDsig::encodeBase64(sba_content.get()) + "</ds:Object>";
        }
    }
    xml += "</ds:Signature>";

cleanup:
    return ret;
}

int createSignature (
        const SignatureParams& params,
        const ExternalContents& contents,
        const ByteArray* baContentTimeStamp,
        string& id,
        string& document
)
{
    int ret = RET_OK;
    string xml;
    size_t index = 0;
    SignedDocument signed_doc;

    CHECK_PARAM(params.baSignerCert != nullptr);
    CHECK_PARAM(params.packaging != Packaging::UNDEFINED);
    CHECK_PARAM(!contents.empty() && ((params.packaging != Packaging::ENVELOPED) || (contents.items().size() == 1)));
    for (const auto& it : contents.items()) {
        CHECK_PARAM(it->hasher.isPresent());
        //  The digest of the data is enough only when the data are apart
        CHECK_PARAM(!it->isDigest || (params.packaging == Packaging::DETACHED));
        CHECK_PARAM((params.packaging != Packaging::DETACHED) || (contents.items().size() == 1) || !it->uri.empty());
        if (it->isDigest) {
            SmartBA sba_digest;
            DO(it->hasher.getBytes(&sba_digest));
            if (sba_digest.size() != hash_get_size(params.hashDigest)) {
                SET_ERROR(RET_UAPKI_INVALID_HASH_SIZE);
            }
        }
    }

    if (id.empty()) {
        DO(randomId("id-", id));
        id = id.substr(5, id.size() - 6);
    }
    DO(signature_xml(params, contents, baContentTimeStamp, id, xml));

    if (params.packaging == Packaging::ENVELOPED) {
        SmartBA sba_content;
        Xml::Document content_doc;
        DO(contents.items()[0]->hasher.getBytes(&sba_content));
        if (content_doc.parse(sba_content.buf(), sba_content.size(), Xml::ParseMode::GENERAL) != Xml::Error::OK) {
            SET_ERROR((content_doc.error() == Xml::Error::NOT_SUPPORTED) ? RET_UAPKI_NOT_SUPPORTED : RET_UAPKI_INVALID_STRUCT);
        }
        //  ds:Signature has no child ds:Signature (XML Signature, 4.2): a document that is a signature is signed by another packaging
        if (content_doc.root()->isNamed(XmlDsig::NS_DS, "Signature")) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        document = to_string(sba_content.get());
        insert_last_child(document, content_doc.root(), xml);
    }
    else {
        document = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" + xml;
    }

    //  The digests of the references: of the document as it is, by the code that verifies them. The values have the
    //  size of the zero ones, the positions do not change
    DO(signed_doc.parse((const uint8_t*)document.data(), document.size()));
    DO(findSignature(signed_doc, id, index));
    {
        Signature& signature = *signed_doc.signatures[index];
        DO(signature.parse());
        for (const auto& it : signature.references) {
            SmartBA sba_hash;
            DO(signature.digestReference(*it, contents, &sba_hash));
            const string value = XmlDsig::encodeBase64(sba_hash.get());
            document.replace(it->node->child(XmlDsig::NS_DS, "DigestValue")->position.contentStart, value.size(), value);
        }
    }

cleanup:
    return ret;
}

int findSignature (
        const SignedDocument& signedDocument,
        const string& id,
        size_t& index
)
{
    for (size_t i = 0; i < signedDocument.signatures.size(); i++) {
        if (!id.empty() && (signedDocument.signatures[i]->id() == id)) {
            index = i;
            return RET_OK;
        }
    }
    return RET_UAPKI_INVALID_PARAMETER;
}

//  The size of an integer of the ECDSA signature value: of the order of the base point
static size_t ec_order_size (const ByteArray* baSpki)
{
    SignAlg key_algo = SIGN_UNDEFINED;
    EcParamsId params_id = EC_PARAMS_ID_UNDEFINED;
    EcFieldType field_type = EC_FIELD_PRIME;
    SmartBA sba_pubkey;
    if (UapkiNS::Verify::parseSpki(baSpki, &key_algo, &params_id, &sba_pubkey, nullptr) != RET_OK) return 0;
    const void* params = ec_get_defaut_params(params_id, &field_type);
    if (!params) return 0;
    const uint8_t* order = (field_type == EC_FIELD_PRIME) ? ((const EcpDefaultParamsCtx*)params)->n : ((const Ec2mDefaultParamsCtx*)params)->n;
    size_t rv = sizeof(((const EcpDefaultParamsCtx*)params)->n);
    while ((rv > 0) && (order[rv - 1] == 0)) rv--;
    return rv;
}

int setSignatureValue (
        string& document,
        const string& id,
        const ByteArray* baSignature
)
{
    int ret = RET_OK;
    SignedDocument signed_doc;
    size_t index = 0;
    Cert::CerItem* cer_item = nullptr;
    string canonical;
    SmartBA sba_canonical, sba_params, sba_value;

    DO(signed_doc.parse((const uint8_t*)document.data(), document.size()));
    DO(findSignature(signed_doc, id, index));
    {
        Signature& signature = *signed_doc.signatures[index];
        DO(signature.parse());
        if (signature.certValues.empty()) {
            SET_ERROR(RET_UAPKI_CERT_NOT_FOUND);
        }
        DO(Cert::parseCert(signature.certValues[0]->encoded.get(), &cer_item));
        DO(signature.canonicalSignedInfo(canonical));
        CHECK_NOT_NULL(sba_canonical.set(ba_alloc_from_uint8((const uint8_t*)canonical.data(), canonical.size())) ? &sba_canonical : nullptr);
        if (signature.method->isPss) {
            DO(UapkiNS::Verify::rsaPssParamsEncode(signature.method->hashAlgo, &sba_params));
        }
        DO(UapkiNS::Verify::verifySignature(signature.method->signAlgo, sba_canonical.get(), false, cer_item->getSpki(), baSignature, nullptr, sba_params.get()));

        if (signature.method->isEcdsa) {
            DO(XmlDsig::ecdsaValueFromDer(baSignature, ec_order_size(cer_item->getSpki()), &sba_value));
        }
        const Xml::Position& position = signature.node()->child(XmlDsig::NS_DS, "SignatureValue")->position;
        document.replace(position.contentStart, position.contentEnd - position.contentStart,
            XmlDsig::encodeBase64(signature.method->isEcdsa ? sba_value.get() : baSignature));
    }

cleanup:
    delete cer_item;
    return ret;
}

int addUnsignedProperty (
        string& document,
        const size_t indexSignature,
        const PropertyPlace& place,
        const char* namespaceUri,
        const char* localName,
        const string& attributes,
        const string& content
)
{
    int ret = RET_OK;
    SignedDocument signed_doc;

    DO(signed_doc.parse((const uint8_t*)document.data(), document.size()));
    if (indexSignature >= signed_doc.signatures.size()) {
        SET_ERROR(RET_UAPKI_INDEX_OUT_OF_RANGE);
    }
    {
        Signature& signature = *signed_doc.signatures[indexSignature];
        DO(signature.parse());
        if (!signature.isXades) {
            SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
        }

        const Xml::Node* qualifying_props = signature.qualifyingProperties();
        const Xml::Node* unsigned_props = qualifying_props->child(NS_XADES_132, "UnsignedProperties");
        const Xml::Node* signature_props = signature.unsignedSignatureProperties();
        const Xml::Node* parent = signature_props ? signature_props : (unsigned_props ? unsigned_props : qualifying_props);

        //  The prefixes that are not bound to these namespaces where the property is
        const auto declaration = [parent](const char* prefix, const char* uri) -> string {
            const string* bound = parent->namespaceOf(prefix);
            return (bound && (*bound == uri)) ? string() : string(" xmlns:") + prefix + "=\"" + uri + "\"";
        };
        const string declarations = declaration("ds", XmlDsig::NS_DS) + declaration("xades", NS_XADES_132);
        const bool is_141 = (string(namespaceUri) == NS_XADES_141);
        const string name = string(is_141 ? "xades141:" : "xades:") + localName;
        const string property = "<" + name + (signature_props ? declarations : string()) +
            (is_141 ? declaration("xades141", NS_XADES_141) : string()) + attributes + ">" + content + "</" + name + ">";

        if (!signature_props) {
            const string xml = "<xades:UnsignedSignatureProperties" + (unsigned_props ? declarations : string()) + ">" + property + "</xades:UnsignedSignatureProperties>";
            if (!unsigned_props) {
                insert_last_child(document, qualifying_props, "<xades:UnsignedProperties" + declarations + ">" + xml + "</xades:UnsignedProperties>");
            }
            else if (unsigned_props->position.emptyTag) {
                insert_last_child(document, unsigned_props, xml);
            }
            else {
                document.insert(unsigned_props->position.contentStart, xml);
            }
        }
        else if (place.kind == PropertyPlace::Kind::AFTER_TIMESTAMP) {
            document.insert(signature.timeStamps[place.indexTimeStamp]->node->position.end, property);
        }
        else if ((place.kind == PropertyPlace::Kind::FIRST) && !signature_props->position.emptyTag) {
            document.insert(signature_props->position.contentStart, property);
        }
        else {
            insert_last_child(document, signature_props, property);
        }
    }

cleanup:
    return ret;
}

string timeStampContent (
        const ByteArray* baToken
)
{
    return string(C14N_METHOD) + "<xades:EncapsulatedTimeStamp>" + XmlDsig::encodeBase64(baToken) + "</xades:EncapsulatedTimeStamp>";
}

static string encapsulated (const vector<const ByteArray*>& values, const char* localName)
{
    string rv;
    for (const auto& it : values) {
        rv += string("<xades:") + localName + ">" + XmlDsig::encodeBase64(it) + "</xades:" + localName + ">";
    }
    return rv;
}

string certificateValues (
        const vector<const ByteArray*>& certs
)
{
    return encapsulated(certs, "EncapsulatedX509Certificate");
}

string revocationValues (
        const vector<const ByteArray*>& crls,
        const vector<const ByteArray*>& ocspResponses
)
{
    //  No empty containers (EN 319 132-1, 6.2)
    string rv;
    if (!crls.empty()) {
        rv += "<xades:CRLValues>" + encapsulated(crls, "EncapsulatedCRLValue") + "</xades:CRLValues>";
    }
    if (!ocspResponses.empty()) {
        rv += "<xades:OCSPValues>" + encapsulated(ocspResponses, "EncapsulatedOCSPValue") + "</xades:OCSPValues>";
    }
    return rv;
}


}   //  end namespace Xades

}   //  end namespace UapkiNS
