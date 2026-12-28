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

#define FILE_MARKER "uapki/api/add-trust-list.cpp"

#include "api-json-internal.h"
#include "cer-store.h"
#include "extension-helper.h"
#include "global-objects.h"
#include "http-helper.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "qualification.h"
#include "store-json.h"
#include "time-util.h"
#include "trust-list-update.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include "uapki-ns-verify.h"
#include "xml-dsig.h"
#include <algorithm>
#include <map>
#include <mutex>
#include <set>


using namespace std;
using namespace UapkiNS;


extern "C" const char* error_code_to_str (int errorCode);


namespace {

//  A trusted list of ETSI TS 119 612 (XML, signed with XAdES): the list is accepted when it is signed by a
//  certificate the library is configured to trust (the trusted certificates of INIT, not the ones of another list)
//  and its sequence number is not less than the one of the list accepted before. The certificates of its services
//  go to the certificate cache with what the list says about them.

const char* NS_TSL      = "http://uri.etsi.org/02231/v2#";
const char* NS_DS       = XmlDsig::NS_DS;
const char* NS_XADES    = "http://uri.etsi.org/01903/v1.3.2#";
const char* URI_SIGNED_PROPS    = "http://uri.etsi.org/01903#SignedProperties";
const char* SVCTYPE_MARK        = "/Svctype/";
//  id-tsl-kp-tslSigning (ETSI TS 119 612)
const char* OID_ETSI_KP_TSL_SIGNING = "0.4.0.2231.3.0";

//  What exactly a list is refused for: goes to the result next to the error
thread_local string tl_detail;

int refused (const int errorCode, const string& detail)
{
    if (tl_detail.empty()) tl_detail = detail;
    return errorCode;
}

string uri_suffix (const string& uri, const char separator)
{
    const size_t pos = uri.rfind(separator);
    return (pos == string::npos) ? uri : uri.substr(pos + 1);
}

string trimmed (const string& text)
{
    const char* WS = " \t\r\n";
    const size_t first = text.find_first_not_of(WS);
    if (first == string::npos) return string();
    return text.substr(first, text.find_last_not_of(WS) - first + 1);
}

//  The character data of a child element, trimmed; false if the child is absent or has child elements
bool child_text (const Xml::Node* parent, const char* nsUri, const char* local, string& value)
{
    value.clear();
    const Xml::Node* node = parent ? parent->child(nsUri, local) : nullptr;
    string text;
    if (!node || !node->textContent(text)) return false;
    value = trimmed(text);
    return true;
}

//  xs:dateTime to milliseconds; 0 if it is not one
uint64_t parse_datetime (const string& text)
{
    uint64_t ms_time = 0;
    return (TimeUtil::xsdToMtime(text, ms_time) == RET_OK) ? ms_time : 0;
}

int base64_text_to_ba (const string& text, SmartBA& sba)
{
    //  The value replaces the one the caller had (a loop over the references)
    sba.clear();
    return XmlDsig::decodeBase64(text, &sba) ? RET_OK : RET_UAPKI_TRUST_LIST_INVALID;
}

int digest_of (const string& digestMethodUri, const string& data, SmartBA& sbaHash)
{
    const HashAlg hash_algo = XmlDsig::digestMethodByUri(digestMethodUri);
    if ((hash_algo == HASH_ALG_UNDEFINED) || (hash_algo == HASH_ALG_SHA1) || (hash_algo == HASH_ALG_GOST34311)) return RET_UAPKI_UNSUPPORTED_ALG;
    sbaHash.clear();
    return XmlDsig::digest(hash_algo, data, &sbaHash);
}

//  An element in the form of the exclusive canonicalization, without one of its descendants. method - ds:Transform or
//  ds:CanonicalizationMethod of this algorithm: its InclusiveNamespaces PrefixList is a parameter of the algorithm
//  (Exclusive XML Canonicalization 1.0, 4)
int canonicalize (const Xml::Node* element, const Xml::Node* excluded, const Xml::Node* method, string& canonical)
{
    Xml::C14nAlgorithm algorithm;
    Xml::NodeSet node_set(element);
    if (excluded) node_set.excluded.push_back(excluded);
    if (XmlDsig::parseC14nMethod(method, algorithm) != RET_OK) return RET_UAPKI_TRUST_LIST_INVALID;
    return (Xml::canonicalize(node_set, algorithm, canonical) == Xml::Error::OK) ? RET_OK : RET_UAPKI_TRUST_LIST_INVALID;
}

//  The elements ds:Transform of a reference
vector<const Xml::Node*> transforms_of (const Xml::Node* reference)
{
    const Xml::Node* transforms = reference->child(NS_DS, "Transforms");
    return transforms ? transforms->childElements(NS_DS, "Transform") : vector<const Xml::Node*>();
}

//  The identifier of the algorithm of a ds:Transform; an empty string if there is none
string algorithm_of (const Xml::Node* transform)
{
    const string* algo = transform->attribute("Algorithm");
    return algo ? *algo : string();
}

//  The signature of the list (XAdES baseline, as trusted lists are signed): one ds:Signature, a child of the
//  root; a reference to the whole document (enveloped signature, exclusive canonicalization), a reference to
//  the signed properties of this signature and, maybe, references to other elements of the document (ETSI TS 119 612,
//  B.1.0, 4)), all of them are verified. Returns the encoded signing certificate
int verify_list_signature (
        const Xml::Document& document,
        SmartBA& sbaSignerCert
)
{
    int ret = RET_OK;
    const Xml::Node* root = document.root();
    const Xml::Node* signature = nullptr;
    const Xml::Node* signed_info = nullptr;
    const Xml::Node* signed_props = nullptr;
    const XmlDsig::SignatureMethod* method = nullptr;
    size_t cnt_refs = 0, cnt_document_refs = 0, cnt_props_refs = 0;
    string s_canonical, s_text;
    SmartBA sba_signvalue, sba_signedinfo, sba_signparams, sba_hash, sba_expected;
    Cert::CerItem* cer_parsed = nullptr;

    signature = root->child(NS_DS, "Signature");
    if (!signature || (document.elementsByName(NS_DS, "Signature").size() != 1)) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }
    signed_info = signature->child(NS_DS, "SignedInfo");
    if (!signed_info) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }

    {   //  The algorithms
        const Xml::Node* c14n_method = signed_info->child(NS_DS, "CanonicalizationMethod");
        const Xml::Node* sign_method = signed_info->child(NS_DS, "SignatureMethod");
        const string* c14n_algo = c14n_method ? c14n_method->attribute("Algorithm") : nullptr;
        const string* sign_algo = sign_method ? sign_method->attribute("Algorithm") : nullptr;
        if (!c14n_algo || !sign_algo) {
            SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
        }
        if (*c14n_algo != Xml::URI_C14N_EXCLUSIVE) {
            SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
        }
        //  The lists are signed with the current algorithms: SHA-1 and GOST 34.311 are not accepted
        method = XmlDsig::signatureMethodByUri(*sign_algo);
        if (!method || (method->hashAlgo == HASH_ALG_SHA1) || (method->hashAlgo == HASH_ALG_GOST34311)) {
            SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
        }
    }

    //  The signed properties of this signature: ds:Object / xades:QualifyingProperties / xades:SignedProperties
    for (const auto& it_object : signature->childElements(NS_DS, "Object")) {
        const Xml::Node* qualifying = it_object->child(NS_XADES, "QualifyingProperties");
        const Xml::Node* props = qualifying ? qualifying->child(NS_XADES, "SignedProperties") : nullptr;
        if (props) {
            if (signed_props) {
                SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
            }
            signed_props = props;
        }
    }
    if (!signed_props) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }

    //  The references
    for (const auto& it : signed_info->children) {
        if (!it->isElement()) continue;
        if ((it->nsUri != NS_DS) || ((it->local != "Reference") && (it->local != "CanonicalizationMethod") && (it->local != "SignatureMethod"))) {
            SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
        }
        if (it->local != "Reference") continue;
        //  The list, the signed properties and a few other elements: the signer is not known yet, and every reference is hashed
        static const size_t MAX_REFERENCES = 16;
        if (cnt_refs++ == MAX_REFERENCES) {
            SET_ERROR(refused(RET_UAPKI_TRUST_LIST_INVALID, "the signature of the list has too many references"));
        }

        const string* uri = it->attribute("URI");
        const string* type = it->attribute("Type");
        const Xml::Node* digest_method = it->child(NS_DS, "DigestMethod");
        const string* digest_algo = digest_method ? digest_method->attribute("Algorithm") : nullptr;
        const vector<const Xml::Node*> transforms = transforms_of(it.get());
        if (!uri || !digest_algo || !child_text(it.get(), NS_DS, "DigestValue", s_text)) {
            SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
        }
        DO(base64_text_to_ba(s_text, sba_expected));

        //  The document ("" or the identifier of the root) or the only element with the identifier
        const vector<const Xml::Node*> elements = uri->empty() ? vector<const Xml::Node*>(1, root) : document.elementsById(uri->substr(1));
        if ((!uri->empty() && ((*uri)[0] != '#')) || (elements.size() != 1)) {
            SET_ERROR(refused(RET_UAPKI_TRUST_LIST_INVALID, "the reference '" + *uri + "' of the signature is not to one element of the list"));
        }
        const Xml::Node* element = elements[0];
        if (element == root) {
            //  The whole document without this signature (B.1.0, 2))
            if ((transforms.size() != 2) || (algorithm_of(transforms[0]) != XmlDsig::URI_ENVELOPED_SIGNATURE) || (algorithm_of(transforms[1]) != Xml::URI_C14N_EXCLUSIVE)) {
                SET_ERROR(refused(RET_UAPKI_TRUST_LIST_INVALID, "the transforms of the reference to the list are not the ones of ETSI TS 119 612, B.1.0"));
            }
            if (cnt_document_refs++ > 0) {
                SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
            }
            DO(canonicalize(root, signature, transforms[1], s_canonical));
        }
        else {
            const bool is_props = type && (*type == URI_SIGNED_PROPS);
            if ((transforms.size() != 1) || (algorithm_of(transforms[0]) != Xml::URI_C14N_EXCLUSIVE) || (is_props != (element == signed_props))) {
                SET_ERROR(refused(RET_UAPKI_TRUST_LIST_INVALID, "the reference '" + *uri + "' of the signature is not supported"));
            }
            DO(canonicalize(element, nullptr, transforms[0], s_canonical));
            cnt_props_refs += is_props ? 1 : 0;
        }

        DO(digest_of(*digest_algo, s_canonical, sba_hash));
        if (ba_cmp(sba_hash.get(), sba_expected.get()) != 0) {
            SET_ERROR(RET_UAPKI_TRUST_LIST_VERIFY_FAILED);
        }
    }
    if ((cnt_document_refs != 1) || (cnt_props_refs != 1)) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }

    {   //  The signing certificate: of ds:KeyInfo, the one the signed properties name by its digest
        const Xml::Node* key_info = signature->child(NS_DS, "KeyInfo");
        const Xml::Node* x509_data = key_info ? key_info->child(NS_DS, "X509Data") : nullptr;
        const vector<const Xml::Node*> certs = x509_data ? x509_data->childElements(NS_DS, "X509Certificate") : vector<const Xml::Node*>();
        const Xml::Node* signature_props = signed_props->child(NS_XADES, "SignedSignatureProperties");
        const Xml::Node* signing_cert = signature_props ? signature_props->child(NS_XADES, "SigningCertificateV2") : nullptr;
        if (signature_props && !signing_cert) {
            signing_cert = signature_props->child(NS_XADES, "SigningCertificate");
        }
        const Xml::Node* cert_entry = signing_cert ? signing_cert->child(NS_XADES, "Cert") : nullptr;
        const Xml::Node* cert_digest = cert_entry ? cert_entry->child(NS_XADES, "CertDigest") : nullptr;
        const Xml::Node* digest_method = cert_digest ? cert_digest->child(NS_DS, "DigestMethod") : nullptr;
        const string* digest_algo = digest_method ? digest_method->attribute("Algorithm") : nullptr;
        if ((certs.size() != 1) || !digest_algo || !child_text(cert_digest, NS_DS, "DigestValue", s_text) || !certs[0]->textContent(s_canonical)) {
            SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
        }
        DO(base64_text_to_ba(s_text, sba_expected));
        DO(base64_text_to_ba(s_canonical, sbaSignerCert));
        DO(digest_of(*digest_algo, string((const char*)ba_get_buf_const(sbaSignerCert.get()), ba_get_len(sbaSignerCert.get())), sba_hash));
        if (ba_cmp(sba_hash.get(), sba_expected.get()) != 0) {
            SET_ERROR(RET_UAPKI_TRUST_LIST_VERIFY_FAILED);
        }
    }

    //  The signature value over the canonical ds:SignedInfo
    if (!child_text(signature, NS_DS, "SignatureValue", s_text)) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }
    DO(base64_text_to_ba(s_text, sba_signvalue));
    if (method->isEcdsa) {
        SmartBA sba_der;
        ret = XmlDsig::ecdsaValueToDer(sba_signvalue.get(), &sba_der);
        if (ret != RET_OK) {
            SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
        }
        sba_signvalue.reset(sba_der.pop());
    }
    if (method->isPss) {
        DO(Verify::rsaPssParamsEncode(method->hashAlgo, &sba_signparams));
    }
    DO(canonicalize(signed_info, nullptr, signed_info->child(NS_DS, "CanonicalizationMethod"), s_canonical));
    if (!sba_signedinfo.set(ba_alloc_from_uint8((const uint8_t*)s_canonical.data(), s_canonical.size()))) {
        SET_ERROR(RET_UAPKI_GENERAL_ERROR);
    }
    ret = Cert::parseCert(sbaSignerCert.get(), &cer_parsed);
    if (ret != RET_OK) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }
    ret = Verify::verifySignature(
        method->signAlgo, sba_signedinfo.get(), false, cer_parsed->getSpki(), sba_signvalue.get(), nullptr, sba_signparams.get()
    );
    if (ret == RET_VERIFY_FAILED) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_VERIFY_FAILED);
    }

cleanup:
    delete cer_parsed;
    return ret;
}

//  The first name of a multilingual name: xml:lang "en" if present, else the first one
string first_name (const Xml::Node* names)
{
    string rv, text;
    if (!names) return rv;
    for (const auto& it : names->childElements(NS_TSL, "Name")) {
        if (!it->textContent(text)) continue;
        bool is_en = false;
        for (const auto& it_attr : it->attributes) {
            is_en |= (it_attr.prefix == "xml") && (it_attr.local == "lang") && (it_attr.value == "en");
        }
        if (rv.empty() || is_en) rv = trimmed(text);
        if (is_en) break;
    }
    return rv;
}

//  The registration identifier of a TSP among the names of TSPTradeName (ETSI TS 119 612, 5.4.2): the identity
//  type ("VAT", "NTR" for a legal person; "PAS", "IDC", "PNO", "TAX", "TIN" for a natural one), the country code,
//  "-" and the identifier: "NTRUA-36865753"
string tsp_identifier (const Xml::Node* tradeNames)
{
    string text;
    if (!tradeNames) return string();
    for (const auto& it : tradeNames->childElements(NS_TSL, "Name")) {
        if (!it->textContent(text)) continue;
        const string s = trimmed(text);
        if ((s.size() < 7) || (s[5] != '-')) continue;
        bool is_id = true;
        for (size_t i = 0; i < 5; i++) {
            is_id &= (s[i] >= 'A') && (s[i] <= 'Z');
        }
        const string type = s.substr(0, 3);
        is_id &= (type == "VAT") || (type == "NTR") || (type == "PAS") || (type == "IDC") || (type == "PNO") ||
            (type == "TAX") || (type == "TIN");
        if (is_id) return s;
    }
    return string();
}

void all_names (const Xml::Node* names, vector<string>& values)
{
    string text;
    if (!names) return;
    for (const auto& it : names->childElements(NS_TSL, "Name")) {
        if (it->textContent(text)) values.push_back(trimmed(text));
    }
}

struct ListedService {
    SmartBA     certificate;
    Cert::TrustService
                service;
};

//  One status: of the service itself or of an instance of its history
int add_period (const Xml::Node* node, Cert::TrustService& service, bool& isDisordered)
{
    string s_status, s_time;
    if (!child_text(node, NS_TSL, "ServiceStatus", s_status) || !child_text(node, NS_TSL, "StatusStartingTime", s_time)) {
        return refused(RET_UAPKI_TRUST_LIST_INVALID, "a status of the service '" + service.serviceName + "'");
    }
    Cert::TrustService::Period period;
    period.status = uri_suffix(s_status, '/');
    period.msFrom = parse_datetime(s_time);
    if (period.msFrom == 0) {
        return refused(RET_UAPKI_TRUST_LIST_INVALID, "the starting time of a status of the service '" + service.serviceName + "'");
    }
    if (!Qualification::parseServiceExtensions(node->child(NS_TSL, "ServiceInformationExtensions"), period)) {
        return refused(RET_UAPKI_TRUST_LIST_INVALID, "an unknown critical extension of the service '" + service.serviceName + "'");
    }

    if (!service.periods.empty()) {
        Cert::TrustService::Period& next = service.periods.back();
        //  One status in two instances of the history: for signatures and for seals (the list of Ukraine)
        if ((next.msFrom == period.msFrom) && (next.status == period.status)) {
            next.forESignatures |= period.forESignatures;
            next.forESeals |= period.forESeals;
            next.notUnderstood |= period.notUnderstood;
            next.qualifications.insert(next.qualifications.end(), period.qualifications.begin(), period.qualifications.end());
            return RET_OK;
        }
        //  The periods go from the current one to the oldest: a status ends when the next one starts. In another order
        //  (ETSI TS 119 615, PRO-4.3.4-03A) it is not known what the status was
        if (period.msFrom > next.msFrom) {
            isDisordered = true;
        }
        period.msTo = next.msFrom;
    }
    service.periods.push_back(period);
    return RET_OK;
}

//  tsl:TrustServiceProviderList: every service with a certificate as its digital identity
int read_services (
        const Xml::Node* root,
        const string& listId,
        const string& territory,
        vector<unique_ptr<ListedService>>& services,
        size_t& countProviders,
        size_t& countServices
)
{
    countProviders = countServices = 0;
    const Xml::Node* tsp_list = root->child(NS_TSL, "TrustServiceProviderList");
    if (!tsp_list) return RET_OK;

    for (const auto& it_tsp : tsp_list->childElements(NS_TSL, "TrustServiceProvider")) {
        countProviders++;
        const Xml::Node* tsp_info = it_tsp->child(NS_TSL, "TSPInformation");
        const string tsp_name = first_name(tsp_info ? tsp_info->child(NS_TSL, "TSPName") : nullptr);
        const string tsp_id = tsp_identifier(tsp_info ? tsp_info->child(NS_TSL, "TSPTradeName") : nullptr);
        vector<string> tsp_names;
        if (tsp_info) {
            all_names(tsp_info->child(NS_TSL, "TSPName"), tsp_names);
            all_names(tsp_info->child(NS_TSL, "TSPTradeName"), tsp_names);
        }
        const Xml::Node* tsp_services = it_tsp->child(NS_TSL, "TSPServices");
        if (tsp_info && Qualification::hasCriticalExtension(tsp_info->child(NS_TSL, "TSPInformationExtensions"))) {
            return refused(RET_UAPKI_TRUST_LIST_INVALID, "an unknown critical extension of the provider '" + tsp_name + "'");
        }
        if (!tsp_services) continue;

        for (const auto& it_svc : tsp_services->childElements(NS_TSL, "TSPService")) {
            countServices++;
            const Xml::Node* info = it_svc->child(NS_TSL, "ServiceInformation");
            string s_type;
            if (!info || !child_text(info, NS_TSL, "ServiceTypeIdentifier", s_type)) {
                return refused(RET_UAPKI_TRUST_LIST_INVALID, "a service without ServiceTypeIdentifier");
            }

            Cert::TrustService service;
            service.listId = listId;
            const size_t pos = s_type.find(SVCTYPE_MARK);
            service.type = (pos == string::npos) ? s_type : s_type.substr(pos + strlen(SVCTYPE_MARK));
            service.tspName = tsp_name;
            service.tspNames = tsp_names;
            service.territory = territory;
            service.tspId = tsp_id;
            service.serviceName = first_name(info->child(NS_TSL, "ServiceName"));
            bool is_disordered = false;
            int ret = add_period(info, service, is_disordered);
            if (ret != RET_OK) return ret;
            const Xml::Node* history = it_svc->child(NS_TSL, "ServiceHistory");
            if (history) {
                for (const auto& it : history->childElements(NS_TSL, "ServiceHistoryInstance")) {
                    ret = add_period(it, service, is_disordered);
                    if (ret != RET_OK) return ret;
                }
            }
            for (auto& it : service.periods) {
                it.notUnderstood |= is_disordered;
            }

            const Xml::Node* identity = info->child(NS_TSL, "ServiceDigitalIdentity");
            if (!identity) continue;
            for (const auto& it_id : identity->childElements(NS_TSL, "DigitalId")) {
                const Xml::Node* x509 = it_id->child(NS_TSL, "X509Certificate");
                string s_cert;
                if (!x509 || !x509->textContent(s_cert)) continue;
                unique_ptr<ListedService> listed(new ListedService());
                if (base64_text_to_ba(s_cert, listed->certificate) != RET_OK) {
                    return refused(RET_UAPKI_TRUST_LIST_INVALID, "the certificate of the service '" + service.serviceName + "' is not Base64");
                }
                listed->service = service;
                services.push_back(std::move(listed));
            }
        }
    }
    return RET_OK;
}

}   //  end namespace


//  The certificate of the scheme operator that signs the list, ETSI TS 119 612, 5.7.1. Refused: a CA certificate,
//  a key usage without digitalSignature and nonRepudiation, no subjectKeyIdentifier, a country that is not the scheme
//  territory (the signer of one list must not replace the list of another country). The requirements that
//  one list does not let check exactly (the names are compared as they are written; the issuer may be a service of
//  another list of the community) and the recommended key purpose give warnings
int check_signer_certificate (
        Cert::CerItem* cerSigner,
        const Xml::Node* root,
        const Xml::Node* scheme,
        vector<string>& warnings
)
{
    const Extensions_t* extns = cerSigner->getCert()->tbsCertificate.extensions;

    if (cerSigner->getCertExtKeyUsage().isCa()) {
        return refused(RET_UAPKI_TRUST_LIST_SIGNER_NOT_TRUSTED, "the signing certificate is a CA certificate");
    }
    bool sign_usage = false, other_usage = false;
    for (uint32_t bit = 0; bit <= 8; bit++) {
        const bool is_set = cerSigner->keyUsageByBit(bit);
        if ((bit == KeyUsage_digitalSignature) || (bit == KeyUsage_nonRepudiation)) sign_usage |= is_set;
        else other_usage |= is_set;
    }
    if (!sign_usage) {
        return refused(RET_UAPKI_TRUST_LIST_SIGNER_NOT_TRUSTED, "the key usage of the signing certificate is not digitalSignature or nonRepudiation");
    }
    //  Other key usage values are excluded by the standard; the signer is named by INIT, so it is reported only
    if (other_usage) {
        warnings.push_back("SIGNER_WITH_OTHER_KEY_USAGE");
    }
    {
        SmartBA sba_keyid;
        if (ExtensionHelper::getSubjectKeyId(extns, &sba_keyid) != RET_OK) {
            return refused(RET_UAPKI_TRUST_LIST_SIGNER_NOT_TRUSTED, "the signing certificate has no subjectKeyIdentifier");
        }
    }

    {   //  The key purpose id-tsl-kp-tslSigning: should be present
        vector<string> key_purposes;
        (void)ExtensionHelper::getExtendedKeyUsage(extns, key_purposes);
        if (std::find(key_purposes.begin(), key_purposes.end(), string(OID_ETSI_KP_TSL_SIGNING)) == key_purposes.end()) {
            warnings.push_back("SIGNER_WITHOUT_TSL_SIGNING_KEY_PURPOSE");
        }
    }
    {   //  The country and the organization of the subject: the scheme territory and a scheme operator name
        ParsonHelper json;
        JSON_Object* jo_subject = json.create();
        string s_territory;
        (void)child_text(scheme, NS_TSL, "SchemeTerritory", s_territory);
        if (!jo_subject || (nameToJson(jo_subject, cerSigner->getSubject()) != RET_OK)) return RET_UAPKI_GENERAL_ERROR;
        const char* s_country = json_object_get_string(jo_subject, "C");
        const char* s_organization = json_object_get_string(jo_subject, "O");
        if (!s_country || (Qualification::territoryOfCountry(s_country) != Qualification::territoryOfCountry(s_territory))) {
            return refused(RET_UAPKI_TRUST_LIST_SIGNER_NOT_TRUSTED, "the country of the signing certificate is not the scheme territory");
        }
        bool is_operator = false;
        const Xml::Node* operator_name = scheme ? scheme->child(NS_TSL, "SchemeOperatorName") : nullptr;
        if (operator_name && s_organization) {
            string text;
            for (const auto& it : operator_name->childElements(NS_TSL, "Name")) {
                is_operator |= it->textContent(text) && (trimmed(text) == s_organization);
            }
        }
        if (!is_operator) {
            warnings.push_back("SIGNER_ORGANIZATION_IS_NOT_SCHEME_OPERATOR_NAME");
        }
    }
    //  The issuer: the operator itself (a self-signed certificate) or a trust service of the list (of a list of
    //  the community - not seen here)
    if (!cerSigner->isSelfSigned()) {
        bool is_listed = false;
        vector<const Xml::Node*> stack;
        stack.push_back(root);
        while (!stack.empty() && !is_listed) {
            const Xml::Node* it = stack.back();
            stack.pop_back();
            if (!it->isElement()) continue;
            if ((it->local == "Signature") && (it->nsUri == NS_DS)) continue;
            if ((it->local == "X509Certificate") && (it->nsUri == NS_TSL)) {
                string text;
                SmartBA sba_cert;
                Cert::CerItem* cer_service = nullptr;
                if (it->textContent(text) && (base64_text_to_ba(text, sba_cert) == RET_OK) && (Cert::parseCert(sba_cert.get(), &cer_service) == RET_OK)) {
                    Cert::VerifyStatus verify_status = Cert::VerifyStatus::UNDEFINED;
                    is_listed = (ba_cmp(cer_service->getSubject(), cerSigner->getIssuer()) == 0)
                        && (cerSigner->verify(cer_service, &verify_status) == RET_OK)
                        && (verify_status == Cert::VerifyStatus::VALID);
                    delete cer_service;
                }
                continue;
            }
            for (const auto& it_child : it->children) {
                stack.push_back(it_child.get());
            }
        }
        if (!is_listed) {
            warnings.push_back("SIGNER_ISSUER_IS_NOT_A_SERVICE_OF_THE_LIST");
        }
    }
    return RET_OK;
}

//  The list is verified and applied; storedFile - the file of a list kept in the directory of the lists (INIT): it is
//  not written again; empty - a new list
static int add_trust_list (Cert::CerStore* cer_store, const ByteArray* baXml, const string& storedFile, JSON_Object* joResult)
{
    int ret = RET_OK;
    Cert::CerItem* cer_signer = nullptr;
    Xml::Document document;
    const Xml::Node* root = nullptr;
    const Xml::Node* scheme = nullptr;
    SmartBA sba_signercert, sba_idhash;
    string s_text, s_version, s_listid, s_type, s_territory, s_issued, s_nextupdate, s_sequence, s_storename;
    uint64_t sequence = 0;
    vector<unique_ptr<ListedService>> services;
    vector<pair<Cert::CerItem*, Cert::TrustService>> cert_services;
    size_t cnt_providers = 0, cnt_services = 0, cnt_trusted = 0, cnt_added = 0, cnt_skipped = 0;
    bool is_stored = false;
    vector<string> warnings;

    //  With a shared memory the list is applied to the shared certificates, by the settings of the shared memory
    cer_store = cer_store->trustListLayer();
    tl_detail.clear();

    if (document.parse(ba_get_buf_const(baXml), ba_get_len(baXml)) != Xml::Error::OK) {
        DO_JSON(json_object_set_string(joResult, "xmlError", Xml::errorToStr(document.error())));
        DO_JSON(json_object_set_number(joResult, "xmlErrorOffset", (double)document.errorOffset()));
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }
    root = document.root();
    if ((root->local != "TrustServiceStatusList") || (root->nsUri != NS_TSL)) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }

    //  The signature; then the signer: one of the certificates given to INIT as the signers of trusted lists
    //  (trustListCache.trustListSignerCerts), the certificate itself - not a certificate with a path to a trusted one,
    //  not a trusted certificate of the cache and not a certificate of another list
    DO(verify_list_signature(document, sba_signercert));
    if (!cer_store->isTrustListSigner(sba_signercert.get())) {
        SET_ERROR(refused(RET_UAPKI_TRUST_LIST_SIGNER_NOT_TRUSTED, "the signing certificate is not one of the signers of trusted lists given to INIT"));
    }
    ret = Cert::parseCert(sba_signercert.get(), &cer_signer);
    if (ret != RET_OK) {
        SET_ERROR(refused(RET_UAPKI_TRUST_LIST_INVALID, "the signing certificate is not parsed"));
    }
    scheme = root->child(NS_TSL, "SchemeInformation");
    DO(check_signer_certificate(cer_signer, root, scheme, warnings));

    //  The scheme information
    if (
        !scheme || !child_text(scheme, NS_TSL, "TSLSequenceNumber", s_sequence) || !child_text(scheme, NS_TSL, "TSLType", s_type) ||
        s_sequence.empty() || (s_sequence.find_first_not_of("0123456789") != string::npos) || (s_sequence.size() > 18)
    ) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }
    sequence = strtoull(s_sequence.c_str(), nullptr, 10);
    (void)child_text(scheme, NS_TSL, "TSLVersionIdentifier", s_version);
    (void)child_text(scheme, NS_TSL, "SchemeTerritory", s_territory);
    (void)child_text(scheme, NS_TSL, "ListIssueDateTime", s_issued);
    if (scheme->child(NS_TSL, "NextUpdate")) {
        (void)child_text(scheme->child(NS_TSL, "NextUpdate"), NS_TSL, "dateTime", s_nextupdate);
    }
    //  The identifier of the list: where it is published; a scheme may publish several lists of one type
    if (scheme->child(NS_TSL, "DistributionPoints")) {
        (void)child_text(scheme->child(NS_TSL, "DistributionPoints"), NS_TSL, "URI", s_listid);
    }
    if (s_listid.empty()) {
        s_listid = s_territory + " " + s_type;
    }
    if (s_listid.find_first_of("\r\n") != string::npos) {
        SET_ERROR(RET_UAPKI_TRUST_LIST_INVALID);
    }

    //  ETSI TS 119 612, 5.3.17, annex B: a list with a critical extension that is not known is rejected
    if (Qualification::hasCriticalExtension(scheme->child(NS_TSL, "SchemeExtensions"))) {
        SET_ERROR(refused(RET_UAPKI_TRUST_LIST_INVALID, "an unknown critical extension of the scheme"));
    }
    DO(read_services(root, s_listid, s_territory, services, cnt_providers, cnt_services));

    //  The certificates of the services go to the cache; trust comes from the services, not from being added
    if (!services.empty()) {
        VectorBA vba_certs;
        vector<Cert::CerStore::AddedCerItem> added;
        for (const auto& it : services) {
            vba_certs.push_back(it->certificate.pop());
        }
        DO(cer_store->addCerts(Cert::NOT_TRUSTED, Cert::NOT_PERMANENT, vba_certs, added));
        for (size_t i = 0; i < added.size(); i++) {
            //  A certificate the library does not parse (X.509 v1...) cannot be used by it: its service is left out
            if ((added[i].errorCode != RET_OK) || !added[i].cerItem) {
                cnt_skipped++;
                continue;
            }
            cnt_added += added[i].isUnique ? 1 : 0;
            cert_services.push_back(make_pair(added[i].cerItem, services[i]->service));
        }
    }
    //  The name of the file of the list in the directory of the lists: by the identifier of the list
    if (storedFile.empty()) {
        DO(XmlDsig::digest(HASH_ALG_SHA256, s_listid, &sba_idhash));
        const uint8_t* buf = ba_get_buf_const(sba_idhash.get());
        static const char* HEX = "0123456789abcdef";
        for (size_t i = 0; i < 16; i++) {
            s_storename += HEX[buf[i] >> 4];
            s_storename += HEX[buf[i] & 0x0F];
        }
    }
    {
        Cert::AcceptedTrustList accepted;
        accepted.listId = s_listid;
        accepted.type = uri_suffix(s_type, '/');
        accepted.territory = s_territory;
        accepted.schemeName = first_name(scheme->child(NS_TSL, "SchemeName"));
        accepted.schemeOperatorName = first_name(scheme->child(NS_TSL, "SchemeOperatorName"));
        accepted.sequenceNumber = sequence;
        accepted.msIssued = parse_datetime(s_issued);
        accepted.msNextUpdate = parse_datetime(s_nextupdate);
        const ByteArray* ba_certid = cer_signer->getCertId();
        accepted.signerCertId.assign(ba_get_buf_const(ba_certid), ba_get_buf_const(ba_certid) + ba_get_len(ba_certid));
        accepted.countCerts = (uint32_t)cert_services.size();
        accepted.fileName = storedFile;
        //  ETSI TS 119 612, 5.3.1: the version is 6; the lists of version 5 are still published, in Ukraine too
        accepted.isKnownVersion = (s_version == "5") || (s_version == "6");
        DO(cer_store->applyTrustList(accepted, cert_services, baXml, s_storename));
        cnt_trusted = accepted.countTrustedCerts;
        is_stored = !accepted.fileName.empty();
        const vector<string> list_warnings = accepted.warnings();
        warnings.insert(warnings.end(), list_warnings.begin(), list_warnings.end());
    }

    DO_JSON(json_object_set_string(joResult, "listId", s_listid.c_str()));
    DO_JSON(json_object_set_string(joResult, "type", uri_suffix(s_type, '/').c_str()));
    DO_JSON(json_object_set_string(joResult, "territory", s_territory.c_str()));
    DO_JSON(json_object_set_string(joResult, "schemeName", first_name(scheme->child(NS_TSL, "SchemeName")).c_str()));
    DO_JSON(json_object_set_string(joResult, "schemeOperatorName", first_name(scheme->child(NS_TSL, "SchemeOperatorName")).c_str()));
    DO_JSON(json_object_set_number(joResult, "sequenceNumber", (double)sequence));
    if (parse_datetime(s_issued) > 0) {
        DO_JSON(json_object_set_string(joResult, "listIssueDateTime", TimeUtil::mtimeToFtime(parse_datetime(s_issued)).c_str()));
    }
    if (parse_datetime(s_nextupdate) > 0) {
        DO_JSON(json_object_set_string(joResult, "nextUpdate", TimeUtil::mtimeToFtime(parse_datetime(s_nextupdate)).c_str()));
    }
    DO(json_object_set_base64(joResult, "signerCertId", cer_signer->getCertId()));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "countProviders", (uint32_t)cnt_providers));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "countServices", (uint32_t)cnt_services));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "countCerts", (uint32_t)cert_services.size()));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "countAddedCerts", (uint32_t)cnt_added));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "countTrustedCerts", (uint32_t)cnt_trusted));
    DO_JSON(ParsonHelper::jsonObjectSetUint32(joResult, "countSkippedCerts", (uint32_t)cnt_skipped));
    if (storedFile.empty()) {
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "stored", is_stored));
    }
    if (!warnings.empty()) {
        DO_JSON(json_object_set_value(joResult, "warnings", json_value_init_array()));
        for (const auto& it : warnings) {
            DO_JSON(json_array_append_string(json_object_get_array(joResult, "warnings"), it.c_str()));
        }
    }

cleanup:
    delete cer_signer;
    if ((ret != RET_OK) && !tl_detail.empty()) {
        (void)json_object_set_string(joResult, "detail", tl_detail.c_str());
    }
    return ret;
}


int uapki_add_trust_list (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    LibraryConfig* lib_config = context.config();
    Cert::CerStore* cer_store = context.sessionCerStore();
    SmartBA sba_xml;

    if (!lib_config || !cer_store) return RET_UAPKI_GENERAL_ERROR;
    if (!lib_config->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    //  The list: "bytes" (Base64) or "text" (the XML document as a string)
    if (ParsonHelper::jsonObjectHasValue(joParams, "bytes", JSONString)) {
        if (!sba_xml.set(json_object_get_base64(joParams, "bytes"))) return RET_UAPKI_INVALID_PARAMETER;
    }
    else if (ParsonHelper::jsonObjectHasValue(joParams, "text", JSONString)) {
        const char* s_xml = json_object_get_string(joParams, "text");
        if (!sba_xml.set(ba_alloc_from_uint8((const uint8_t*)s_xml, strlen(s_xml)))) return RET_UAPKI_INVALID_PARAMETER;
    }
    else {
        return RET_UAPKI_INVALID_PARAMETER;
    }

    return add_trust_list(cer_store, sba_xml.get(), string(), joResult);
}

//  LIST_TRUST_LISTS: the trusted lists accepted, the last version of every list
int uapki_list_trust_lists (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    (void)joParams;
    int ret = RET_OK;
    LibraryConfig* lib_config = context.config();
    Cert::CerStore* cer_store = context.sessionCerStore();
    JSON_Array* ja_lists = nullptr;
    size_t idx = 0;

    if (!lib_config || !cer_store) return RET_UAPKI_GENERAL_ERROR;
    if (!lib_config->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    const uint64_t ms_now = TimeUtil::mtimeNow();
    DO_JSON(json_object_set_value(joResult, "trustLists", json_value_init_array()));
    ja_lists = json_object_get_array(joResult, "trustLists");
    for (const auto& it : cer_store->getAcceptedTrustLists()) {
        SmartBA sba_certid;
        DO_JSON(json_array_append_value(ja_lists, json_value_init_object()));
        JSON_Object* jo_list = json_array_get_object(ja_lists, idx++);
        DO_JSON(json_object_set_string(jo_list, "listId", it.listId.c_str()));
        DO_JSON(json_object_set_string(jo_list, "type", it.type.c_str()));
        DO_JSON(json_object_set_string(jo_list, "territory", it.territory.c_str()));
        DO_JSON(json_object_set_string(jo_list, "schemeName", it.schemeName.c_str()));
        DO_JSON(json_object_set_string(jo_list, "schemeOperatorName", it.schemeOperatorName.c_str()));
        DO_JSON(json_object_set_number(jo_list, "sequenceNumber", (double)it.sequenceNumber));
        if (it.msIssued > 0) {
            DO_JSON(json_object_set_string(jo_list, "listIssueDateTime", TimeUtil::mtimeToFtime(it.msIssued).c_str()));
        }
        if (it.msNextUpdate > 0) {
            DO_JSON(json_object_set_string(jo_list, "nextUpdate", TimeUtil::mtimeToFtime(it.msNextUpdate).c_str()));
        }
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_list, "nextUpdatePassed", (it.msNextUpdate > 0) && (it.msNextUpdate < ms_now)));
        if (!sba_certid.set(ba_alloc_from_uint8(it.signerCertId.data(), it.signerCertId.size()))) {
            SET_ERROR(RET_UAPKI_GENERAL_ERROR);
        }
        DO(json_object_set_base64(jo_list, "signerCertId", sba_certid.get()));
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_list, "countCerts", it.countCerts));
        DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_list, "countTrustedCerts", it.countTrustedCerts));
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_list, "stored", !it.fileName.empty()));
    }
    DO(uapki_trust_list_updates_to_json(cer_store, joResult, "updates"));

cleanup:
    return ret;
}

//  REMOVE_TRUST_LIST: a list that is not used any more (its address in the settings is changed or removed)
int uapki_remove_trust_list (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    (void)joResult;
    LibraryConfig* lib_config = context.config();
    Cert::CerStore* cer_store = context.sessionCerStore();

    if (!lib_config || !cer_store) return RET_UAPKI_GENERAL_ERROR;
    if (!lib_config->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    const char* s_listid = json_object_get_string(joParams, "listId");
    if (!s_listid) return RET_UAPKI_INVALID_PARAMETER;
    return cer_store->trustListLayer()->removeTrustList(s_listid);
}

//  INIT: the lists kept in the directory of the lists are verified and applied again, as ADD_TRUST_LIST does;
//  a list that is not accepted now (its signer is not trusted any more...) is left out and counted
int uapki_load_trust_lists (Cert::CerStore* cerStore, size_t& countLoaded, size_t& countRefused)
{
    countLoaded = countRefused = 0;
    vector<string> file_names;
    const int ret = cerStore->getStoredTrustLists(file_names);
    if (ret != RET_OK) return ret;

    for (const auto& it : file_names) {
        SmartBA sba_xml;
        ParsonHelper json;
        JSON_Object* jo_result = json.create();
        const bool ok = jo_result && (ba_alloc_from_file(it.c_str(), &sba_xml) == RET_OK)
            && (add_trust_list(cerStore, sba_xml.get(), it, jo_result) == RET_OK);
        (ok ? countLoaded : countRefused)++;
    }
    return RET_OK;
}

//  The addresses of the trusted lists (INIT, trustListCache.trustListUrls) and how each of them was asked last: the
//  field trustListCache.updates of INIT and updates of LIST_TRUST_LISTS; absent without addresses
int uapki_trust_list_updates_to_json (Cert::CerStore* cerStore, JSON_Object* joResult, const char* name)
{
    int ret = RET_OK;
    JSON_Array* ja_updates = nullptr;
    const vector<Cert::TrustListUpdate> updates = cerStore->getTrustListUpdates();
    if (updates.empty()) return RET_OK;

    DO_JSON(json_object_dotset_value(joResult, name, json_value_init_array()));
    ja_updates = json_object_dotget_array(joResult, name);
    for (const auto& it : updates) {
        DO_JSON(json_array_append_value(ja_updates, json_value_init_object()));
        JSON_Object* jo_update = json_array_get_object(ja_updates, json_array_get_count(ja_updates) - 1);
        DO_JSON(json_object_set_string(jo_update, "url", it.url.c_str()));
        if (it.state != Cert::TrustListUpdate::State::NONE) {
            DO_JSON(json_object_set_string(jo_update, "checkTime", TimeUtil::mtimeToFtime(it.msCheckTime).c_str()));
            DO_JSON(json_object_set_string(jo_update, "state", it.stateStr()));
        }
        if (it.state == Cert::TrustListUpdate::State::FAILED) {
            DO_JSON(ParsonHelper::jsonObjectSetInt32(jo_update, "errorCode", it.errorCode));
            DO_JSON(json_object_set_string(jo_update, "error", error_code_to_str(it.errorCode)));
        }
        if (!it.listId.empty()) {
            DO_JSON(json_object_set_string(jo_update, "listId", it.listId.c_str()));
        }
    }

cleanup:
    return ret;
}


//  A server of trusted lists that does not answer is waited for 5 seconds; one that sends a list has the time of a request
static const int NO_ANSWER_TIMEOUT_MS = 5000;

//  The sequence number of an accepted list; false - there is no such list
static bool accepted_number (const vector<Cert::AcceptedTrustList>& lists, const string& listId, uint64_t& number)
{
    for (const auto& it : lists) {
        if (it.listId == listId) {
            number = it.sequenceNumber;
            return true;
        }
    }
    return false;
}

//  The time of the next update of an accepted list is passed
static bool next_update_passed (const vector<Cert::AcceptedTrustList>& lists, const string& listId, const uint64_t msNow)
{
    for (const auto& it : lists) {
        if (it.listId == listId) return (it.msNextUpdate > 0) && (it.msNextUpdate < msNow);
    }
    return false;
}

//  ETag and Last-Modified of an answer come over a channel that is not trusted and go back to the server in the next
//  request: a value that makes the server answer that the list is the same, whatever list it has, would stop the updates.
//  ETag is kept and sent when it is an entity tag (RFC 9110, 8.8.3: [ "W/" ] DQUOTE *etagc DQUOTE; "*" in If-None-Match
//  makes every answer 304: 13.1.2) of up to MAX_ETAG_SIZE octets (5.4: a server refuses a request with a field larger
//  than it wishes to process, a client may drop such a field of an answer)
static const size_t MAX_ETAG_SIZE = 1024;

static string entity_tag (const string& value)
{
    const size_t opening = (value.compare(0, 2, "W/") == 0) ? 2 : 0;
    if ((value.size() < opening + 2) || (value.size() > MAX_ETAG_SIZE) || (value[opening] != '"') || (value.back() != '"')) return string();

    for (size_t i = opening + 1; i + 1 < value.size(); i++) {
        const uint8_t c = (uint8_t)value[i];
        if ((c < 0x21) || (c == '"') || (c == 0x7F)) return string();
    }
    return value;
}

//  Last-Modified is kept and sent when it is a date of the form a sender generates (RFC 9110, 5.6.7, IMF-fixdate:
//  "Sun, 06 Nov 1994 08:49:37 GMT") not later than the current time: an origin server sends no later one (8.8.2.1), and
//  a later one in If-Modified-Since makes every answer 304 (13.1.3)
static string past_http_date (const string& value)
{
    static const string DAYS = "MonTueWedThuFriSatSun", MONTHS = "JanFebMarAprMayJunJulAugSepOctNovDec";
    if (
        (value.size() != 29) || (value.compare(3, 2, ", ") != 0) || (value[7] != ' ') || (value[11] != ' ') ||
        (value[16] != ' ') || (value.compare(25, 4, " GMT") != 0)
    ) return string();

    const size_t day_name = DAYS.find(value.substr(0, 3)), month = MONTHS.find(value.substr(8, 3));
    if ((day_name == string::npos) || (day_name % 3 != 0) || (month == string::npos) || (month % 3 != 0)) return string();

    //  YYYY-MM-DD hh:mm:ss; a time that does not exist is not converted
    const string s_month = to_string(month / 3 + 1);
    const string s_time = value.substr(12, 4) + "-" + string(2 - s_month.size(), '0') + s_month + "-" + value.substr(5, 2) + " " + value.substr(17, 8);
    uint64_t ms_time = 0;
    return ((TimeUtil::ftimeToMtime(s_time, ms_time) == RET_OK) && (ms_time <= TimeUtil::mtimeNow())) ? value : string();
}

//  One address is asked: a GET with the validators of the answer the list in effect came with (RFC 9110, 13.1.2, 13.1.3).
//  The list of the answer is accepted by add_trust_list(), as ADD_TRUST_LIST does: the channel is not trusted, the
//  signature and the sequence number are; a list that is refused replaces nothing
static void ask_address (Cert::CerStore* cerStore, const HttpHelper::Params& httpParams, Cert::TrustListUpdate& update)
{
    const vector<Cert::AcceptedTrustList> lists = cerStore->getAcceptedTrustLists();
    HttpHelper::Validators validators;
    SmartBA sba_list;
    uint64_t number_before = 0, number = 0;
    bool is_notmodified = false;

    //  Without the list (REMOVE_TRUST_LIST, its file is not in the directory) the validators are of nothing. A list whose
    //  next update time is passed is downloaded anyway (ETSI TS 119 612, 6.1): the request has no validators
    update.msCheckTime = TimeUtil::mtimeNow();
    if (accepted_number(lists, update.listId, number_before) && !next_update_passed(lists, update.listId, update.msCheckTime)) {
        validators.etag = entity_tag(update.etag);
        validators.lastModified = past_http_date(update.lastModified);
    }
    update.errorCode = HttpHelper::getIfModified(
        httpParams, update.url, Xml::Document::MAX_SIZE_DEFAULT, NO_ANSWER_TIMEOUT_MS, validators, is_notmodified, &sba_list
    );
    if ((update.errorCode == RET_OK) && !is_notmodified) {
        ParsonHelper json;
        JSON_Object* jo_result = json.create();
        update.errorCode = jo_result ? add_trust_list(cerStore, sba_list.get(), string(), jo_result) : RET_UAPKI_GENERAL_ERROR;
        if (update.errorCode == RET_OK) {
            update.listId = json_object_get_string(jo_result, "listId");
            update.etag = entity_tag(validators.etag);
            update.lastModified = past_http_date(validators.lastModified);
            //  A list with the sequence number accepted before is the same list
            is_notmodified = accepted_number(lists, update.listId, number_before)
                && accepted_number(cerStore->getAcceptedTrustLists(), update.listId, number) && (number == number_before);
        }
    }
    update.state = (update.errorCode != RET_OK) ? Cert::TrustListUpdate::State::FAILED
        : (is_notmodified ? Cert::TrustListUpdate::State::NOT_MODIFIED : Cert::TrustListUpdate::State::UPDATED);
}

void UapkiNS::updateTrustLists (Cert::CerStore& cerStore, const HttpHelper::Params& httpParams)
{
    if (httpParams.offline) return;

    vector<Cert::CerStore*> layers;
    cerStore.getDueTrustListLayers(TimeUtil::mtimeNow(), layers);
    for (const auto& it : layers) {
        //  One thread asks the servers; the others do not wait for it and go on with the lists that are there
        unique_lock<mutex> lock(it->trustListUpdating(), try_to_lock);
        if (!lock.owns_lock()) continue;

        for (auto& it_update : it->getTrustListUpdates()) {
            if (!it_update.isDue(TimeUtil::mtimeNow())) continue;
            ask_address(it, httpParams, it_update);
            it->setTrustListUpdate(it_update);
        }
    }
}
