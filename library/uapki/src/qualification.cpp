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

#define FILE_MARKER "uapki/qualification.cpp"

#include "qualification.h"
#include "ba-utils.h"
#include "cert-path-constraints.h"
#include "extension-helper.h"
#include "extension-helper-json.h"
#include "macros-internal.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include <algorithm>
#include <cstring>


using namespace std;


namespace UapkiNS {

namespace Qualification {


static const char* NS_TSL   = "http://uri.etsi.org/02231/v2#";
static const char* NS_TSLX  = "http://uri.etsi.org/02231/v2/additionaltypes#";
static const char* NS_SIE   = "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#";
static const char* NS_XADES = "http://uri.etsi.org/01903/v1.3.2#";

//  ETSI EN 319 412-5: id-etsi-qcs-QcCompliance, id-etsi-qcs-QcSSCD, id-etsi-qcs-QcType, id-etsi-qcs-QcCClegislation
static const char* OID_QCS_COMPLIANCE       = "0.4.0.1862.1.1";
static const char* OID_QCS_QSCD             = "0.4.0.1862.1.4";
static const char* OID_QCS_TYPE             = "0.4.0.1862.1.6";
static const char* OID_QCS_CCLEGISLATION    = "0.4.0.1862.1.7";
//  id-etsi-qct-esign, -eseal, -web: this and the last arc 1, 2, 3
static const uint8_t DER_OID_QCT[8]         = { 0x06, 0x07, 0x04, 0x00, 0x8E, 0x46, 0x01, 0x06 };
//  The policies of the qualified certificates of Directive 1999/93/EC (ETSI TS 119 615, PRO-4.4.4-33 i))
static const char* OID_CP_QCP_PLUS          = "0.4.0.1456.1.1";
static const char* OID_CP_QCP               = "0.4.0.1456.1.2";
//  The certificate policy of the certificates issued in Ukraine as qualified ("посилений") before the statements
//  of ETSI EN 319 412-5 were used
static const char* OID_UA_CP_QUALIFIED      = "1.2.804.2.1.1.1.2.2";
//  The key purpose of the certificates of electronic seals issued in Ukraine
static const char* OID_UA_KP_DIGITAL_STAMP  = "1.2.804.2.1.1.1.3.9";

//  2016-06-30T22:00:00Z: Regulation (EU) No 910/2014 applies (ETSI TS 119 615, PRO-4.4.4-07)
static const uint64_t MS_REGULATION         = 1467324000000ULL;


string territoryOfCountry (
        const string& country
)
{
    string rv = country;
    std::transform(rv.begin(), rv.end(), rv.begin(), [](const char ch) { return ((ch >= 'a') && (ch <= 'z')) ? (char)(ch - 'a' + 'A') : ch; });
    return (rv == "GB") ? "UK" : ((rv == "GR") ? "EL" : rv);
}


int CertClaims::parse (
        const Cert::CerItem* cerItem
)
{
    int ret = RET_OK;
    const Certificate_t* cert = cerItem ? cerItem->getCert() : nullptr;
    const Extensions_t* extns = cert ? cert->tbsCertificate.extensions : nullptr;
    *this = CertClaims();
    if (!extns) return RET_OK;

    if (ExtensionHelper::getExtendedKeyUsage(extns, keyPurposes) != RET_OK) {
        keyPurposes.clear();
    }
    for (int i = 0; i < extns->list.count; i++) {
        const Extension_t* extn = extns->list.array[i];
        string s_extnid;
        DO(Util::oidFromAsn1(&extn->extnID, s_extnid));
        const bool is_policies = oid_is_equal(s_extnid.c_str(), OID_X509v3_CertificatePolicies);
        if (!is_policies && !oid_is_equal(s_extnid.c_str(), OID_PKIX_QcStatements)) continue;

        SmartBA sba_value;
        ParsonHelper json;
        DO(asn_OCTSTRING2ba(&extn->extnValue, &sba_value));
        if (!json.create()) {
            SET_ERROR(RET_UAPKI_GENERAL_ERROR);
        }
        if (is_policies) {
            if (ExtensionHelper::DecodeToJsonObject::certificatePolicies(sba_value.get(), json.rootObject()) == RET_OK) {
                const JSON_Array* ja_policies = json_object_get_array(json.rootObject(), "certificatePolicies");
                for (size_t j = 0; j < json_array_get_count(ja_policies); j++) {
                    const char* s_id = json_object_get_string(json_array_get_object(ja_policies, j), "policyIdentifier");
                    if (s_id) policies.insert(s_id);
                }
            }
            continue;
        }
        //  The statements that are not decoded are not claimed
        if (ExtensionHelper::DecodeToJsonObject::qcStatements(sba_value.get(), json.rootObject()) == RET_OK) {
            const JSON_Array* ja_statements = json_object_get_array(json.rootObject(), "qcStatements");
            for (size_t j = 0; j < json_array_get_count(ja_statements); j++) {
                const JSON_Object* jo_statement = json_array_get_object(ja_statements, j);
                const char* s_id = json_object_get_string(jo_statement, "statementId");
                if (!s_id) continue;
                statements.push_back(s_id);

                const char* s_info = json_object_get_string(jo_statement, "statementInfo");
                if (oid_is_equal(s_id, OID_QCS_TYPE) && s_info) {
                    SmartBA sba_info;
                    (void)sba_info.set(ba_alloc_from_base64(s_info));
                    const uint8_t* buf = ba_get_buf_const(sba_info.get());
                    const size_t len = ba_get_len(sba_info.get());
                    for (size_t pos = 0; buf && (pos + sizeof(DER_OID_QCT) < len); pos++) {
                        if (memcmp(buf + pos, DER_OID_QCT, sizeof(DER_OID_QCT)) == 0) {
                            types.insert(buf[pos + sizeof(DER_OID_QCT)]);
                        }
                    }
                }
                //  SEQUENCE OF PrintableString (SIZE (2))
                if (oid_is_equal(s_id, OID_QCS_CCLEGISLATION)) {
                    hasLegislation = true;
                    SmartBA sba_info;
                    (void)sba_info.set(s_info ? ba_alloc_from_base64(s_info) : nullptr);
                    const uint8_t* buf = ba_get_buf_const(sba_info.get());
                    const size_t len = ba_get_len(sba_info.get());
                    for (size_t pos = 0; buf && (pos + 3 < len); pos++) {
                        if ((buf[pos] == 0x13) && (buf[pos + 1] == 2)) {
                            legislations.insert(territoryOfCountry(string((const char*)buf + pos + 2, 2)));
                        }
                    }
                }
            }
        }
    }

    isCompliant = (std::find(statements.begin(), statements.end(), OID_QCS_COMPLIANCE) != statements.end());
    hasQscd = (std::find(statements.begin(), statements.end(), OID_QCS_QSCD) != statements.end());
    isOldUkrainian = (policies.count(OID_UA_CP_QUALIFIED) > 0);
    if (types.empty() && (std::find(keyPurposes.begin(), keyPurposes.end(), OID_UA_KP_DIGITAL_STAMP) != keyPurposes.end())) {
        types.insert(2);
    }
    isSeal = (types.count(2) > 0);

cleanup:
    return ret;
}


//  ---- the Qualifications extension of a service: ETSI TS 119 612, 5.5.9.2 ----

static string trimmed (
        const string& text
)
{
    const char* WS = " \t\r\n";
    const size_t first = text.find_first_not_of(WS);
    return (first == string::npos) ? string() : text.substr(first, text.find_last_not_of(WS) - first + 1);
}

static string last_segment (
        const string& uri
)
{
    return uri.substr(uri.rfind('/') + 1);
}

static bool is_critical (
        const Xml::Node* extension
)
{
    const string* critical = extension->attribute("Critical");
    return critical && ((trimmed(*critical) == "true") || (trimmed(*critical) == "1"));
}

//  A list of xades:ObjectIdentifierType elements: "1.2.3" or, with Qualifier="OIDAsURN", "urn:oid:1.2.3"
static bool parse_oids (
        const Xml::Node* parent,
        const char* nsUri,
        const char* name,
        vector<string>& oids
)
{
    static const string URN_OID = "urn:oid:";
    for (const auto& it : parent->children) {
        if (!it->isElement()) continue;
        const Xml::Node* identifier = it->isNamed(nsUri, name) ? it->child(NS_XADES, "Identifier") : nullptr;
        string text;
        if (!identifier || !identifier->textContent(text)) return false;
        text = trimmed(text);
        if (text.compare(0, URN_OID.size(), URN_OID) == 0) {
            text.erase(0, URN_OID.size());
        }
        if (!oid_is_valid(text.c_str())) return false;
        oids.push_back(text);
    }
    return !oids.empty();
}

static bool parse_key_usage (
        const Xml::Node* parent,
        vector<pair<uint32_t, bool>>& bits
)
{
    static const char* NAMES[9] = {
        "digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement", "keyCertSign", "crlSign",
        "encipherOnly", "decipherOnly"
    };
    for (const auto& it : parent->children) {
        if (!it->isElement()) continue;
        const string* name = it->isNamed(NS_SIE, "KeyUsageBit") ? it->attribute("name") : nullptr;
        const auto pos = name ? std::find(NAMES, NAMES + 9, *name) : NAMES + 9;
        string text;
        if ((pos == NAMES + 9) || !it->textContent(text)) return false;
        text = trimmed(text);
        const bool value = (text == "true") || (text == "1");
        if (!value && (text != "false") && (text != "0")) return false;
        bits.push_back(make_pair((uint32_t)(pos - NAMES), value));
    }
    return !bits.empty();
}

//  false - a criterion that is not known
static bool parse_criteria (
        const Xml::Node* list,
        Cert::CertCriteria& criteria,
        const size_t depth
)
{
    using Match = Cert::CertCriteria::Match;
    const string* match = list->attribute("assert");
    if (!match || (depth > 8)) return false;
    if (*match == "all") criteria.match = Match::ALL;
    else if (*match == "atLeastOne") criteria.match = Match::AT_LEAST_ONE;
    else if (*match == "none") criteria.match = Match::NONE;
    else return false;

    bool any = false;
    for (const auto& it : list->children) {
        if (!it->isElement() || it->isNamed(NS_SIE, "Description")) continue;
        vector<string> oids;
        if (it->isNamed(NS_SIE, "KeyUsage")) {
            vector<pair<uint32_t, bool>> bits;
            if (!parse_key_usage(it.get(), bits)) return false;
            criteria.keyUsages.push_back(bits);
        }
        else if (it->isNamed(NS_SIE, "PolicySet")) {
            if (!parse_oids(it.get(), NS_SIE, "PolicyIdentifier", oids)) return false;
            criteria.policySets.push_back(oids);
        }
        else if (it->isNamed(NS_SIE, "CriteriaList")) {
            const shared_ptr<Cert::CertCriteria> nested = make_shared<Cert::CertCriteria>();
            if (!parse_criteria(it.get(), *nested, depth + 1)) return false;
            criteria.nested.push_back(nested);
        }
        else if (it->isNamed(NS_SIE, "otherCriteriaList")) {
            for (const auto& it_other : it->children) {
                if (!it_other->isElement()) continue;
                oids.clear();
                if (it_other->isNamed(NS_TSLX, "ExtendedKeyUsage")) {
                    if (!parse_oids(it_other.get(), NS_TSLX, "KeyPurposeId", oids)) return false;
                    criteria.keyPurposes.push_back(oids);
                }
                else if (it_other->isNamed(NS_TSLX, "CertSubjectDNAttribute")) {
                    if (!parse_oids(it_other.get(), NS_TSLX, "AttributeOID", oids)) return false;
                    criteria.subjectAttributes.push_back(oids);
                }
                else return false;
            }
        }
        else return false;
        any = true;
    }
    return any;
}

//  false - the extension has something that is not known; the elements that are known are added
static bool parse_qualifications (
        const Xml::Node* qualifications,
        vector<Cert::QualificationElement>& elements
)
{
    static const set<string> KNOWN = {
        "QCWithSSCD", "QCNoSSCD", "QCSSCDStatusAsInCert", "QCWithQSCD", "QCNoQSCD", "QCQSCDStatusAsInCert", "QCQSCDManagedOnBehalf",
        "QCForLegalPerson", "QCForESig", "QCForESeal", "QCForWSA", "NotQualified", "QCStatement"
    };
    bool all_known = true;
    for (const auto& it : qualifications->childElements(NS_SIE, "QualificationElement")) {
        const Xml::Node* qualifiers = it->child(NS_SIE, "Qualifiers");
        const Xml::Node* criteria = it->child(NS_SIE, "CriteriaList");
        Cert::QualificationElement element;
        if (!qualifiers || !criteria || !parse_criteria(criteria, element.criteria, 0)) {
            all_known = false;
            continue;
        }
        for (const auto& it_qualifier : qualifiers->childElements(NS_SIE, "Qualifier")) {
            const string* uri = it_qualifier->attribute("uri");
            const string name = uri ? last_segment(trimmed(*uri)) : string();
            if (KNOWN.count(name) > 0) element.qualifiers.push_back(name);
            else all_known = false;
        }
        elements.push_back(element);
    }
    return all_known;
}

bool parseServiceExtensions (
        const Xml::Node* extensions,
        Cert::TrustService::Period& period
)
{
    if (!extensions) return true;
    for (const auto& it : extensions->childElements(NS_TSL, "Extension")) {
        const bool critical = is_critical(it);
        bool is_known = false;
        for (const auto& it_value : it->children) {
            if (!it_value->isElement()) continue;
            is_known = true;
            if (it_value->isNamed(NS_TSL, "AdditionalServiceInformation")) {
                const Xml::Node* uri = it_value->child(NS_TSL, "URI");
                string text;
                if (!uri || !uri->textContent(text)) continue;
                const string name = last_segment(trimmed(text));
                period.forESignatures |= (name == "ForeSignatures");
                period.forESeals |= (name == "ForeSeals");
            }
            else if (it_value->isNamed(NS_SIE, "Qualifications")) {
                if (!parse_qualifications(it_value.get(), period.qualifications) && critical) {
                    period.notUnderstood = true;
                }
            }
            else if (it_value->isNamed(NS_TSL, "ExpiredCertsRevocationInfo")) {
                string text;
                if (!it_value->textContent(text) || (TimeUtil::xsdToMtime(trimmed(text), period.msExpiredCertsSince) != RET_OK)) {
                    period.msExpiredCertsSince = 0;
                }
            }
            else if (!it_value->isNamed(NS_TSLX, "TakenOverBy")) {
                is_known = false;
                break;
            }
        }
        if (critical && !is_known) return false;
    }
    return true;
}

bool hasCriticalExtension (
        const Xml::Node* extensions
)
{
    if (!extensions) return false;
    const vector<const Xml::Node*> items = extensions->childElements(NS_TSL, "Extension");
    return std::any_of(items.begin(), items.end(), is_critical);
}


//  ---- the qualification of a certificate: ETSI TS 119 615, 4.4, 4.5 ----

static vector<string> subject_attributes (
        const Cert::CerItem& cerItem
)
{
    vector<string> rv_oids;
    const Name_t& name = cerItem.getCert()->tbsCertificate.subject;
    if (name.present != Name_PR_rdnSequence) return rv_oids;
    for (int i = 0; i < name.choice.rdnSequence.list.count; i++) {
        const RelativeDistinguishedName_t* rdn = name.choice.rdnSequence.list.array[i];
        for (int j = 0; j < rdn->list.count; j++) {
            string oid;
            if (Util::oidFromAsn1((OBJECT_IDENTIFIER_t*)&rdn->list.array[j]->type, oid) == RET_OK) {
                rv_oids.push_back(oid);
            }
        }
    }
    return rv_oids;
}

static bool meets_criteria (
        const Cert::CerItem& cerItem,
        const CertClaims& claims,
        const Cert::CertCriteria& criteria
)
{
    vector<bool> met;
    for (const auto& it : criteria.keyUsages) {
        met.push_back((cerItem.getKeyUsage() != 0) && std::all_of(it.begin(), it.end(), [&cerItem](const pair<uint32_t, bool>& bit) {
            return (cerItem.keyUsageByBit(bit.first) == bit.second);
        }));
    }
    for (const auto& it : criteria.policySets) {
        met.push_back(std::all_of(it.begin(), it.end(), [&claims](const string& oid) { return (claims.policies.count(oid) > 0); }));
    }
    for (const auto& it : criteria.keyPurposes) {
        met.push_back(std::all_of(it.begin(), it.end(), [&claims](const string& oid) {
            return (std::find(claims.keyPurposes.begin(), claims.keyPurposes.end(), oid) != claims.keyPurposes.end());
        }));
    }
    if (!criteria.subjectAttributes.empty()) {
        const vector<string> attributes = subject_attributes(cerItem);
        for (const auto& it : criteria.subjectAttributes) {
            met.push_back(std::all_of(it.begin(), it.end(), [&attributes](const string& oid) {
                return (std::find(attributes.begin(), attributes.end(), oid) != attributes.end());
            }));
        }
    }
    for (const auto& it : criteria.nested) {
        met.push_back(meets_criteria(cerItem, claims, *it));
    }

    const size_t count = std::count(met.begin(), met.end(), true);
    switch (criteria.match) {
    case Cert::CertCriteria::Match::ALL:            return (count == met.size());
    case Cert::CertCriteria::Match::AT_LEAST_ONE:   return (count > 0);
    default:                                        return (count == 0);
    }
}


enum class Answer { NO, YES, INDETERMINATE };

//  What one kind of certificates (for signatures or for seals) has in the list at a time
struct ListedKind {
    const Cert::TrustService*
                service;
    bool        withdrawn;
    bool        notUnderstood;
    set<string> qualifiers;

    ListedKind (void) : service(nullptr), withdrawn(false), notUnderstood(false) {}

    bool has (const char* qualifier) const {
        return (qualifiers.count(qualifier) > 0);
    }
};

//  Table 5: a certificate or a time before the Regulation
static Answer answer_before_regulation (
        const ListedKind& listed,
        const CertClaims& claims
)
{
    if (listed.has("QCForWSA") || listed.has(claims.isSeal ? "QCForESig" : "QCForESeal") || (listed.has("NotQualified") && listed.has("QCStatement"))) {
        return Answer::INDETERMINATE;
    }
    if (listed.has("NotQualified")) return Answer::NO;
    return (
        listed.has("QCStatement") || claims.isCompliant || claims.isOldUkrainian ||
        (claims.policies.count(OID_CP_QCP) > 0) || (claims.policies.count(OID_CP_QCP_PLUS) > 0)
    ) ? Answer::YES : Answer::NO;
}

//  Tables 1 (signatures) and 2 (seals): the qualifiers of the list and the statements of the certificate
static Answer answer_by_tables (
        const ListedKind& listed,
        const CertClaims& claims,
        const bool forSeals
)
{
    const bool by_list = listed.has("QCStatement");
    if (
        listed.has("QCForWSA") || listed.has(forSeals ? "QCForESig" : "QCForESeal") ||
        (!forSeals && listed.has("QCForLegalPerson")) || (listed.has("NotQualified") && by_list)
    ) return Answer::INDETERMINATE;
    if (listed.has("NotQualified")) return Answer::NO;

    const bool by_cert = claims.isCompliant || claims.isOldUkrainian;
    if (!by_cert && !by_list) return Answer::NO;
    if (listed.has(forSeals ? "QCForESeal" : "QCForESig")) return Answer::YES;

    //  Qualified; for what - by QcType. A certificate without it is for signatures if it is qualified itself
    if (claims.types.empty()) {
        return !by_cert ? Answer::INDETERMINATE : (forSeals ? Answer::NO : Answer::YES);
    }
    if (claims.types.count(forSeals ? 2 : 1) == 0) return Answer::NO;
    return (claims.types.size() == 1) ? Answer::YES : Answer::INDETERMINATE;
}

//  4.5.4, tables 6 and 7
static bool on_qscd (
        const ListedKind& listed,
        const CertClaims& claims,
        const uint64_t msTime
)
{
    bool yes, no, as_in_cert, by_cert = claims.hasQscd;
    if (msTime < MS_REGULATION) {
        yes = listed.has("QCWithSSCD");
        no = listed.has("QCNoSSCD");
        as_in_cert = listed.has("QCSSCDStatusAsInCert");
        by_cert |= (claims.policies.count(OID_CP_QCP_PLUS) > 0);
    }
    else {
        yes = listed.has("QCWithQSCD") || listed.has("QCQSCDManagedOnBehalf");
        no = listed.has("QCNoQSCD");
        as_in_cert = listed.has("QCQSCDStatusAsInCert");
        if ((listed.has("QCWithSSCD") && !listed.has("QCWithQSCD")) || (listed.has("QCNoSSCD") && !no)) return false;
    }
    //  The qualifiers contradict each other: it is not determined
    if (((int)yes + (int)no + (int)as_in_cert) > 1) return false;
    return yes || (!no && by_cert);
}

struct ListedAtTime {
    ListedKind  kinds[2];           //  signatures, seals
    Answer      answers[2];
    const char* reasons[2];         //  why the answer is not YES
};

static bool is_ca_of_qualified (
        const Cert::TrustService& service
)
{
    return (service.type.find("CA/QC") != string::npos);
}

//  An attribute of a name: "C", "O"; empty - there is none
static string attribute_of (
        const Name_t& name,
        const char* attribute
)
{
    ParsonHelper json;
    if (!json.create() || (nameToJson(json.rootObject(), name) != RET_OK)) return string();
    const char* value = json_object_get_string(json.rootObject(), attribute);
    return value ? string(value) : string();
}

//  RFC 5280, 7.1; a certificate without organizationName is not compared (PRO-4.4.4-06)
static bool is_organization_of (
        const string& organization,
        const Cert::TrustService& service
)
{
    return organization.empty() || std::any_of(service.tspNames.begin(), service.tspNames.end(), [&organization](const string& it) {
        return CertValidator::sameText(it, organization);
    });
}

//  PRO-4.4.4-01: the list of the country of the issuer
static bool is_of_country (
        const string& country,
        const Cert::TrustService& service
)
{
    return country.empty() || service.territory.empty() || (territoryOfCountry(country) == territoryOfCountry(service.territory));
}

//  ETSI EN 319 412-5, 4.2.1, table 1A: the certificate is qualified by the law of the countries it names, the list is of one of them
static bool is_of_legislation (
        const CertClaims& claims,
        const Cert::TrustService& service
)
{
    return !claims.hasLegislation || service.territory.empty() || (claims.legislations.count(territoryOfCountry(service.territory)) > 0);
}

typedef vector<shared_ptr<const Cert::TrustServices>> ListedServices;

static void listed_at_time (
        const Cert::CerItem& cerSigner,
        const ListedServices& listedServices,
        const CertClaims& claims,
        const uint64_t msTime,
        ListedAtTime& result
)
{
    const Name_t& issuer = cerSigner.getCert()->tbsCertificate.issuer;
    const string issuer_country = attribute_of(issuer, "C"), issuer_organization = attribute_of(issuer, "O");
    const bool before_regulation = (msTime < MS_REGULATION) || (cerSigner.getNotBefore() < MS_REGULATION);
    vector<const Cert::TrustService*> services;
    bool is_provider = false, is_conflict = false, is_other_country = false, is_other_legislation = false;

    for (const auto& it_services : listedServices) {
        for (const auto& it : *it_services) {
            const Cert::TrustService::Period* period = is_ca_of_qualified(it) ? it.periodAt(msTime) : nullptr;
            if (!period) continue;
            if (!is_of_country(issuer_country, it)) {
                is_other_country = true;
                continue;
            }
            if (!is_of_legislation(claims, it)) {
                is_other_legislation = true;
                continue;
            }
            //  The issuer is the provider the list names, and the list names only one provider (PRO-4.4.4-06, PRO-4.3.4-11)
            is_provider |= is_organization_of(issuer_organization, it);
            is_conflict |= std::any_of(services.begin(), services.end(), [&it](const Cert::TrustService* other) {
                return (other->listId == it.listId) && !other->sameProvider(it);
            });
            services.push_back(&it);

            const bool is_active = Cert::TrustService::isActiveStatus(period->status);
            for (size_t kind = 0; kind < 2; kind++) {
                //  "For signatures", "for seals": of the services since the Regulation (PRO-4.4.4-10, -18)
                if ((msTime >= MS_REGULATION) && !((kind == 0) ? period->forESignatures : period->forESeals)) continue;
                ListedKind& listed = result.kinds[kind];
                listed.withdrawn |= !is_active;
                //  Since the Regulation a service is granted or withdrawn, nothing else (PRO-4.4.4-10A, -18A)
                listed.notUnderstood |= period->notUnderstood || (is_active && !before_regulation && (period->status != "granted"));
                if (is_active && !listed.service) {
                    listed.service = &it;
                }
                for (const auto& it_element : period->qualifications) {
                    if (meets_criteria(cerSigner, claims, it_element.criteria)) {
                        listed.qualifiers.insert(it_element.qualifiers.begin(), it_element.qualifiers.end());
                    }
                }
            }
        }
    }

    for (size_t kind = 0; kind < 2; kind++) {
        const ListedKind& listed = result.kinds[kind];
        const auto set_answer = [&result, kind](const Answer answer, const char* reason) {
            result.answers[kind] = answer;
            result.reasons[kind] = reason;
        };
        if (listed.withdrawn) set_answer(Answer::NO, "SERVICE_WITHDRAWN");
        else if (!listed.service && is_other_legislation) set_answer(Answer::NO, "LEGISLATION_OF_ANOTHER_COUNTRY");
        else if (!listed.service) set_answer(Answer::NO, is_other_country ? "LIST_OF_ANOTHER_COUNTRY" : "NO_QUALIFIED_SERVICE");
        else if (listed.notUnderstood) set_answer(Answer::INDETERMINATE, "SERVICE_NOT_UNDERSTOOD");
        else if (!is_provider) set_answer(Answer::INDETERMINATE, "ANOTHER_PROVIDER");
        else if (is_conflict) set_answer(Answer::INDETERMINATE, "SEVERAL_PROVIDERS");
        else {
            const Answer answer = !before_regulation ? answer_by_tables(listed, claims, (kind == 1))
                : ((claims.isSeal == (kind == 1)) ? answer_before_regulation(listed, claims) : Answer::NO);
            set_answer(answer, (answer == Answer::YES) ? nullptr
                : ((answer == Answer::NO) ? "CERTIFICATE_NOT_QUALIFIED" : "QUALIFICATION_NOT_DETERMINED"));
        }
    }
}

//  PRO-4.3.4-03 ii), NOTE 1: a path of any length leads to the key of a service, so a service is looked for up to the root, also above
//  the trust anchor the validation stopped at. Only the signatures of the certificates above it are verified: they decide the
//  quality, not the status of the signature
static vector<const Cert::CerItem*> path_to_root (
        Cert::CerStore& cerStore,
        const vector<const Cert::CerItem*>& path
)
{
    vector<const Cert::CerItem*> rv_path = path;
    Cert::CerItem* cer_issuer = nullptr;
    bool is_selfsigned = false;
    while (
        (cerStore.getIssuerCert(const_cast<Cert::CerItem*>(rv_path.back()), &cer_issuer, is_selfsigned) == RET_OK) && !is_selfsigned &&
        (std::find(rv_path.begin(), rv_path.end(), cer_issuer) == rv_path.end()) &&
        cer_issuer->getCertExtKeyUsage().isCa() && cerStore.isSignedBy(*rv_path.back(), *cer_issuer)
    ) {
        rv_path.push_back(cer_issuer);
    }
    return rv_path;
}

//  A service is a key with a name, not one certificate (PRO-4.3.4-03): a CA certificate issued again for the same key has the
//  services of the listed one. The services are held here: another thread may change the lists at any time
static ListedServices listed_services (
        Cert::CerStore& cerStore,
        const vector<const Cert::CerItem*>::const_iterator first,
        const vector<const Cert::CerItem*>::const_iterator last
)
{
    ListedServices rv_services;
    for (auto it_path = first; it_path != last; it_path++) {
        vector<Cert::CerItem*> cer_items;
        cerStore.getCertsBySubject((*it_path)->getSubject(), cer_items);
        for (const auto& it : cer_items) {
            const shared_ptr<const Cert::TrustServices> services = it->getTrustServices();
            if (services && (ba_cmp(it->getSpki(), (*it_path)->getSpki()) == 0)) {
                rv_services.push_back(services);
            }
        }
    }
    return rv_services;
}

TsaQualification ofTsa (
        Cert::CerStore& cerStore,
        const vector<const Cert::CerItem*>& pathToAnchor,
        const uint64_t msTime
)
{
    if (cerStore.getAcceptedTrustLists().empty()) return TsaQualification::NOT_LISTED;

    const vector<const Cert::CerItem*> path = path_to_root(cerStore, pathToAnchor);
    const Name_t& subject = path.front()->getCert()->tbsCertificate.subject;
    const string country = attribute_of(subject, "C"), organization = attribute_of(subject, "O");
    bool is_listed = false;
    set<string> granted_lists, other_lists;
    for (const auto& it_services : listed_services(cerStore, path.begin(), path.end())) {
        for (const auto& it : *it_services) {
            is_listed |= (it.type.find("TSA/") != string::npos);
            const Cert::TrustService::Period* period =
                (it.type.find("TSA/QTST") != string::npos) && is_of_country(country, it) ? it.periodAt(msTime) : nullptr;
            if (!period) continue;
            const bool is_granted = (period->status == "granted") && !period->notUnderstood && is_organization_of(organization, it);
            (is_granted ? granted_lists : other_lists).insert(it.listId);
        }
    }
    if (!is_listed) return TsaQualification::NOT_LISTED;
    //  All the services of the path a list names are granted ones of the provider (PRO-4.6.4-06, -08)
    const bool is_qualified = (msTime >= MS_REGULATION) && std::any_of(granted_lists.begin(), granted_lists.end(), [&other_lists](const string& listId) {
        return (other_lists.count(listId) == 0);
    });
    return is_qualified ? TsaQualification::QTSA : TsaQualification::TSA;
}

void byTrustedLists (
        Cert::CerStore& cerStore,
        const vector<const Cert::CerItem*>& pathToAnchor,
        const CertClaims& claims,
        const uint64_t msTime,
        ListedQualification& result
)
{
    result = ListedQualification();
    const vector<const Cert::CerItem*> path = path_to_root(cerStore, pathToAnchor);
    const ListedServices listed_cas = listed_services(cerStore, path.begin() + 1, path.end());
    for (const auto& it_services : listed_cas) {
        for (const auto& it : *it_services) {
            if (it.isCa()) result.listIds.insert(it.listId);
        }
    }
    result.isListed = !result.listIds.empty();
    if (!result.isListed) return;

    ListedAtTime signed_at, issued_at;
    listed_at_time(*path.front(), listed_cas, claims, msTime, signed_at);
    listed_at_time(*path.front(), listed_cas, claims, path.front()->getNotBefore(), issued_at);

    //  The same answers when the certificate was issued and at the time (PRO-4.4.4-34 - -36)
    const bool is_same = (signed_at.answers[0] == issued_at.answers[0]) && (signed_at.answers[1] == issued_at.answers[1]);
    const bool for_signatures = (signed_at.answers[0] == Answer::YES), for_seals = (signed_at.answers[1] == Answer::YES);
    result.isConfirmed = is_same && (for_signatures != for_seals);
    result.isSeal = result.isConfirmed ? for_seals : claims.isSeal;

    const size_t kind = result.isSeal ? 1 : 0;
    const ListedKind& listed = signed_at.kinds[kind];
    result.onQscd = result.isConfirmed && on_qscd(listed, claims, msTime);
    result.qualifiers = listed.qualifiers;
    const Cert::TrustService* service = listed.service ? listed.service : issued_at.kinds[kind].service;
    if (service) {
        result.hasService = true;
        result.service = *service;
    }
    if (!result.isConfirmed) {
        const bool at_signing = signed_at.reasons[kind] || !issued_at.reasons[kind];
        const char* reason = at_signing ? signed_at.reasons[kind] : issued_at.reasons[kind];
        result.reason = reason ? reason : "QUALIFICATION_NOT_DETERMINED";
        result.msReasonTime = at_signing ? msTime : path.front()->getNotBefore();
    }
}


}   //  end namespace Qualification

}   //  end namespace UapkiNS
