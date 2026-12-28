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

#define FILE_MARKER "uapki/cert-path-constraints.cpp"

#include "cert-path-constraints.h"
#include "ba-utils.h"
#include "der-helper.h"
#include "oids.h"
#include "uapkif.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include <algorithm>
#include <map>
#include <set>
#include <string>


using namespace std;


namespace UapkiNS {

namespace CertValidator {


namespace {

typedef vector<uint8_t> Bytes;

//  The tags of GeneralName
static const uint8_t TAG_RFC822_NAME = 0x81, TAG_DNS_NAME = 0x82, TAG_DIRECTORY_NAME = 0xA4, TAG_URI = 0x86, TAG_IP_ADDRESS = 0x87;


//  The value of an extension of a certificate; false - absent
bool get_extension (
        const Cert::CerItem& cerItem,
        const char* oid,
        Bytes& value
)
{
    SmartBA sba_value;
    if (Util::extnValueFromExtensions(cerItem.getCert()->tbsCertificate.extensions, oid, nullptr, &sba_value) != RET_OK) return false;
    value.assign(sba_value.buf(), sba_value.buf() + sba_value.size());
    return true;
}

bool body_of (
        const Bytes& tlv,
        Bytes& body
)
{
    size_t lh = 0, lb = 0;
    if (tlv.empty() || !Der::read(tlv.data(), tlv.size(), lh, lb)) return false;
    body.assign(tlv.begin() + lh, tlv.begin() + lh + lb);
    return true;
}

bool children_of (
        const Bytes& tlv,
        vector<Bytes>& children
)
{
    children.clear();
    return !tlv.empty() && Der::children(tlv.data(), tlv.size(), children);
}

//  SkipCerts ::= INTEGER (0..MAX)
bool skip_certs (
        const Bytes& tlv,
        size_t& value
)
{
    Bytes body;
    if (!body_of(tlv, body) || body.empty() || (body[0] & 0x80)) return false;
    value = 0;
    for (const auto& it : body) {
        //  A path is never so long
        if (value > 0xFFFF) break;
        value = (value << 8) | it;
    }
    return true;
}


//  ---- names ----

struct Subtree {
    uint8_t tag;
    Bytes   base;           //  the octets of the GeneralName
    bool    hasDistance;    //  minimum is not 0 or maximum is present
};

struct NameConstraints {
    vector<Subtree> permitted;
    vector<Subtree> excluded;
};

//  GeneralSubtrees ::= SEQUENCE OF { base GeneralName, minimum [0] DEFAULT 0, maximum [1] OPTIONAL }
bool parse_subtrees (
        const Bytes& tlv,
        vector<Subtree>& subtrees
)
{
    vector<Bytes> items;
    if (!children_of(tlv, items)) return false;
    for (const auto& it : items) {
        vector<Bytes> parts;
        Bytes base;
        if (!children_of(it, parts) || parts.empty() || !body_of(parts[0], base)) return false;
        //  An address and its mask, of IPv4 or IPv6
        if ((parts[0][0] == TAG_IP_ADDRESS) && (base.size() != 8) && (base.size() != 32)) return false;
        Subtree subtree = { parts[0][0], base, false };
        for (size_t i = 1; i < parts.size(); i++) {
            size_t minimum = 1;
            subtree.hasDistance |= (parts[i][0] != 0x80) || !skip_certs(parts[i], minimum) || (minimum != 0);
        }
        subtrees.push_back(subtree);
    }
    return true;
}

bool parse_name_constraints (
        const Bytes& value,
        NameConstraints& constraints
)
{
    vector<Bytes> items;
    if (!children_of(value, items)) return false;
    for (const auto& it : items) {
        if (!parse_subtrees(it, (it[0] == 0xA0) ? constraints.permitted : constraints.excluded)) return false;
    }
    return true;
}

string lower (
        const Bytes& value
)
{
    string rv(value.begin(), value.end());
    for (auto& it : rv) {
        if ((it >= 'A') && (it <= 'Z')) it = (char)(it - 'A' + 'a');
    }
    return rv;
}

bool ends_with (
        const string& value,
        const string& suffix
)
{
    return (value.size() >= suffix.size()) && (value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0);
}

//  A character string as code points for a comparison (RFC 5280, 7.1): without the case, the spaces at the ends and the
//  repeated ones; tag - of the ASN.1 type; false - not a character string
bool normalized_string (
        const uint8_t tag,
        const Bytes& body,
        vector<uint32_t>& chars
)
{
    const size_t width = (tag == 0x1E) ? 2 : ((tag == 0x1C) ? 4 : 1);
    vector<uint32_t> points;
    switch (tag) {
    case 0x0C:  //  UTF8String
        for (size_t i = 0; i < body.size(); ) {
            const uint8_t c = body[i++];
            const size_t cnt = (c < 0x80) ? 0 : ((c >> 5) == 6) ? 1 : ((c >> 4) == 14) ? 2 : ((c >> 3) == 30) ? 3 : 4;
            if ((cnt == 4) || (i + cnt > body.size())) return false;
            uint32_t point = (cnt == 0) ? c : (uint32_t)(c & (0x3F >> cnt));
            for (size_t j = 0; j < cnt; j++) {
                point = (point << 6) | (body[i++] & 0x3F);
            }
            points.push_back(point);
        }
        break;
    case 0x13:  //  PrintableString
    case 0x14:  //  TeletexString, taken as Latin-1
    case 0x16:  //  IA5String
    case 0x1C:  //  UniversalString
    case 0x1E:  //  BMPString
        if (body.size() % width) return false;
        for (size_t i = 0; i < body.size(); i += width) {
            uint32_t point = 0;
            for (size_t j = 0; j < width; j++) {
                point = (point << 8) | body[i + j];
            }
            points.push_back(point);
        }
        break;
    default:
        return false;
    }

    chars.clear();
    for (auto it : points) {
        //  Capital letters: Latin, Latin-1, Greek, Cyrillic; Latin Extended-A and the rest of Cyrillic go in pairs. Letters
        //  written with a combining mark or folded into several ones are compared as they are
        if (((it >= 'A') && (it <= 'Z')) || ((it >= 0xC0) && (it <= 0xDE) && (it != 0xD7)) ||
            ((it >= 0x0391) && (it <= 0x03AB)) || ((it >= 0x0410) && (it <= 0x042F))) it += 0x20;
        else if ((it >= 0x0400) && (it <= 0x040F)) it += 0x50;
        else if (((it >= 0x0100) && (it <= 0x0137)) || ((it >= 0x014A) && (it <= 0x0177)) || ((it >= 0x0460) && (it <= 0x0481)) ||
            ((it >= 0x048A) && (it <= 0x04BF)) || ((it >= 0x04D0) && (it <= 0x052F))) it |= 1;
        else if ((((it >= 0x0139) && (it <= 0x0148)) || ((it >= 0x0179) && (it <= 0x017E))) && (it & 1)) it++;
        else if ((it == '\t') || (it == 0xA0)) it = ' ';
        if ((it == ' ') && (chars.empty() || (chars.back() == ' '))) continue;
        chars.push_back(it);
    }
    while (!chars.empty() && (chars.back() == ' ')) chars.pop_back();
    return true;
}

bool same_attribute (
        const Bytes& a,
        const Bytes& b
)
{
    if (a == b) return true;
    vector<Bytes> parts_a, parts_b;
    Bytes body_a, body_b;
    vector<uint32_t> chars_a, chars_b;
    return children_of(a, parts_a) && children_of(b, parts_b) && (parts_a.size() == 2) && (parts_b.size() == 2) &&
        (parts_a[0] == parts_b[0]) &&
        body_of(parts_a[1], body_a) && body_of(parts_b[1], body_b) &&
        normalized_string(parts_a[1][0], body_a, chars_a) && normalized_string(parts_b[1][0], body_b, chars_b) && (chars_a == chars_b);
}

bool same_rdn (
        const Bytes& a,
        const Bytes& b
)
{
    if (a == b) return true;
    vector<Bytes> attrs_a, attrs_b;
    if (!children_of(a, attrs_a) || !children_of(b, attrs_b) || (attrs_a.size() != attrs_b.size())) return false;
    for (const auto& it_a : attrs_a) {
        const auto found = std::find_if(attrs_b.begin(), attrs_b.end(), [&it_a](const Bytes& it_b) { return same_attribute(it_a, it_b); });
        if (found == attrs_b.end()) return false;
        attrs_b.erase(found);
    }
    return true;
}

//  The name is in the subtree: its first RDNs are the ones of the base
bool directory_name_matches (
        const Bytes& name,
        const Bytes& base
)
{
    vector<Bytes> rdns_name, rdns_base;
    if (!children_of(name, rdns_name) || !children_of(base, rdns_base) || (rdns_base.size() > rdns_name.size())) return false;
    for (size_t i = 0; i < rdns_base.size(); i++) {
        if (!same_rdn(rdns_name[i], rdns_base[i])) return false;
    }
    return true;
}

bool dns_name_matches (
        const string& name,
        const string& base
)
{
    if (base.empty()) return true;
    if (base[0] == '.') return ends_with(name, base) && (name.size() > base.size());
    return (name == base) || ends_with(name, "." + base);
}

//  A host name against a constraint: ".example.com" - the hosts of the domain, "example.com" - the host
bool host_matches (
        const string& host,
        const string& base
)
{
    return (!base.empty() && (base[0] == '.')) ? (ends_with(host, base) && (host.size() > base.size())) : (host == base);
}

bool email_matches (
        const Bytes& name,
        const Bytes& base
)
{
    const string s_name(name.begin(), name.end()), s_base(base.begin(), base.end());
    const size_t at_name = s_name.rfind('@'), at_base = s_base.rfind('@');
    if (at_name == string::npos) return false;
    const string host = lower(name).substr(at_name + 1);
    if (at_base == string::npos) return host_matches(host, lower(base));
    return (s_name.substr(0, at_name) == s_base.substr(0, at_base)) && (host == lower(base).substr(at_base + 1));
}

//  The host of a URI; empty - there is none, or it is an IP address
string host_of_uri (
        const Bytes& uri
)
{
    const string s_uri = lower(uri);
    const size_t scheme = s_uri.find("://");
    if (scheme == string::npos) return string();
    string host = s_uri.substr(scheme + 3);
    host = host.substr(0, host.find_first_of("/?#"));
    const size_t user = host.rfind('@');
    if (user != string::npos) host = host.substr(user + 1);
    if (!host.empty() && (host[0] == '[')) return string();
    host = host.substr(0, host.find(':'));
    return (host.find_first_not_of("0123456789.") == string::npos) ? string() : host;
}

//  A name written another way - percent-encoded, with a dot at the end - is not compared, so it is not accepted
bool is_host_name (
        const string& host
)
{
    return !host.empty() && (host[0] != '.') && (host.back() != '.') && (host.find("..") == string::npos) &&
        (host.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-_.") == string::npos);
}

//  The constraint: an address and a mask
bool ip_address_matches (
        const Bytes& address,
        const Bytes& base
)
{
    if (base.size() != address.size() * 2) return false;
    for (size_t i = 0; i < address.size(); i++) {
        const uint8_t mask = base[address.size() + i];
        if ((address[i] & mask) != (base[i] & mask)) return false;
    }
    return true;
}

struct NameItem {
    uint8_t tag;
    Bytes   value;
};

//  The names of a certificate: the subject, subjectAltName, emailAddress of the subject without subjectAltName
bool names_of (
        const Cert::CerItem& cerItem,
        vector<NameItem>& names
)
{
    static const Bytes OID_EMAIL = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x01 };
    const ByteArray* ba_subject = cerItem.getSubject();
    const Bytes subject(ba_get_buf_const(ba_subject), ba_get_buf_const(ba_subject) + ba_get_len(ba_subject));
    vector<Bytes> rdns, altnames;
    Bytes altname;

    if (!children_of(subject, rdns)) return false;
    if (!rdns.empty()) {
        names.push_back({ TAG_DIRECTORY_NAME, subject });
    }
    if (get_extension(cerItem, OID_X509v3_SubjectAlternativeName, altname)) {
        if (!children_of(altname, altnames)) return false;
        for (const auto& it : altnames) {
            Bytes body;
            if (!body_of(it, body)) return false;
            names.push_back({ it[0], body });
        }
        return true;
    }
    for (const auto& it_rdn : rdns) {
        vector<Bytes> attrs, parts;
        if (!children_of(it_rdn, attrs)) return false;
        for (const auto& it : attrs) {
            Bytes body;
            if (children_of(it, parts) && (parts.size() == 2) && (parts[0] == OID_EMAIL) && body_of(parts[1], body)) {
                names.push_back({ TAG_RFC822_NAME, body });
            }
        }
    }
    return true;
}

bool name_matches (
        const NameItem& name,
        const Bytes& base
)
{
    switch (name.tag) {
    case TAG_DIRECTORY_NAME:    return directory_name_matches(name.value, base);
    case TAG_DNS_NAME:          return dns_name_matches(lower(name.value), lower(base));
    case TAG_RFC822_NAME:       return email_matches(name.value, base);
    case TAG_URI:               return host_matches(host_of_uri(name.value), lower(base));
    default:                    return ip_address_matches(name.value, base);
    }
}

bool names_allowed (
        const vector<NameItem>& names,
        const NameConstraints& constraints
)
{
    //  Every name is compared with every subtree: a certificate made to take unlimited time is not accepted
    static const size_t MAX_COMPARISONS = 250000;
    if ((constraints.permitted.size() + constraints.excluded.size()) * names.size() > MAX_COMPARISONS) return false;

    for (const auto& it_name : names) {
        const auto concerns = [&it_name](const Subtree& it) { return (it.tag == it_name.tag); };
        const auto not_processed = [&it_name](const Subtree& it) { return (it.tag == it_name.tag) && it.hasDistance; };
        const auto matches = [&it_name](const Subtree& it) { return (it.tag == it_name.tag) && name_matches(it_name, it.base); };
        const bool is_permitted_limited = std::any_of(constraints.permitted.begin(), constraints.permitted.end(), concerns);
        if (!is_permitted_limited && std::none_of(constraints.excluded.begin(), constraints.excluded.end(), concerns)) continue;

        //  What is not processed is not accepted: "the application MUST either process the constraint or reject the
        //  certificate" (another form of name, minimum and maximum, a URI without a host name)
        switch (it_name.tag) {
        case TAG_DIRECTORY_NAME:
        case TAG_RFC822_NAME:
        case TAG_IP_ADDRESS:
            break;
        case TAG_DNS_NAME: {
            const string s_name = lower(it_name.value);
            if (!is_host_name((s_name.compare(0, 2, "*.") == 0) ? s_name.substr(2) : s_name)) return false;
            break;
        }
        case TAG_URI:
            if (!is_host_name(host_of_uri(it_name.value))) return false;
            break;
        default:
            return false;
        }
        if (
            std::any_of(constraints.permitted.begin(), constraints.permitted.end(), not_processed) ||
            std::any_of(constraints.excluded.begin(), constraints.excluded.end(), not_processed)
        ) return false;

        if (std::any_of(constraints.excluded.begin(), constraints.excluded.end(), matches)) return false;
        if (is_permitted_limited && std::none_of(constraints.permitted.begin(), constraints.permitted.end(), matches)) return false;
    }
    return true;
}

bool is_self_issued (
        const Cert::CerItem& cerItem
)
{
    return sameName(cerItem.getSubject(), cerItem.getIssuer());
}

//  RFC 5280, 6.1.3 (b), (c) and 6.1.4 (g). A name must be in the permitted subtrees of every CA above - the
//  intersection - and in none of the excluded ones
bool check_names (
        const vector<const Cert::CerItem*>& path
)
{
    vector<NameConstraints> all_constraints;
    for (size_t i = 0; i < path.size(); i++) {
        const bool is_final = (i + 1 == path.size());
        if (!all_constraints.empty() && (is_final || !is_self_issued(*path[i]))) {
            vector<NameItem> names;
            if (!names_of(*path[i], names)) return false;
            for (const auto& it : all_constraints) {
                if (!names_allowed(names, it)) return false;
            }
        }
        Bytes value;
        if (!is_final && get_extension(*path[i], OID_X509v3_NameConstraints, value)) {
            NameConstraints constraints;
            if (!parse_name_constraints(value, constraints)) return false;
            all_constraints.push_back(constraints);
        }
    }
    return true;
}


//  ---- policies ----

bool oid_to_string (
        const Bytes& tlv,
        string& oid
)
{
    SmartBA sba_encoded;
    return !tlv.empty() && (tlv[0] == 0x06) &&
        sba_encoded.set(ba_alloc_from_uint8(tlv.data(), tlv.size())) && (Util::decodeOid(sba_encoded.get(), oid) == RET_OK);
}

//  The policies are compared with one another: a certificate made to take time may have any number of them
const size_t MAX_POLICIES = 1000;

//  CertificatePolicies ::= SEQUENCE OF { policyIdentifier, policyQualifiers OPTIONAL }
bool parse_policies (
        const Bytes& value,
        set<string>& policies
)
{
    vector<Bytes> items, parts;
    if (!children_of(value, items) || (items.size() > MAX_POLICIES)) return false;
    for (const auto& it : items) {
        string oid;
        if (!children_of(it, parts) || parts.empty() || !oid_to_string(parts[0], oid)) return false;
        policies.insert(oid);
    }
    return true;
}

//  PolicyMappings ::= SEQUENCE OF { issuerDomainPolicy, subjectDomainPolicy }; anyPolicy is not allowed in it
bool parse_mappings (
        const Bytes& value,
        map<string, set<string>>& mappings
)
{
    vector<Bytes> items, parts;
    if (!children_of(value, items) || (items.size() > MAX_POLICIES)) return false;
    for (const auto& it : items) {
        string issuer_policy, subject_policy;
        if (
            !children_of(it, parts) || (parts.size() != 2) ||
            !oid_to_string(parts[0], issuer_policy) || !oid_to_string(parts[1], subject_policy) ||
            (issuer_policy == OID_X509v3_AnyPolicy) || (subject_policy == OID_X509v3_AnyPolicy)
        ) return false;
        mappings[issuer_policy].insert(subject_policy);
    }
    return true;
}

//  RFC 5280, 6.1.2 - 6.1.5 for the user-initial-policy-set any-policy: only whether the valid_policy_tree is NULL
//  matters, so its nodes of the current depth are enough - a valid policy with its expected_policy_set
bool check_policies (
        const vector<const Cert::CerItem*>& path
)
{
    const size_t n = path.size();
    size_t explicit_policy = n + 1, policy_mapping = n + 1, inhibit_any = n + 1;
    map<string, set<string>> nodes;
    nodes[OID_X509v3_AnyPolicy].insert(OID_X509v3_AnyPolicy);

    for (size_t i = 0; i < n; i++) {
        const Cert::CerItem& cer_item = *path[i];
        const bool is_final = (i + 1 == n);
        const bool self_issued = is_self_issued(cer_item);
        Bytes value;

        //  6.1.3 (d), (e), (f)
        map<string, set<string>> next;
        if (!nodes.empty() && get_extension(cer_item, OID_X509v3_CertificatePolicies, value)) {
            set<string> policies;
            if (!parse_policies(value, policies)) return false;
            for (const auto& it : policies) {
                if (it == OID_X509v3_AnyPolicy) continue;
                const bool is_expected = std::any_of(nodes.begin(), nodes.end(), [&it](const pair<const string, set<string>>& node) {
                    return (node.second.count(it) > 0);
                });
                if (is_expected || nodes.count(OID_X509v3_AnyPolicy)) {
                    next[it].insert(it);
                }
            }
            if (policies.count(OID_X509v3_AnyPolicy) && ((inhibit_any > 0) || (!is_final && self_issued))) {
                for (const auto& it : nodes) {
                    for (const auto& it_expected : it.second) {
                        if (!next.count(it_expected)) next[it_expected].insert(it_expected);
                    }
                }
            }
        }
        nodes.swap(next);
        if ((explicit_policy == 0) && nodes.empty()) return false;

        if (is_final) {
            //  6.1.5 (a), (b), (g)
            if (explicit_policy > 0) explicit_policy--;
            vector<Bytes> items;
            size_t skip = 0;
            if (get_extension(cer_item, OID_X509v3_PolicyConstraints, value) && children_of(value, items)) {
                for (const auto& it : items) {
                    if ((it[0] == 0x80) && skip_certs(it, skip) && (skip == 0)) explicit_policy = 0;
                }
            }
            return (explicit_policy > 0) || !nodes.empty();
        }

        //  6.1.4 (a), (b)
        if (get_extension(cer_item, OID_X509v3_PolicyMappings, value)) {
            map<string, set<string>> mappings;
            if (!parse_mappings(value, mappings)) return false;
            for (const auto& it : mappings) {
                if (policy_mapping == 0) {
                    nodes.erase(it.first);
                }
                else if (nodes.count(it.first) || nodes.count(OID_X509v3_AnyPolicy)) {
                    nodes[it.first] = it.second;
                }
            }
        }

        //  6.1.4 (h), (i), (j)
        if (!self_issued) {
            if (explicit_policy > 0) explicit_policy--;
            if (policy_mapping > 0) policy_mapping--;
            if (inhibit_any > 0) inhibit_any--;
        }
        if (get_extension(cer_item, OID_X509v3_PolicyConstraints, value)) {
            vector<Bytes> items;
            if (!children_of(value, items)) return false;
            for (const auto& it : items) {
                size_t skip = 0;
                if (!skip_certs(it, skip)) return false;
                size_t& variable = (it[0] == 0x80) ? explicit_policy : policy_mapping;
                variable = std::min(variable, skip);
            }
        }
        if (get_extension(cer_item, OID_X509v3_InhibitAnyPolicy, value)) {
            size_t skip = 0;
            if (!skip_certs(value, skip)) return false;
            inhibit_any = std::min(inhibit_any, skip);
        }
    }
    return true;
}

}   //  end namespace


bool sameName (
        const ByteArray* baName1,
        const ByteArray* baName2
)
{
    if (!baName1 || !baName2) return false;
    if (ba_cmp(baName1, baName2) == 0) return true;

    vector<Bytes> rdns1, rdns2;
    if (
        !children_of(Bytes(ba_get_buf_const(baName1), ba_get_buf_const(baName1) + ba_get_len(baName1)), rdns1) ||
        !children_of(Bytes(ba_get_buf_const(baName2), ba_get_buf_const(baName2) + ba_get_len(baName2)), rdns2)
    ) return false;
    return (rdns1.size() == rdns2.size()) && std::equal(rdns1.begin(), rdns1.end(), rdns2.begin(), same_rdn);
}

bool sameText (
        const string& text1,
        const string& text2
)
{
    vector<uint32_t> chars1, chars2;
    return normalized_string(0x0C, Bytes(text1.begin(), text1.end()), chars1) &&
        normalized_string(0x0C, Bytes(text2.begin(), text2.end()), chars2) && (chars1 == chars2);
}

PathConstraint checkPathConstraints (
        const vector<const Cert::CerItem*>& path
)
{
    if (!check_names(path)) return PathConstraint::NAMES;
    if (!check_policies(path)) return PathConstraint::POLICIES;
    return PathConstraint::NONE;
}


}   //  end namespace CertValidator

}   //  end namespace UapkiNS
