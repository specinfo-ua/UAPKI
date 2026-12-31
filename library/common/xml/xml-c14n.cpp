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

#include "xml-c14n.h"
#include <algorithm>
#include <map>
#include <set>


using namespace std;


namespace UapkiNS {

namespace Xml {


const char* URI_C14N_10         = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const char* URI_C14N_11         = "http://www.w3.org/2006/12/xml-c14n11";
const char* URI_C14N_EXCLUSIVE  = "http://www.w3.org/2001/10/xml-exc-c14n#";


bool C14nAlgorithm::setUri (const std::string& uri)
{
    withComments = false;
    inclusivePrefixes.clear();
    if (uri == URI_C14N_10) { method = C14nMethod::INCLUSIVE_10; return true; }
    if (uri == URI_C14N_11) { method = C14nMethod::INCLUSIVE_11; return true; }
    if (uri == URI_C14N_EXCLUSIVE) { method = C14nMethod::EXCLUSIVE; return true; }
    withComments = true;
    if (uri == string(URI_C14N_10) + "#WithComments") { method = C14nMethod::INCLUSIVE_10; return true; }
    if (uri == string(URI_C14N_11) + "#WithComments") { method = C14nMethod::INCLUSIVE_11; return true; }
    if (uri == string(URI_C14N_EXCLUSIVE) + "WithComments") { method = C14nMethod::EXCLUSIVE; return true; }
    return false;
}

void escapeText (const std::string& text, std::string& out)
{
    for (const char c : text) {
        switch (c) {
        case '&':   out += "&amp;"; break;
        case '<':   out += "&lt;"; break;
        case '>':   out += "&gt;"; break;
        case 0x0D:  out += "&#xD;"; break;
        default:    out += c; break;
        }
    }
}

void escapeAttribute (const std::string& value, std::string& out)
{
    for (const char c : value) {
        switch (c) {
        case '&':   out += "&amp;"; break;
        case '<':   out += "&lt;"; break;
        case '"':   out += "&quot;"; break;
        case 0x09:  out += "&#x9;"; break;
        case 0x0A:  out += "&#xA;"; break;
        case 0x0D:  out += "&#xD;"; break;
        default:    out += c; break;
        }
    }
}


namespace {

//  The URI begins with a scheme (RFC 3986, 3.1: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"); one without it is a
//  relative reference (4.2)
bool has_scheme (const string& uri)
{
    const auto is_alpha = [](const char c) { return ((c >= 'a') && (c <= 'z')) || ((c >= 'A') && (c <= 'Z')); };
    if (uri.empty() || !is_alpha(uri[0])) return false;
    size_t i = 1;
    while ((i < uri.size()) && (is_alpha(uri[i]) || ((uri[i] >= '0') && (uri[i] <= '9')) || (uri[i] == '+') || (uri[i] == '-') || (uri[i] == '.'))) i++;
    return (i < uri.size()) && (uri[i] == ':');
}

class Canonicalizer {
    const NodeSet&  m_NodeSet;
    const set<const Node*>
                    m_Excluded;     //  the signatures of a document may be many
    const C14nAlgorithm&
                    m_Algorithm;
    const set<string>
                    m_InclusivePrefixes;
    string&         m_Out;
    Budget&         m_Budget;
    size_t          m_Counted;      //  of m_Out
    Error           m_Error;
    //  The namespaces the output ancestors are written with, by the prefix, the innermost last
    map<string, vector<const string*>>
                    m_Rendered;

    const string* renderedUri (const string& prefix) const {
        const auto it = m_Rendered.find(prefix);
        return ((it != m_Rendered.end()) && !it->second.empty()) ? it->second.back() : nullptr;
    }
    //  A step, with what has been written since the previous one
    bool step (void) {
        static const uint64_t STEP = 16;
        if (!m_Budget.spend(m_Out.size() - m_Counted + STEP) || (m_Out.size() > m_Budget.maxOutput)) {
            m_Budget.left = 0;
            m_Error = Error::TOO_BIG;
        }
        m_Counted = m_Out.size();
        return !isStopped();
    }
    bool isStopped (void) const { return (m_Error == Error::TOO_BIG); }
    //  The namespace declarations the element is written with, by the prefix; the default one (the empty prefix) first
    map<string, const string*> declarations (const Node& element) {
        map<string, const string*> rv;
        const bool is_exclusive = (m_Algorithm.method == C14nMethod::EXCLUSIVE);
        const bool is_apex = (&element == m_NodeSet.apex);
        const auto is_inclusive = [&](const string& prefix) {
            return !is_exclusive || (m_InclusivePrefixes.count(prefix) > 0);
        };
        //  As in Canonical XML: the ones in scope; the parent of an element that is not the apex has written its own
        for (const Node* node = &element; node; node = is_apex ? node->parent : nullptr) {
            for (const auto& it : node->nsDeclarations) {
                if (!step()) return rv;
                //  A relative namespace URI has no scheme: the document is refused, whether the declaration is written or not
                if (!it.uri.empty() && !has_scheme(it.uri)) m_Error = Error::NAMESPACE;
                if (is_inclusive(it.prefix)) {
                    rv.insert(make_pair(it.prefix, &it.uri));
                }
            }
        }
        //  Exclusive: the ones visibly utilized - by the name of the element and the names of its attributes
        if (is_exclusive) {
            if (element.prefix != "xml") {
                rv[element.prefix] = &element.nsUri;
            }
            for (const auto& it : element.attributes) {
                if (!it.prefix.empty() && (it.prefix != "xml")) {
                    rv[it.prefix] = &it.nsUri;
                }
            }
        }
        //  Without the ones an output ancestor has; no default namespace (xmlns="") only when an ancestor has one
        for (auto it = rv.begin(); it != rv.end(); ) {
            const string* uri = renderedUri(it->first);
            const bool is_same = uri ? (*uri == *it->second) : it->second->empty();
            it = is_same ? rv.erase(it) : std::next(it);
        }
        return rv;
    }
    //  The attributes sorted by the namespace, then by the local name (no namespace first)
    vector<const Attribute*> attributes (const Node& element) {
        vector<const Attribute*> rv;
        for (const auto& it : element.attributes) {
            rv.push_back(&it);
        }
        if ((&element == m_NodeSet.apex) && (m_Algorithm.method != C14nMethod::EXCLUSIVE)) {
            //  The nearest xml: attributes of the ancestors; Canonical XML 1.1: only xml:lang and xml:space
            set<string> names;
            for (const auto& it : rv) {
                if (it->prefix == "xml") names.insert(it->local);
            }
            for (const Node* node = element.parent; node; node = node->parent) {
                for (const auto& it : node->attributes) {
                    if (!step()) return rv;
                    if (it.prefix != "xml") continue;
                    if (m_Algorithm.method == C14nMethod::INCLUSIVE_11) {
                        if (it.local == "base") m_Error = Error::NOT_SUPPORTED;
                        if ((it.local != "lang") && (it.local != "space")) continue;
                    }
                    if (names.insert(it.local).second) rv.push_back(&it);
                }
            }
        }
        std::sort(rv.begin(), rv.end(), [](const Attribute* a, const Attribute* b) {
            return (a->nsUri != b->nsUri) ? (a->nsUri < b->nsUri) : (a->local < b->local);
        });
        return rv;
    }
    void name (const Node& element) {
        if (!element.prefix.empty()) {
            m_Out += element.prefix;
            m_Out += ':';
        }
        m_Out += element.local;
    }
    void startTag (const Node& element, const map<string, const string*>& nsDeclarations) {
        m_Out += '<';
        name(element);
        for (const auto& it : nsDeclarations) {
            if (!step()) return;
            //  A relative namespace URI has no scheme
            if (!it.second->empty() && !has_scheme(*it.second)) m_Error = Error::NAMESPACE;
            m_Out += it.first.empty() ? string(" xmlns") : (" xmlns:" + it.first);
            m_Out += "=\"";
            escapeAttribute(*it.second, m_Out);
            m_Out += '"';
        }
        for (const auto& it : attributes(element)) {
            if (!step()) return;
            m_Out += ' ';
            m_Out += it->prefix.empty() ? it->local : (it->prefix + ":" + it->local);
            m_Out += "=\"";
            escapeAttribute(it->value, m_Out);
            m_Out += '"';
        }
        m_Out += '>';
    }
    void element (const Node& node) {
        const map<string, const string*> ns_declarations = declarations(node);
        startTag(node, ns_declarations);
        for (const auto& it : ns_declarations) {
            m_Rendered[it.first].push_back(it.second);
        }
        for (const auto& it : node.children) {
            process(*it);
        }
        m_Out += "</";
        name(node);
        m_Out += '>';
        for (const auto& it : ns_declarations) {
            m_Rendered[it.first].pop_back();
        }
    }
    void markup (const Node& node) {
        if (node.type == NodeType::COMMENT) {
            m_Out += "<!--";
            m_Out += node.text;
            m_Out += "-->";
        }
        else {
            m_Out += "<?";
            m_Out += node.local;
            if (!node.text.empty()) {
                m_Out += ' ';
                m_Out += node.text;
            }
            m_Out += "?>";
        }
    }
    bool isLeftOut (const Node& node) const {
        return (node.type == NodeType::COMMENT) && !(m_Algorithm.withComments && m_NodeSet.withComments);
    }
    //  Outside the root element: a line end between the root element and each comment or instruction
    void document (const Node& node) {
        bool after_root = false;
        for (const auto& it : node.children) {
            if (it->isElement()) {
                process(*it);
                after_root = true;
            }
            else if (!isLeftOut(*it)) {
                if (after_root) m_Out += '\n';
                markup(*it);
                if (!after_root) m_Out += '\n';
            }
        }
    }

public:
    Canonicalizer (const NodeSet& nodeSet, const C14nAlgorithm& algorithm, string& out, Budget& budget)
        : m_NodeSet(nodeSet), m_Excluded(nodeSet.excluded.begin(), nodeSet.excluded.end()), m_Algorithm(algorithm)
        , m_InclusivePrefixes(algorithm.inclusivePrefixes.begin(), algorithm.inclusivePrefixes.end())
        , m_Out(out), m_Budget(budget), m_Counted(0), m_Error(Error::OK)
    {}

    void process (const Node& node) {
        if (!step() || (m_Excluded.count(&node) > 0) || m_NodeSet.isExcludedByName(node) || isLeftOut(node)) return;
        switch (node.type) {
        case NodeType::DOCUMENT:    document(node); break;
        case NodeType::ELEMENT:     element(node); break;
        case NodeType::TEXT:        escapeText(node.text, m_Out); break;
        default:                    markup(node); break;
        }
    }
    Error error (void) const { return m_Error; }
};  //  end class Canonicalizer

}   //  end namespace


bool NodeSet::isEmpty (void) const
{
    if (!excludedName) return !apex;
    for (const Node* node = apex; node; node = node->parent) {
        if (isExcludedByName(*node)) return true;
    }
    return !apex;
}

Error canonicalize (
        const NodeSet& nodeSet,
        const C14nAlgorithm& algorithm,
        std::string& canonical,
        Budget* budget
)
{
    canonical.clear();
    if (nodeSet.isEmpty()) return Error::OK;
    Budget unlimited;
    Canonicalizer canonicalizer(nodeSet, algorithm, canonical, budget ? *budget : unlimited);
    canonicalizer.process(*nodeSet.apex);
    if (canonicalizer.error() == Error::TOO_BIG) canonical.clear();
    return canonicalizer.error();
}


}   //  end namespace Xml

}   //  end namespace UapkiNS
