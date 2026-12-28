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

#include "xml-document.h"
#include <algorithm>
#include <set>


using namespace std;


namespace UapkiNS {

namespace Xml {


static const char* NS_XML = "http://www.w3.org/XML/1998/namespace";
static const char* NS_XMLNS = "http://www.w3.org/2000/xmlns/";

//  windows-1251: 0x80 - 0xBF (0x98 is not assigned); 0xC0 - 0xFF are U+0410 - U+044F
static const uint16_t WINDOWS_1251[64] = {
    0x0402, 0x0403, 0x201A, 0x0453, 0x201E, 0x2026, 0x2020, 0x2021,
    0x20AC, 0x2030, 0x0409, 0x2039, 0x040A, 0x040C, 0x040B, 0x040F,
    0x0452, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x0000, 0x2122, 0x0459, 0x203A, 0x045A, 0x045C, 0x045B, 0x045F,
    0x00A0, 0x040E, 0x045E, 0x0408, 0x00A4, 0x0490, 0x00A6, 0x00A7,
    0x0401, 0x00A9, 0x0404, 0x00AB, 0x00AC, 0x00AD, 0x00AE, 0x0407,
    0x00B0, 0x00B1, 0x0406, 0x0456, 0x0491, 0x00B5, 0x00B6, 0x00B7,
    0x0451, 0x2116, 0x0454, 0x00BB, 0x0458, 0x0405, 0x0455, 0x0457
};


const std::string* Node::attribute (const char* localName) const
{
    for (const auto& it : attributes) {
        if (it.prefix.empty() && (it.local == localName)) return &it.value;
    }
    return nullptr;
}

const Node* Node::child (const char* namespaceUri, const char* localName) const
{
    for (const auto& it : children) {
        if (it->isNamed(namespaceUri, localName)) return it.get();
    }
    return nullptr;
}

vector<const Node*> Node::childElements (const char* namespaceUri, const char* localName) const
{
    vector<const Node*> rv;
    for (const auto& it : children) {
        if (it->isNamed(namespaceUri, localName)) rv.push_back(it.get());
    }
    return rv;
}

bool Node::textContent (std::string& value) const
{
    value.clear();
    //  XML Schema Part 1: Structures, 3.1.4: comments and processing instructions, even in the midst of text, are ignored
    for (const auto& it : children) {
        if (it->isElement()) return false;
        if (it->type == NodeType::TEXT) value += it->text;
    }
    return true;
}

const std::string* Node::namespaceOf (const std::string& nsPrefix) const
{
    for (const Node* node = this; node; node = node->parent) {
        for (const auto& it : node->nsDeclarations) {
            if (it.prefix == nsPrefix) return &it.uri;
        }
    }
    return nullptr;
}

bool Node::contains (const Node* node) const
{
    while (node && (node != this)) {
        node = node->parent;
    }
    return (node != nullptr);
}


namespace {

struct ParseError {
    Error   error;
    size_t  offset;
};

struct Range {
    uint32_t    first;
    uint32_t    last;
};

//  NameStartChar and NameChar of XML 1.0 (fifth edition), [4], [4a], without ASCII
const Range NAME_START_CHARS[] = {
    { 0xC0, 0xD6 }, { 0xD8, 0xF6 }, { 0xF8, 0x2FF }, { 0x370, 0x37D }, { 0x37F, 0x1FFF }, { 0x200C, 0x200D },
    { 0x2070, 0x218F }, { 0x2C00, 0x2FEF }, { 0x3001, 0xD7FF }, { 0xF900, 0xFDCF }, { 0xFDF0, 0xFFFD }, { 0x10000, 0xEFFFF }
};
const Range NAME_CHARS[] = {
    { 0xB7, 0xB7 }, { 0x300, 0x36F }, { 0x203F, 0x2040 }
};

template <size_t N>
bool in_ranges (const Range (&ranges)[N], const uint32_t cp)
{
    for (const auto& it : ranges) {
        if ((cp >= it.first) && (cp <= it.last)) return true;
    }
    return false;
}

class Parser {
    const uint8_t*  m_Data;
    const size_t    m_Size;
    const ParseMode m_Mode;
    size_t          m_Pos;
    bool            m_IsWindows1251;
    size_t          m_Depth;
    size_t          m_Nodes;            //  of the tree of a trusted list
    set<string>     m_Ids;              //  STRICT
    vector<bool>    m_HasComment;       //  STRICT: per open element, a comment was met among its children
    map<string, vector<string>>
                    m_Scope;            //  the namespaces by the prefix, the innermost declaration last
    set<string>     m_Declared;         //  the prefixes the start-tag declares
    uint64_t        m_CopiedUris;       //  octets of the names of the namespaces in the nodes

    static const uint64_t MAX_COPIED_URIS = 64 * 1024 * 1024;

    [[noreturn]] void fail (const Error error) const {
        throw ParseError{ error, m_Pos };
    }
    bool isStrict (void) const {
        return (m_Mode == ParseMode::TRUST_LIST);
    }
    bool eof (void) const {
        return (m_Pos >= m_Size);
    }
    unique_ptr<Node> newNode (const NodeType type, Node* parent) {
        if (isStrict() && (++m_Nodes > Document::MAX_NODES_STRICT + m_Size / 16)) fail(Error::TOO_BIG);
        return unique_ptr<Node>(new Node(type, parent));
    }
    uint8_t peek (void) const {
        if (m_Pos >= m_Size) fail(Error::NOT_WELL_FORMED);
        return m_Data[m_Pos];
    }
    bool startsWith (const char* s) const {
        size_t i = 0;
        for (; s[i]; i++) {
            if ((m_Pos + i >= m_Size) || (m_Data[m_Pos + i] != (uint8_t)s[i])) return false;
        }
        return true;
    }
    void expect (const char* s) {
        if (!startsWith(s)) fail(Error::NOT_WELL_FORMED);
        while (*s) { m_Pos++; s++; }
    }
    static bool isSpace (const uint8_t c) {
        return (c == 0x20) || (c == 0x09) || (c == 0x0A) || (c == 0x0D);
    }
    bool skipSpaces (void) {
        const size_t start = m_Pos;
        while ((m_Pos < m_Size) && isSpace(m_Data[m_Pos])) m_Pos++;
        return (m_Pos > start);
    }
    static void appendUtf8 (string& out, const uint32_t cp) {
        if (cp < 0x80) {
            out += (char)cp;
        }
        else if (cp < 0x800) {
            out += (char)(0xC0 | (cp >> 6));
            out += (char)(0x80 | (cp & 0x3F));
        }
        else if (cp < 0x10000) {
            out += (char)(0xE0 | (cp >> 12));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        }
        else {
            out += (char)(0xF0 | (cp >> 18));
            out += (char)(0x80 | ((cp >> 12) & 0x3F));
            out += (char)(0x80 | ((cp >> 6) & 0x3F));
            out += (char)(0x80 | (cp & 0x3F));
        }
    }
    //  Char of XML 1.0: #x9 | #xA | #xD | [#x20-#xD7FF] | [#xE000-#xFFFD] | [#x10000-#x10FFFF]
    static bool isXmlChar (const uint32_t cp) {
        return (cp == 0x9) || (cp == 0xA) || (cp == 0xD) || ((cp >= 0x20) && (cp <= 0xD7FF)) ||
            ((cp >= 0xE000) && (cp <= 0xFFFD)) || ((cp >= 0x10000) && (cp <= 0x10FFFF));
    }
    //  The character at the position and its length in octets, checked: well-formed UTF-8 (the shortest form) or
    //  windows-1251, of a character XML allows
    uint32_t decode (size_t& len) const {
        const uint8_t c = m_Data[m_Pos];
        uint32_t cp;
        if (c < 0x80) { cp = c; len = 1; }
        else if (m_IsWindows1251) {
            cp = (c < 0xC0) ? WINDOWS_1251[c - 0x80] : (uint32_t)(0x0410 + (c - 0xC0));
            len = 1;
        }
        else {
            if ((c & 0xE0) == 0xC0) { cp = c & 0x1F; len = 2; }
            else if ((c & 0xF0) == 0xE0) { cp = c & 0x0F; len = 3; }
            else if ((c & 0xF8) == 0xF0) { cp = c & 0x07; len = 4; }
            else fail(Error::NOT_UTF8);
            if (len > m_Size - m_Pos) fail(Error::NOT_UTF8);
            for (size_t i = 1; i < len; i++) {
                const uint8_t cc = m_Data[m_Pos + i];
                if ((cc & 0xC0) != 0x80) fail(Error::NOT_UTF8);
                cp = (cp << 6) | (cc & 0x3F);
            }
            static const uint32_t MIN_BY_LEN[5] = { 0, 0, 0x80, 0x800, 0x10000 };
            if (cp < MIN_BY_LEN[len]) fail(Error::NOT_UTF8);
        }
        if (!isXmlChar(cp)) fail(Error::NOT_UTF8);
        return cp;
    }
    void character (string& out) {
        size_t len = 0;
        const uint32_t cp = decode(len);
        appendUtf8(out, cp);
        m_Pos += len;
    }
    //  Line ends become #xA (XML 1.0, 2.11)
    void characterOrLineEnd (string& out) {
        if (m_Data[m_Pos] == 0x0D) {
            m_Pos++;
            if (!eof() && (m_Data[m_Pos] == 0x0A)) m_Pos++;
            out += '\n';
        }
        else {
            character(out);
        }
    }
    //  A name without a colon (Namespaces in XML: NCName)
    string ncName (void) {
        string name;
        while (!eof()) {
            const uint8_t c = m_Data[m_Pos];
            bool is_name;
            if (c < 0x80) {
                const bool is_start = ((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z')) || (c == '_');
                is_name = is_start || (!name.empty() && (((c >= '0') && (c <= '9')) || (c == '-') || (c == '.')));
            }
            else {
                size_t len = 0;
                const uint32_t cp = decode(len);
                is_name = in_ranges(NAME_START_CHARS, cp) || (!name.empty() && in_ranges(NAME_CHARS, cp));
            }
            if (!is_name) break;
            character(name);
        }
        if (name.empty()) fail(Error::NOT_WELL_FORMED);
        return name;
    }
    void qName (string& prefix, string& local) {
        prefix.clear();
        local = ncName();
        if (!eof() && (m_Data[m_Pos] == ':')) {
            m_Pos++;
            prefix = local;
            local = ncName();
        }
    }
    //  After '&': one of the five predefined entities or a character reference
    void reference (string& out) {
        if (startsWith("amp;")) { m_Pos += 4; out += '&'; }
        else if (startsWith("lt;")) { m_Pos += 3; out += '<'; }
        else if (startsWith("gt;")) { m_Pos += 3; out += '>'; }
        else if (startsWith("quot;")) { m_Pos += 5; out += '"'; }
        else if (startsWith("apos;")) { m_Pos += 5; out += '\''; }
        else if (startsWith("#")) {
            m_Pos++;
            const bool hex = startsWith("x");
            if (hex) m_Pos++;
            uint32_t cp = 0;
            size_t digits = 0;
            while (!eof() && (m_Data[m_Pos] != ';')) {
                const uint8_t c = m_Data[m_Pos];
                uint32_t d;
                if ((c >= '0') && (c <= '9')) d = c - '0';
                else if (hex && (c >= 'a') && (c <= 'f')) d = c - 'a' + 10;
                else if (hex && (c >= 'A') && (c <= 'F')) d = c - 'A' + 10;
                else fail(Error::NOT_WELL_FORMED);
                cp = cp * (hex ? 16 : 10) + d;
                digits++;
                if (cp > 0x10FFFF) fail(Error::NOT_WELL_FORMED);
                m_Pos++;
            }
            if (eof() || (digits == 0)) fail(Error::NOT_WELL_FORMED);
            m_Pos++;
            if (!isXmlChar(cp)) fail(Error::NOT_UTF8);
            appendUtf8(out, cp);
        }
        else {
            //  An entity that would need a declaration
            fail(Error::NOT_SUPPORTED);
        }
    }
    //  Attribute value: line ends and tabs given literally become spaces (XML 1.0, 3.3.3); what comes from
    //  a character reference stays
    string attributeValue (void) {
        const uint8_t quote = peek();
        if ((quote != '"') && (quote != '\'')) fail(Error::NOT_WELL_FORMED);
        m_Pos++;
        string value;
        while (true) {
            const uint8_t c = peek();
            if (c == quote) { m_Pos++; break; }
            if (c == '<') fail(Error::NOT_WELL_FORMED);
            if (c == '&') { m_Pos++; reference(value); continue; }
            if (c == 0x0D) {
                m_Pos++;
                if (!eof() && (m_Data[m_Pos] == 0x0A)) m_Pos++;
                value += ' ';
                continue;
            }
            if ((c == 0x0A) || (c == 0x09)) { m_Pos++; value += ' '; continue; }
            character(value);
        }
        return value;
    }
    void namespaceDeclaration (Node& node, const string& prefix, const string& uri) {
        //  The prefixes xml and xmlns are bound by XML itself; a prefix cannot be unbound
        if (!isStrict() && (prefix == "xml") && (uri == NS_XML)) return;
        if ((prefix == "xml") || (prefix == "xmlns") || (uri == NS_XML) || (uri == NS_XMLNS)) fail(Error::NAMESPACE);
        if (!prefix.empty() && uri.empty()) fail(Error::NAMESPACE);
        if (!m_Declared.insert(prefix).second) fail(Error::DUPLICATE_ATTRIBUTE);
        node.nsDeclarations.push_back(NsDeclaration{ prefix, uri });
        m_Scope[prefix].push_back(uri);
    }
    //  The namespace of a name with the prefix at the element
    string namespaceUri (const string& prefix) {
        if (prefix == "xml") return NS_XML;
        if (prefix == "xmlns") fail(Error::NAMESPACE);
        const auto it = m_Scope.find(prefix);
        const bool is_declared = (it != m_Scope.end()) && !it->second.empty();
        if (!is_declared && !prefix.empty()) fail(Error::NAMESPACE);
        if (!is_declared) return string();
        //  Every element and attribute has its own copy of the name: a long one may take much more memory than the document
        m_CopiedUris += it->second.back().size();
        if (m_CopiedUris > MAX_COPIED_URIS + 16 * (uint64_t)m_Size) fail(Error::TOO_BIG);
        return it->second.back();
    }
    //  The end of an element: its declarations are out of the scope
    void leaveScope (const Node& node) {
        for (const auto& it : node.nsDeclarations) {
            m_Scope[it.prefix].pop_back();
        }
    }
    //  At '<': the start-tag of the element
    void startTag (Node& node) {
        node.position.start = m_Pos;
        m_Pos++;
        m_Declared.clear();
        qName(node.prefix, node.local);
        while (true) {
            const bool spaces = skipSpaces();
            const uint8_t c = peek();
            if (c == '>') { m_Pos++; break; }
            if (c == '/') {
                expect("/>");
                node.position.emptyTag = true;
                node.position.contentEnd = node.position.end = m_Pos;
                break;
            }
            if (!spaces) fail(Error::NOT_WELL_FORMED);

            Attribute attr;
            qName(attr.prefix, attr.local);
            skipSpaces();
            expect("=");
            skipSpaces();
            attr.value = attributeValue();
            if (attr.prefix.empty() && (attr.local == "xmlns")) {
                namespaceDeclaration(node, string(), attr.value);
            }
            else if (attr.prefix == "xmlns") {
                namespaceDeclaration(node, attr.local, attr.value);
            }
            else {
                node.attributes.push_back(attr);
            }
        }
        node.position.contentStart = m_Pos;

        node.nsUri = namespaceUri(node.prefix);
        //  Two attributes with one expanded name
        set<pair<string, string>> names;
        for (auto& it : node.attributes) {
            if (!it.prefix.empty()) {
                it.nsUri = namespaceUri(it.prefix);
            }
            if ((node.attributes.size() > 1) && !names.insert(make_pair(it.nsUri, it.local)).second) fail(Error::DUPLICATE_ATTRIBUTE);
            if (isStrict() && it.prefix.empty() && (it.local == "Id")) {
                if (!m_Ids.insert(it.value).second) fail(Error::DUPLICATE_ID);
            }
        }
    }
    //  The XML declaration: a pseudo-attribute with its value in quotation marks; empty if it is not the next one
    string declarationValue (const char* name) {
        const size_t start = m_Pos;
        const bool spaces = skipSpaces();
        if (!spaces || !startsWith(name)) {
            m_Pos = start;
            return string();
        }
        expect(name);
        skipSpaces();
        expect("=");
        skipSpaces();
        const uint8_t quote = peek();
        if ((quote != '"') && (quote != '\'')) fail(Error::NOT_WELL_FORMED);
        m_Pos++;
        string value;
        while (peek() != quote) {
            const uint8_t c = m_Data[m_Pos++];
            value += (char)(((c >= 'A') && (c <= 'Z')) ? c + ('a' - 'A') : c);
        }
        m_Pos++;
        if (value.empty()) fail(Error::NOT_WELL_FORMED);
        return value;
    }
    void prolog (void) {
        //  With a byte order mark, or "<" of two octets
        const bool is_utf16 = (m_Size >= 2) && (
            ((m_Data[0] == 0xFE) && (m_Data[1] == 0xFF)) || ((m_Data[0] == 0xFF) && (m_Data[1] == 0xFE)) ||
            ((m_Data[0] == 0x00) && (m_Data[1] == '<')) || ((m_Data[0] == '<') && (m_Data[1] == 0x00))
        );
        if (is_utf16) fail(Error::NOT_SUPPORTED);
        const bool has_bom = (m_Size >= 3) && (m_Data[0] == 0xEF) && (m_Data[1] == 0xBB) && (m_Data[2] == 0xBF);
        if (has_bom) m_Pos = 3;
        if (!startsWith("<?xml") || (m_Pos + 5 >= m_Size) || !isSpace(m_Data[m_Pos + 5])) return;

        m_Pos += 5;
        const string version = declarationValue("version");
        if (version.empty()) fail(Error::NOT_WELL_FORMED);
        if (version != "1.0") fail(Error::NOT_SUPPORTED);
        string encoding = declarationValue("encoding");
        if (!isStrict()) {
            //  The names in use besides the registered ones
            if (encoding == "utf8") encoding = "utf-8";
            else if (encoding == "ascii") encoding = "us-ascii";
            else if (encoding == "cp1251") encoding = "windows-1251";
        }
        if (isStrict()) {
            if (!encoding.empty() && (encoding != "utf-8")) fail(Error::NOT_UTF8);
        }
        else if (!encoding.empty() && (encoding != "utf-8") && (encoding != "us-ascii")) {
            if (has_bom || (encoding != "windows-1251")) fail(Error::NOT_SUPPORTED);
            m_IsWindows1251 = true;
        }
        const string standalone = declarationValue("standalone");
        if (!standalone.empty() && (standalone != "yes") && (standalone != "no")) fail(Error::NOT_WELL_FORMED);
        skipSpaces();
        expect("?>");
    }
    //  At "<!--". "--" is not allowed inside a comment (XML 1.0, 2.5)
    void comment (Node& parent) {
        unique_ptr<Node> node = newNode(NodeType::COMMENT, &parent);
        m_Pos += 4;
        while (!startsWith("--")) {
            if (eof()) fail(Error::NOT_WELL_FORMED);
            characterOrLineEnd(node->text);
        }
        expect("-->");
        if (!isStrict()) {
            parent.children.push_back(std::move(node));
        }
        else if (!m_HasComment.empty()) {
            m_HasComment.back() = true;
        }
    }
    //  At "<?"
    void instruction (Node& parent) {
        if (isStrict()) fail(Error::NOT_SUPPORTED);
        unique_ptr<Node> node = newNode(NodeType::INSTRUCTION, &parent);
        m_Pos += 2;
        node->local = ncName();
        string target = node->local;
        std::transform(target.begin(), target.end(), target.begin(), [](const char c) {
            return ((c >= 'A') && (c <= 'Z')) ? (char)(c + ('a' - 'A')) : c;
        });
        if (target == "xml") fail(Error::NOT_WELL_FORMED);
        if (!skipSpaces() && !startsWith("?>")) fail(Error::NOT_WELL_FORMED);
        while (!startsWith("?>")) {
            if (eof()) fail(Error::NOT_WELL_FORMED);
            characterOrLineEnd(node->text);
        }
        m_Pos += 2;
        parent.children.push_back(std::move(node));
    }
    //  The text node the next character data goes to
    string& textOf (Node& parent) {
        if (parent.children.empty() || (parent.children.back()->type != NodeType::TEXT)) {
            parent.children.push_back(newNode(NodeType::TEXT, &parent));
        }
        return parent.children.back()->text;
    }
    //  At "<![CDATA["
    void cdataSection (Node& parent) {
        m_Pos += 9;
        if (startsWith("]]>")) {
            m_Pos += 3;
            return;
        }
        string& text = textOf(parent);
        while (!startsWith("]]>")) {
            if (eof()) fail(Error::NOT_WELL_FORMED);
            characterOrLineEnd(text);
        }
        m_Pos += 3;
    }
    //  Character data up to the next markup
    void characterData (Node& parent) {
        string& text = textOf(parent);
        while (!eof() && (m_Data[m_Pos] != '<')) {
            const uint8_t c = m_Data[m_Pos];
            if (c == '&') { m_Pos++; reference(text); continue; }
            if ((c == ']') && startsWith("]]>")) fail(Error::NOT_WELL_FORMED);
            characterOrLineEnd(text);
        }
    }
    static bool isWhiteSpace (const string& text) {
        for (const char c : text) {
            if (!isSpace((uint8_t)c)) return false;
        }
        return true;
    }
    //  STRICT: a comment is accepted only where it cannot split a value: among the children of an element that has no
    //  character data but white space. Called when the element is closed
    void checkComments (const Node& element) const {
        if (!m_HasComment.back()) return;
        for (const auto& it : element.children) {
            if ((it->type == NodeType::TEXT) && !isWhiteSpace(it->text)) fail(Error::NOT_SUPPORTED);
        }
    }
    void open (void) {
        if (++m_Depth > (isStrict() ? Document::MAX_DEPTH_STRICT : Document::MAX_DEPTH_GENERAL)) fail(Error::TOO_DEEP);
        m_HasComment.push_back(false);
    }
    void close (void) {
        m_Depth--;
        m_HasComment.pop_back();
    }
    //  Outside the root element: white space, comments and processing instructions
    void misc (Node& document) {
        while (true) {
            skipSpaces();
            if (startsWith("<!--")) comment(document);
            else if (startsWith("<?")) instruction(document);
            else break;
        }
    }

public:
    Parser (const uint8_t* data, const size_t size, const ParseMode mode)
        : m_Data(data), m_Size(size), m_Mode(mode), m_Pos(0), m_IsWindows1251(false), m_Depth(0), m_Nodes(0), m_CopiedUris(0)
    {}

    unique_ptr<Node> parse (const Node** root) {
        unique_ptr<Node> document(new Node(NodeType::DOCUMENT));
        prolog();
        misc(*document);

        Node* current = document.get();
        do {
            if (eof()) fail(Error::NOT_WELL_FORMED);
            const bool in_root = (current != document.get());
            if (m_Data[m_Pos] != '<') {
                if (!in_root) fail(Error::NOT_WELL_FORMED);
                characterData(*current);
            }
            else if (startsWith("</")) {
                if (!in_root) fail(Error::NOT_WELL_FORMED);
                current->position.contentEnd = m_Pos;
                m_Pos += 2;
                string prefix, local;
                qName(prefix, local);
                if ((prefix != current->prefix) || (local != current->local)) fail(Error::NOT_WELL_FORMED);
                skipSpaces();
                expect(">");
                current->position.end = m_Pos;
                checkComments(*current);
                close();
                leaveScope(*current);
                current = current->parent;
            }
            else if (startsWith("<!--")) {
                comment(*current);
            }
            else if (startsWith("<?")) {
                instruction(*current);
            }
            else if (in_root && !isStrict() && startsWith("<![CDATA[")) {
                cdataSection(*current);
            }
            else if (startsWith("<!")) {
                fail(Error::NOT_SUPPORTED);
            }
            else {
                open();
                unique_ptr<Node> element = newNode(NodeType::ELEMENT, current);
                startTag(*element);
                Node* added = element.get();
                current->children.push_back(std::move(element));
                if (!in_root) *root = added;
                if (added->position.emptyTag) {
                    close();
                    leaveScope(*added);
                }
                else {
                    current = added;
                }
            }
        } while (current != document.get());

        misc(*document);
        if (!eof()) {
            fail(startsWith("<!") ? Error::NOT_SUPPORTED : Error::NOT_WELL_FORMED);
        }
        return document;
    }
};  //  end class Parser


//  The elements in document order, without recursion
template <typename Accept>
vector<const Node*> find_elements (const Node* root, const Accept& accept)
{
    vector<const Node*> rv, stack;
    if (root) stack.push_back(root);
    while (!stack.empty()) {
        const Node* node = stack.back();
        stack.pop_back();
        if (accept(*node)) rv.push_back(node);
        for (size_t i = node->children.size(); i > 0; i--) {
            const Node* child = node->children[i - 1].get();
            if (child->isElement()) stack.push_back(child);
        }
    }
    return rv;
}

}   //  end namespace


Document::Document (void)
    : m_Root(nullptr), m_Error(Error::OK), m_ErrorOffset(0)
{}

Error Document::parse (const uint8_t* data, const size_t size, const ParseMode mode, const size_t maxSize)
{
    m_Document.reset();
    m_Root = nullptr;
    m_ElementsById.clear();
    m_Error = Error::OK;
    m_ErrorOffset = 0;
    if (!data || (size == 0)) {
        m_Error = Error::NOT_WELL_FORMED;
        return m_Error;
    }
    if (size > maxSize) {
        m_Error = Error::TOO_BIG;
        return m_Error;
    }

    try {
        Parser parser(data, size, mode);
        const Node* root = nullptr;
        m_Document = parser.parse(&root);
        m_Root = root;
        for (const Node* node : find_elements(m_Root, [](const Node& it) { return !it.attributes.empty(); })) {
            for (const auto& it : node->attributes) {
                if ((it.local != "Id") && (it.local != "ID") && (it.local != "id")) continue;
                vector<const Node*>& elements = m_ElementsById[it.value];
                if (elements.empty() || (elements.back() != node)) elements.push_back(node);
            }
        }
    }
    catch (const ParseError& e) {
        m_Error = e.error;
        m_ErrorOffset = e.offset;
    }
    return m_Error;
}

const vector<const Node*>& Document::elementsById (const std::string& id) const
{
    static const vector<const Node*> NONE;
    const auto it = m_ElementsById.find(id);
    return (it != m_ElementsById.end()) ? it->second : NONE;
}

vector<const Node*> Document::elementsByName (const char* namespaceUri, const char* localName) const
{
    return find_elements(m_Root, [&](const Node& node) {
        return node.isNamed(namespaceUri, localName);
    });
}

const char* errorToStr (
        const Error error
)
{
    switch (error) {
    case Error::OK:                     return "OK";
    case Error::TOO_BIG:                return "TOO_BIG";
    case Error::TOO_DEEP:               return "TOO_DEEP";
    case Error::NOT_UTF8:               return "NOT_UTF8";
    case Error::NOT_WELL_FORMED:        return "NOT_WELL_FORMED";
    case Error::NOT_SUPPORTED:          return "NOT_SUPPORTED";
    case Error::NAMESPACE:              return "NAMESPACE";
    case Error::DUPLICATE_ATTRIBUTE:    return "DUPLICATE_ATTRIBUTE";
    case Error::DUPLICATE_ID:           return "DUPLICATE_ID";
    default:                            return "UNKNOWN";
    }
}


}   //  end namespace Xml

}   //  end namespace UapkiNS
