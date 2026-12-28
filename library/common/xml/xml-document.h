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

#ifndef UAPKI_XML_DOCUMENT_H
#define UAPKI_XML_DOCUMENT_H


#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>


namespace UapkiNS {

namespace Xml {

//  A reader of signed XML documents. Two modes:
//  - TRUST_LIST, for trusted lists: only what has one meaning for every XML processor - UTF-8, elements, attributes,
//    namespaces, character data, the five predefined entities and character references. Processing instructions and
//    CDATA sections are refused, as are duplicate Id values. A comment is accepted and dropped only where it cannot
//    split a value: outside the root element, or among the children of an element without character data other than
//    white space;
//  - GENERAL, for the documents that are signed: also comments, processing instructions and CDATA sections, UTF-8 or
//    windows-1251, US-ASCII as UTF-8. An identifier used twice is an error only for a reference to it (elementsById).
//  A document type declaration and entity declarations are refused in both: what is canonicalized (signed) and what
//  is read from the same tree cannot differ, and nothing is loaded from outside.

enum class ParseMode : uint32_t {
    TRUST_LIST = 0,
    GENERAL    = 1
};

enum class Error : uint32_t {
    OK = 0,
    TOO_BIG,                //  the document is larger than the limit or has more nodes than the limit
    TOO_DEEP,               //  the nesting of elements exceeds the limit
    NOT_UTF8,               //  not the encoding of the document, or a character XML does not allow
    NOT_WELL_FORMED,        //  the syntax of XML
    NOT_SUPPORTED,          //  a construct this reader refuses (DOCTYPE, an entity, an encoding...)
    NAMESPACE,              //  a prefix that is not declared, or a declaration that is not allowed
    DUPLICATE_ATTRIBUTE,
    DUPLICATE_ID
};

enum class NodeType : uint32_t {
    DOCUMENT = 0,           //  the parent of the root element and of the comments and instructions around it
    ELEMENT,
    TEXT,                   //  character data, CDATA sections included: consecutive ones are one node
    COMMENT,
    INSTRUCTION             //  local - the target, text - the data
};

struct Attribute {
    std::string prefix;
    std::string local;
    std::string nsUri;      //  empty for an attribute without a prefix
    std::string value;
};

struct NsDeclaration {
    std::string prefix;     //  empty - the default namespace
    std::string uri;        //  empty - no default namespace (xmlns="")
};

//  Where an element is in the octets of the document
struct Position {
    size_t      start;          //  '<' of the start-tag
    size_t      contentStart;   //  after the start-tag
    size_t      contentEnd;     //  '<' of the end-tag
    size_t      end;            //  after the element
    bool        emptyTag;       //  <name/>: no content and no end-tag

    Position (void) : start(0), contentStart(0), contentEnd(0), end(0), emptyTag(false) {}
};

struct Node {
    NodeType    type;
    Node*       parent;
    //  Element
    std::string prefix;
    std::string local;
    std::string nsUri;      //  the namespace of the element (the default namespace for a name without a prefix)
    std::vector<Attribute>
                attributes; //  without namespace declarations
    std::vector<NsDeclaration>
                nsDeclarations; //  of the start-tag of this element
    std::vector<std::unique_ptr<Node>>
                children;
    Position    position;
    //  Character data, comment, instruction
    std::string text;

    explicit Node (const NodeType iType, Node* iParent = nullptr) : type(iType), parent(iParent) {}

    bool isElement (void) const { return (type == NodeType::ELEMENT); }
    bool isNamed (const char* namespaceUri, const char* localName) const {
        return isElement() && (local == localName) && (nsUri == namespaceUri);
    }
    //  The value of an attribute without a prefix; nullptr if absent
    const std::string* attribute (const char* localName) const;
    //  The first child element with the name; nullptr if absent
    const Node* child (const char* namespaceUri, const char* localName) const;
    std::vector<const Node*> childElements (const char* namespaceUri, const char* localName) const;
    //  The character data of the element, without the comments and processing instructions among them; false if it
    //  has a child element
    bool textContent (std::string& value) const;
    //  The namespace a prefix is bound to at the element (empty prefix - the default one); nullptr if none
    const std::string* namespaceOf (const std::string& nsPrefix) const;
    //  The node is the ancestor or a descendant of it
    bool contains (const Node* node) const;
};

class Document {
    std::unique_ptr<Node>
                m_Document;
    const Node* m_Root;
    std::map<std::string, std::vector<const Node*>>
                m_ElementsById; //  by the attributes Id, ID, id
    Error       m_Error;
    size_t      m_ErrorOffset;

public:
    static const size_t MAX_SIZE_DEFAULT = 64 * 1024 * 1024;
    static const size_t MAX_DEPTH_STRICT = 64;
    static const size_t MAX_DEPTH_GENERAL = 256;
    //  The nodes of the tree of a trusted list (elements, character data, comments): these and one more for every
    //  16 octets of the list. A node takes about 250 octets of memory, however small it is in the document
    static const size_t MAX_NODES_STRICT = 256 * 1024;

    Document (void);

    Error parse (
        const uint8_t* data,
        const size_t size,
        const ParseMode mode = ParseMode::TRUST_LIST,
        const size_t maxSize = MAX_SIZE_DEFAULT
    );
    //  The root element; nullptr if the document is not parsed
    const Node* root (void) const { return m_Root; }
    //  The node of the whole document
    const Node* document (void) const { return m_Document.get(); }
    Error error (void) const { return m_Error; }
    //  The offset in the document where the error was met
    size_t errorOffset (void) const { return m_ErrorOffset; }

    //  The elements with an identifier of the value: an attribute with the local name Id, ID or id (xml:id, wsu:Id).
    //  A reference is to be resolved only when it is one element
    const std::vector<const Node*>& elementsById (const std::string& id) const;
    //  All the elements with the name, in document order
    std::vector<const Node*> elementsByName (const char* namespaceUri, const char* localName) const;
};

const char* errorToStr (
    const Error error
);

}   //  end namespace Xml

}   //  end namespace UapkiNS


#endif
