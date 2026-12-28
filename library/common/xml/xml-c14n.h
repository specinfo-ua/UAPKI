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

#ifndef UAPKI_XML_C14N_H
#define UAPKI_XML_C14N_H


#include "xml-document.h"


namespace UapkiNS {

namespace Xml {

//  Canonical XML 1.0 (https://www.w3.org/TR/2001/REC-xml-c14n-20010315), Canonical XML 1.1
//  (https://www.w3.org/TR/xml-c14n11/) and Exclusive XML Canonicalization 1.0 (https://www.w3.org/TR/xml-exc-c14n/)

enum class C14nMethod : uint32_t {
    INCLUSIVE_10    = 0,
    INCLUSIVE_11    = 1,
    EXCLUSIVE       = 2
};

struct C14nAlgorithm {
    C14nMethod  method;
    bool        withComments;
    //  EXCLUSIVE: InclusiveNamespaces PrefixList, the default namespace (#default) is the empty prefix
    std::vector<std::string>
                inclusivePrefixes;

    C14nAlgorithm (const C14nMethod iMethod = C14nMethod::EXCLUSIVE, const bool iWithComments = false)
        : method(iMethod), withComments(iWithComments) {}

    //  false - it is not an identifier of a canonicalization algorithm
    bool setUri (const std::string& uri);
};

extern const char* URI_C14N_10;
extern const char* URI_C14N_11;
extern const char* URI_C14N_EXCLUSIVE;

//  A part of a document: an element or the whole document with all it has, except the excluded elements
struct NodeSet {
    const Node* apex;
    std::vector<const Node*>
                excluded;
    //  Every element with this name is excluded, wherever it is; nullptr - none
    const char* excludedNamespace;
    const char* excludedName;
    bool        withComments;   //  the comments are in the node-set

    NodeSet (const Node* iApex = nullptr, const bool iWithComments = false)
        : apex(iApex), excludedNamespace(nullptr), excludedName(nullptr), withComments(iWithComments) {}

    bool isExcludedByName (const Node& node) const {
        return excludedName && node.isNamed(excludedNamespace, excludedName);
    }
    //  Nothing is left: the apex is in an element that is excluded by its name
    bool isEmpty (void) const;
};

//  What the canonicalizations of a document may do yet, in octets: the ones written, the steps through the nodes, the attributes and the
//  namespaces. A small document may take a lot of both. Exceeded - Error::TOO_BIG, and nothing is left for the next ones
struct Budget {
    uint64_t    left;
    uint64_t    maxOutput;      //  of one canonical form: it is in the memory

    Budget (void) : left(UINT64_MAX), maxOutput(UINT64_MAX) {}

    bool spend (const uint64_t size) {
        left = (size <= left) ? (left - size) : 0;
        return (left > 0);
    }
};

//  The canonical form. NAMESPACE - a relative namespace URI (the specification requires a failure);
//  NOT_SUPPORTED - Canonical XML 1.1 of an element that inherits xml:base
Error canonicalize (
    const NodeSet& nodeSet,
    const C14nAlgorithm& algorithm,
    std::string& canonical,
    Budget* budget = nullptr
);

//  The octets of character data and of an attribute value in quotation marks, as in the canonical form
void escapeText (
    const std::string& text,
    std::string& out
);
void escapeAttribute (
    const std::string& value,
    std::string& out
);

}   //  end namespace Xml

}   //  end namespace UapkiNS


#endif
