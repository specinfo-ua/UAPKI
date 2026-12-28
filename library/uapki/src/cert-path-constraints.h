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

#ifndef UAPKI_NS_CERT_PATH_CONSTRAINTS_H
#define UAPKI_NS_CERT_PATH_CONSTRAINTS_H


#include "cer-item.h"
#include <string>
#include <vector>


namespace UapkiNS {

namespace CertValidator {


enum class PathConstraint : uint32_t {
    NONE        = 0,
    NAMES       = 1,    //  RFC 5280, 4.2.1.10: a name of a certificate is outside the name constraints of a CA above it
    POLICIES    = 2     //  RFC 5280, 4.2.1.5, 4.2.1.11, 4.2.1.14: no valid policy when a CA requires one
};  //  end enum PathConstraint

//  Two names (Name in DER) are the same: RFC 5280, 7.1 - without the case, the kind of the character strings and extra spaces
bool sameName (
    const ByteArray* baName1,
    const ByteArray* baName2
);

//  The same comparison of two texts (UTF-8)
bool sameText (
    const std::string& text1,
    const std::string& text2
);

//  The constraints a CA certificate puts on the certificates below it: nameConstraints, policyConstraints,
//  policyMappings and inhibitAnyPolicy (RFC 5280, 6.1; any policy is acceptable for the user). path - from the
//  certificate issued by the trust anchor to the end certificate; the anchor itself is not a part of the path
PathConstraint checkPathConstraints (
    const std::vector<const Cert::CerItem*>& path
);


}   //  end namespace CertValidator

}   //  end namespace UapkiNS


#endif
