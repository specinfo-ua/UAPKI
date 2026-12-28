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

#ifndef UAPKI_NS_QUALIFICATION_H
#define UAPKI_NS_QUALIFICATION_H

#include "cer-store.h"
#include "xml-document.h"
#include <set>
#include <string>
#include <vector>


namespace UapkiNS {

namespace Qualification {


//  What a certificate says about its qualification: qcStatements (ETSI EN 319 412-5), the certificate policies
struct CertClaims {
    std::vector<std::string>
                statements;
    std::set<uint32_t>
                types;              //  QcType: 1 - signatures, 2 - seals, 3 - web site authentication
    std::set<std::string>
                policies;
    std::vector<std::string>
                keyPurposes;
    bool        isSeal;             //  for seals: by QcType or by the Ukrainian key purpose of a digital stamp
    bool        isCompliant;        //  QcCompliance
    bool        isOldUkrainian;     //  the policy of the qualified ("посилений") certificates before QcCompliance was used
    bool        hasQscd;            //  QcSSCD: the private key is in a qualified device
    bool        hasLegislation;     //  QcCClegislation: QcCompliance is by the law of the countries in legislations
    std::set<std::string>
                legislations;       //  as the territories of trusted lists

    CertClaims (void) : isSeal(false), isCompliant(false), isOldUkrainian(false), hasQscd(false), hasLegislation(false) {}

    int parse (const Cert::CerItem* cerItem);
};

//  What the trusted lists say about the certificate of a signer
struct ListedQualification {
    bool        isListed;           //  a CA of the path is in a trusted list
    bool        isConfirmed;        //  a qualified certificate, both when it was issued and at the time
    bool        isSeal;             //  confirmed: for seals, else for signatures
    bool        onQscd;             //  confirmed: the private key is in a qualified device
    bool        hasService;
    Cert::TrustService
                service;            //  the service that issues qualified certificates
    std::set<std::string>
                qualifiers;         //  the ones the list gives to this certificate
    std::string reason;             //  not confirmed: why, as QC-Sub-Status of ETSI TS 119 615
    uint64_t    msReasonTime;       //  and for what time: the given one or the one the certificate was issued at
    std::set<std::string>
                listIds;            //  the lists that have the CAs of the path

    ListedQualification (void) : isListed(false), isConfirmed(false), isSeal(false), onQscd(false), hasService(false), msReasonTime(0) {}
};

//  The country code of a certificate (ISO 3166-1) as the territory of a trusted list: in capital letters, "UK" for GB, "EL" for GR
//  (ETSI TS 119 612, 5.1.5; TS 119 615, PRO-4.4.4-01)
std::string territoryOfCountry (
    const std::string& country
);

//  ETSI TS 119 615, 4.4 and 4.5. pathToAnchor - from the certificate of the signer up to the trust anchor
void byTrustedLists (
    Cert::CerStore& cerStore,
    const std::vector<const Cert::CerItem*>& pathToAnchor,
    const CertClaims& claims,
    const uint64_t msTime,
    ListedQualification& result
);

enum class TsaQualification { NOT_LISTED, TSA, QTSA };

//  ETSI TS 119 615, 4.6.4: the time-stamping service of a trusted list the certificate is of - named by the certificate itself or
//  by a CA above it. QTSA - it is a qualified service at the time
TsaQualification ofTsa (
    Cert::CerStore& cerStore,
    const std::vector<const Cert::CerItem*>& pathToAnchor,
    const uint64_t msTime
);

//  The extensions of a service (ServiceInformationExtensions) for the period of its status. false - there is a critical
//  extension that is not known: the list has to be rejected (ETSI TS 119 612, annex B)
bool parseServiceExtensions (
    const Xml::Node* extensions,
    Cert::TrustService::Period& period
);
//  An extension of the scheme or of a provider: none of them is known
bool hasCriticalExtension (
    const Xml::Node* extensions
);


}   //  end namespace Qualification

}   //  end namespace UapkiNS


#endif
