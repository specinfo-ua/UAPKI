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

#ifndef UAPKI_DOC_JSON_H
#define UAPKI_DOC_JSON_H


#include "cm-storage-proxy.h"
#include "doc-sign.h"
#include "doc-xades.h"
#include "parson.h"
#include "session.h"


namespace UapkiNS {

//  Parts of the requests that several methods have

//  The content: keyBytes (Base64), "file" or "ptr" with "size"; contentHasher has none if they are absent (verify.cpp)
int contentFromJson (
    JSON_Object* joContent,
    const char* keyBytes,
    ContentHasher& contentHasher
);
//  The data of an XML signature: one object (keyBytes) or "references" - several ones, every one with its "uri" (verify.cpp)
int xadesContentsFromJson (
    JSON_Object* joContents,
    const char* keyBytes,
    Xades::ExternalContents& contents
);
//  "validationPolicy" of VERIFY and INIT: the name of a policy, or an object with the values that differ from the policy
//  "basedOn"; without the field the policy is not changed (verify.cpp)
int validationPolicyFromJson (
    JSON_Object* joParams,
    Doc::Verify::ValidationPolicy& policy
);
//  "signatureFormat", "signerInfoIndex", "options" of AUGMENT_CMS and AUGMENT_XADES (augment-cms.cpp)
int augmentParamsFromJson (
    const LibraryConfig& config,
    JSON_Object* joParams,
    Doc::Augment::Params& params
);
//  "revocationFreshness" of the "options" of SIGN, of the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS, of AUGMENT_CMS
//  and AUGMENT_XADES: an integer of seconds from 0 to Doc::Verify::ValidationPolicy::REVOCATION_FRESHNESS_MAX; without the
//  field nothing is changed (sign.cpp)
int revocationFreshnessFromJson (
    JSON_Object* joOptions,
    bool& isGiven,
    uint32_t& freshness
);
//  "XAdES-B-B", "XAdES-B-T", "XAdES-B-LT", "XAdES-B-LTA" - as CADES_BES, CADES_T, CADES_B_LT, CADES_B_LTA; false - it
//  is not of XAdES (xades.cpp)
bool xadesFormatFromString (
    const std::string& str,
    SignatureFormat& signatureFormat
);
//  SIGN with a format of XAdES: the algorithms and the certificate are in sharedData (xades.cpp)
int signXades (
    CmStorageProxy& storage,
    Doc::Sign::SharedData& sharedData,
    JSON_Object* joParams,
    JSON_Object* joResult
);

}   //  end namespace UapkiNS


#endif
