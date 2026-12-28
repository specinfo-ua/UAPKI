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

#ifndef UAPKI_DOC_XADES_H
#define UAPKI_DOC_XADES_H


#include "cms-augment.h"
#include "xades-builder.h"


namespace UapkiNS {

namespace Doc {

//  XAdES signatures: the creation with a content time-stamp, the augmentation (ETSI EN 319 102-1, 4.3.3 - 4.3.5;
//  ETSI EN 319 132-1). One code for SIGN, BUILD_XADES_2PASS and AUGMENT_XADES

struct XadesTimes {
    uint64_t    contentTimeStamp;
    uint64_t    signatureTimeStamp;
    uint64_t    archiveTimeStamp;

    XadesTimes (void) : contentTimeStamp(0), signatureTimeStamp(0), archiveTimeStamp(0) {}
};

//  The document with a signature without its value; baSignedInfo - what is to be signed. The signatures the document
//  has must stay valid, else RET_UAPKI_NOT_ALLOWED
int createXades (
    LibraryConfig* libConfig,
    Cert::CerStore* cerStore,
    Crl::CrlStore* crlStore,
    const Xades::SignatureParams& params,
    const Xades::ExternalContents& contents,
    const Cert::CerItem* cerSigner,
    const bool includeContentTimeStamp,
    std::string& id,
    std::string& document,
    ByteArray** baSignedInfo,
    XadesTimes& times
);

//  XAdES-B-T, XAdES-B-LT, XAdES-B-LTA (params.signatureFormat - CADES_T, CADES_B_LT, CADES_B_LTA) of the signature
//  params.signerInfoIndex or of all of them; joResult (optional) - "signatureInfos" with the result of the validation
int augmentXades (
    LibraryConfig* libConfig,
    Cert::CerStore* cerStore,
    Crl::CrlStore* crlStore,
    std::string& document,
    const Xades::ExternalContents& contents,
    const Augment::Params& params,
    XadesTimes& times,
    std::vector<std::string>& warnings,
    JSON_Object* joResult
);

}   //  end namespace Doc

}   //  end namespace UapkiNS


#endif
