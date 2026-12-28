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

#ifndef UAPKI_DOCUMENT_STORE_H
#define UAPKI_DOCUMENT_STORE_H


#include "cer-store.h"
#include "crl-store.h"
#include <deque>
#include <memory>
#include <mutex>
#include <vector>


namespace UapkiNS {


//  The certificates and the CRLs that came with the documents of one request (VERIFY, AUGMENT_CMS, VERIFY_CERT...) and with the OCSP responses to it. They
//  are apart from the ones of the application: anybody can put into a document a certificate with the name and the key identifier of
//  a CA, it must not take part in the verification of another document
struct DocumentStore {
    const uint64_t  id;
    Cert::CerStore  certs;
    Crl::CrlStore   crls;

    //  baseCrls - the store of the session: the CRLs of a document are over it
    explicit DocumentStore (
        Crl::CrlStore* baseCrls
    );

    size_t getSize (void) {
        return certs.getSize() + crls.getSize();
    }

};  //  end struct DocumentStore


//  The last documents of a session: after VERIFY the application asks for the certificates and the CRLs of its report by their identifiers (CERT_INFO,
//  GET_CERT, VERIFY_CERT, CRL_INFO). The oldest ones give way to the new ones. A document that is used by another thread is freed when it is not
//  needed there any more
class RecentDocuments {
    std::mutex  m_Mutex;
    std::deque<std::shared_ptr<DocumentStore>>
                m_Items;
    size_t      m_Size;

public:
    RecentDocuments (void);

    void add (
        const std::shared_ptr<DocumentStore>& document
    );
    std::vector<std::shared_ptr<DocumentStore>> list (void);
    void remove (
        const uint64_t id
    );
    void clear (void);

};  //  end class RecentDocuments


}   //  end namespace UapkiNS


#endif
