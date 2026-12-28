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

#ifndef UAPKI_CRL_STORE_H
#define UAPKI_CRL_STORE_H

#include "cer-item.h"
#include "crl-item.h"
#include <functional>
#include <memory>
#include <unordered_map>


namespace UapkiNS {

struct DocumentStore;

namespace Crl {


class CrlStore {
    std::mutex  m_Mutex;
    CrlStore*   m_Base;         //  The store of a document: this one is of the session (see DocumentStore)
    std::vector<std::shared_ptr<DocumentStore>>
                m_Documents;    //  The recent documents of the session, held while the request works
    static const size_t DOWNLOAD_MUTEXES = 64;
    std::mutex  m_DownloadMutexes[DOWNLOAD_MUTEXES];    //  getDownloadMutex()
    std::unordered_map<std::string, uint64_t>
                m_UnreachableUris;  //  setUnreachable(), the time
    std::string m_Path;
    bool        m_UseDeltaCrl;
    std::vector<CrlItem*>
                m_Items;

public:
    CrlStore (
        CrlStore* base = nullptr
    );
    ~CrlStore (void);

    void setParams (
        const std::string& path,
        bool useDeltaCrl
    );

public:
    //  The group of functions that have lock_guard
    //  isKnownCa - the CRL is of a CA the application knows or trusts: a permanent one is written to the disk, the older CRLs of the series
    //  give way to it. Else (the CA is only in a document) it is only in memory: anybody can make a CRL with the name and the key
    //  identifier of a CA
    int addCrl (
        const ByteArray* baEncoded,
        const bool permanent,
        const bool isKnownCa,
        bool& isUnique,
        CrlItem** crlItem
    );
    int getCount (
        size_t& count
    );
    //  The CRLs known for the certificate, the newest first: of the issuer, of the segment of the certificate if the CRLs
    //  are segmented (see CrlItem::coversCert). isOwn - signed with the key that signed the certificate or obtained by the
    //  addresses of a certificate of this key; else - with the other keys of the issuer
    std::vector<CrlItem*> getCrls (
        const Cert::CerItem* cerSubject,
        const Type crlType,
        const bool isOwn
    );
    //  The CRL is downloaded from this address of the certificate
    void setObtainedFor (
        CrlItem* crlItem,
        const Cert::CerItem* cerSubject,
        const std::string& uri
    );
    //  A CRL of a CA that is only in the documents is not in the cache of the session. It is not downloaded for every document again: the one
    //  downloaded from the same address, if it meets the condition; false - none
    bool findDownloaded (
        const std::string& uri,
        const std::function<bool(const CrlItem&)>& isUsable,
        ByteArray** baEncoded
    );
    int getCrlByCrlId (
        const ByteArray* baCrlId,
        CrlItem** crlItem
    );
    int getCrlByIndex (
        const size_t index,
        CrlItem** crlItem
    );
    std::vector<CrlItem*> getCrlItems (void);
    int load (void);
    int removeCrl (
        const ByteArray* baCrlId,
        const bool permanent
    );
    //  The size of the CRLs of this store itself, encoded
    size_t getSize (void);
    //  The recent documents: their CRLs are found by the identifier (CRL_INFO) and by the address (findDownloaded)
    void setDocuments (
        const std::vector<std::shared_ptr<DocumentStore>>& documents
    );
    //  The request is processed
    void leaveSession (void);

public:
    //  One CRL of a key of a CA is downloaded at a time: the mutex of the key identifier, one of a fixed number
    std::mutex& getDownloadMutex(const ByteArray* authorityKeyId);
    //  An address of a CRL or of an OCSP responder that has not responded in the last minutes
    void setUnreachable (
        const std::string& uri
    );
    bool isUnreachable (
        const std::string& uri
    );
    //  The time the address did not respond at, 0 - it is not known as such
    uint64_t getUnreachableTime (
        const std::string& uri
    );
    bool useDeltaCrl (void) const {
        return m_Base ? m_Base->useDeltaCrl() : m_UseDeltaCrl;
    }

private:
    CrlItem* addItem (
        CrlItem* crlStoreItem
    );
    int loadDir (void);
    //  The other CRLs of the scope of crlItem: the older ones are obsolete (their files deleted), crlItem is
    //  obsolete if there is a newer one. The items stay in memory up to REMOVE_CRL (other threads may use them)
    void markObsolete (
        CrlItem* crlItem
    );
    int removeObsolete (void);
    void reset (void);

};  //  end class CrlStore


}   //  end namespace Crl

}   //  end namespace UapkiNS

#endif
