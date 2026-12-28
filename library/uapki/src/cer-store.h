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

#ifndef UAPKI_CER_STORE_H
#define UAPKI_CER_STORE_H


#include "cer-item.h"
#include <atomic>
#include <functional>
#include <map>
#include <memory>


namespace UapkiNS {

struct DocumentStore;
class RecentDocuments;

namespace Cert {


//  A trusted list accepted by the library (ADD_TRUST_LIST, the lists read by INIT)
struct AcceptedTrustList {
    std::string listId;
    std::string type;
    std::string territory;
    std::string schemeName;             //  the name of the scheme and of its operator: in English if the list
    std::string schemeOperatorName;     //  has it, else the first one
    uint64_t    sequenceNumber;
    uint64_t    msIssued;
    uint64_t    msNextUpdate;       //  0 - the list has no next update (a closed list)
    std::vector<uint8_t>
                signerCertId;
    uint32_t    countCerts;
    uint32_t    countTrustedCerts;
    std::string fileName;               //  the list in the directory of the lists; empty - it is not kept there
    bool        isKnownVersion;         //  of the format (TSLVersionIdentifier)

    AcceptedTrustList (void)
        : sequenceNumber(0), msIssued(0), msNextUpdate(0), countCerts(0), countTrustedCerts(0), isKnownVersion(true)
    {}

    //  About the list itself: of ADD_TRUST_LIST and of the quality of a signature
    std::vector<std::string> warnings (void) const;
};


//  An address a trusted list is downloaded from (INIT, trustListCache.trustListUrls) and the last time it was asked
struct TrustListUpdate {
    enum class State {
        NONE,           //  the address was not asked yet
        UPDATED,        //  a list was downloaded and accepted
        NOT_MODIFIED,   //  the server has the list that is accepted
        FAILED          //  no answer, or the list of the answer is refused
    };

    //  An address is asked again 12 hours after an answer and an hour after a failure
    enum : uint64_t {
        CHECK_PERIOD_MS = 12 * 60 * 60 * 1000,
        RETRY_PERIOD_MS = 60 * 60 * 1000
    };

    std::string url;
    uint64_t    msCheckTime;        //  0 - the address was not asked yet
    State       state;
    int         errorCode;          //  FAILED: of the request or of ADD_TRUST_LIST
    std::string listId;             //  the list accepted from the address; empty - none
    std::string etag;               //  the validators of the answer that list came with (RFC 9110, 8.8.2, 8.8.3)
    std::string lastModified;

    TrustListUpdate (void) : msCheckTime(0), state(State::NONE), errorCode(RET_OK) {}

    //  The state as the API and the file of the directory name it
    const char* stateStr (void) const;

    uint64_t msNextCheck (void) const {
        return msCheckTime + ((state == State::FAILED) ? RETRY_PERIOD_MS : CHECK_PERIOD_MS);
    }
    //  The time has come, also when the clock was moved back behind the last time
    bool isDue (const uint64_t msNow) const {
        return (state == State::NONE) || (msNow < msCheckTime) || (msNow >= msNextCheck());
    }
};


//  The order the certificates with the name (the key identifier) of an issuer are tried in: the ones isFirst tells of, then of the
//  application, of CAs, the newest. What is asked of a certificate is asked once: another thread may change it meanwhile
void sortIssuers (
    std::vector<CerItem*>& issuers,
    const std::function<bool(const CerItem&)>& isFirst = nullptr
);


class CerStore {
    std::mutex  m_Mutex;
    std::string m_Path;
    std::string m_TrustListPath;
    std::vector<std::vector<uint8_t>>
                m_TrustListSigners;
    std::vector<CerItem*>
                m_Items;
    CerStore*   m_Overlay;
    CerStore*   m_Base;
    const uint64_t
                m_DocumentId;           //  not 0 - the store of a document (see DocumentStore)
    RecentDocuments*
                m_Recent;
    std::vector<std::shared_ptr<DocumentStore>>
                m_Documents;            //  the ones of m_Recent, held while this store is used
    //  The signatures already verified for the document, and how many of them failed (verifyOnce)
    std::map<std::string, int>
                m_Verified;
    size_t      m_CountFailed;
    //  The paths already looked for in the document (pathOnce): the certificate and the root asked for - the root found
    std::map<std::pair<const CerItem*, const CerItem*>, const CerItem*>
                m_Paths;
    //  The sequence number of every trusted list accepted (by the identifier of the list)
    std::map<std::string, uint64_t>
                m_TrustListSequences;
    //  The trusted lists accepted, the last version of every list (by the identifier of the list)
    std::map<std::string, AcceptedTrustList>
                m_AcceptedTrustLists;
    //  The addresses of the trusted lists, in the order of INIT
    std::vector<TrustListUpdate>
                m_TrustListUpdates;
    //  No address is due from the first time up to the second one; without addresses - never
    std::atomic<uint64_t>
                m_NoCheckFrom, m_NoCheckUntil;
    //  Held by the thread that asks the addresses
    std::mutex  m_TrustListUpdating;

    void replaceTrustServices (
        const std::string& listId,
        const std::vector<std::pair<CerItem*, TrustService>>& services,
        size_t& countTrusted
    );

public:
    CerStore (
        const uint64_t documentId = 0
    );
    //  A layered store owns nothing: lookups go to the overlay first, then to the shared base
    //  recentDocuments - their certificates are found by the identifier and as the issuers of one another
    CerStore (
        CerStore* overlay,
        CerStore* base,
        RecentDocuments* recentDocuments = nullptr
    );
    ~CerStore (void);

    void setParams (
        const std::string& path
    );
    //  The store the trusted lists belong to: of a layered store (a session with a shared memory) - the shared
    //  base, else the store itself. A list added by a session is applied to the shared certificates for every
    //  session; so the signers of lists, the accepted numbers and the directory of the lists are the ones of the
    //  shared memory too - a session cannot bring its own signer
    CerStore* trustListLayer (void) {
        return m_Base ? m_Base->trustListLayer() : this;
    }
    static const uint64_t ANY_DOCUMENT = UINT64_MAX;

public:
    struct AddedCerItem {
        int         errorCode;
        CerItem*    cerItem;
        bool        isUnique;
        AddedCerItem (
            CerItem* iCerItem = nullptr,
            const bool iIsUnique = false
        )
            : errorCode(RET_OK)
            , cerItem(iCerItem)
            , isUnique(iIsUnique)
        {}
    };  //  end struct AddedCerItem

    struct FilterListCerts {
        SmartBA     publicKeyBytes;
        VectorBA    subjectKeyIds;
        bool check (
            const CerItem* cerItem
        ) const;
    };  //  end struct FilterListCerts

    //  The group of functions that have lock_guard
    int addCerts (
        const bool trusted,
        const bool permanent,
        const VectorBA& vbaEncodedCerts,
        std::vector<AddedCerItem>& addedCerItems
    );
    std::vector<CerItem*> getCerItems (
        const FilterListCerts& filter
    );
    int getCertByCertId (
        const ByteArray* baCertId,
        CerItem** cerItem
    );
    int getCertByEncoded (
        const ByteArray* baEncoded,
        CerItem** cerItem
    );
    int getCertByIndex (
        const size_t index,
        CerItem** cerItem
    );
    int getCertByIssuerAndSN (
        const ByteArray* baIssuerAndSN,
        CerItem** cerItem
    );
    int getCertByIssuerAndSN (
        const ByteArray* baIssuer,
        const ByteArray* baSerialNumber,
        CerItem** cerItem
    );
    int getCertByKeyId (
        const ByteArray* baKeyId,
        CerItem** cerItem
    );
    int getCertBySID (
        const ByteArray* baSID,
        CerItem** cerItem
    );
    int getCertBySPKI (
        const ByteArray* baSPKI,
        CerItem** cerItem
    );
    int getCertBySubject (
        const ByteArray* baSubject,
        CerItem** cerItem
    );
    int getChainCerts (
        const CerItem* cerSubject,
        std::vector<CerItem*>& chainCerts
    );
    int getChainCerts (
        const CerItem* cerSubject,
        std::vector<CerItem*>& chainCerts,
        const ByteArray** baIssuerKeyId
    );
    //  Another path when the one of getChainCerts() - by the newest certificate of every issuer - does not lead to a trust
    //  anchor: a CA may have several certificates of one key (renewed, cross-certified), all of them are tried
    //  (ETSI EN 319 102-1, 5.2.6.4, step 2; RFC 4158). chainCerts - the issuers up to the first certificate isAnchor
    //  accepts; isValid - what is required of the path (nullptr - nothing); isStopped - the search ended at its limit
    //  of steps: a path that is not found may exist
    bool findChainCerts (
        const CerItem* cerSubject,
        const std::function<bool(const CerItem&)>& isAnchor,
        const std::function<bool(const std::vector<CerItem*>&)>& isValid,
        std::vector<CerItem*>& chainCerts,
        bool* isStopped = nullptr
    );
    int getCount (
        size_t& count
    );
    int getCount (
        size_t& count,
        size_t& countTrusted
    );
    //  All certificates with the key identifier (overlay and base); documentId - also the ones that came with this document
    void getCertsByKeyId (
        const ByteArray* baKeyId,
        std::vector<CerItem*>& cerItems,
        const uint64_t documentId = 0
    );
    //  All certificates with the subject name (overlay and base)
    void getCertsBySubject (
        const ByteArray* baSubject,
        std::vector<CerItem*>& cerItems,
        const uint64_t documentId = 0
    );
    //  All certificates the identifier of a signer (SignerIdentifier) fits: it is not protected by the signature, and the issuer
    //  and the serial number are written by the one who makes a certificate (overlay and base)
    void getCertsBySID (
        const ByteArray* baSID,
        std::vector<CerItem*>& cerItems
    );
    //  All certificates that meet the condition (overlay and base); it must not call the store
    void getCertsIf (
        const std::function<bool(const CerItem&)>& isWanted,
        std::vector<CerItem*>& cerItems
    );
    int getIssuerCert (
        CerItem* cerSubject,
        CerItem** cerIssuer,
        bool& isSelfSigned
    );
    int load (void);
    //  A trusted list is accepted (ADD_TRUST_LIST): its sequence number must not be less than the one accepted
    //  before (a protection against a replay of an old list) - else RET_UAPKI_TRUST_LIST_OBSOLETE. The numbers are
    //  kept in the directory of the trusted lists (else of the store), when there is one. Then the services of the
    //  list replace the ones this list gave before: services - the certificates (not added if absent, see addCerts)
    //  with their services. storeName is not empty: the accepted list is kept in the directory of the trusted lists
    //  under this file name (the last version of every list; INIT reads them again), trustList.fileName - its full name.
    //  The list, its file and its services change together: REMOVE_TRUST_LIST of another thread sees all or nothing
    int applyTrustList (
        AcceptedTrustList& trustList,
        const std::vector<std::pair<CerItem*, TrustService>>& services,
        const ByteArray* baList,
        const std::string& storeName
    );
    //  REMOVE_TRUST_LIST: the certificates lose the services (and the trust) this list gave them, its file is deleted. The
    //  sequence number stays: an older version of the list is not accepted later either
    int removeTrustList (
        const std::string& listId
    );
    //  The directory of the trusted lists (INIT, trustListCache.path), with the separator at the end; empty - none
    void setTrustListPath (
        const std::string& path
    );
    std::string getTrustListPath (void);
    //  The certificates that sign trusted lists (INIT, trustListCache.trustListSignerCerts), encoded. A trust of its own
    //  kind: such a certificate is not a trusted certificate of a certification path, and a trusted certificate
    //  of the store is not a signer of trusted lists
    void setTrustListSigners (
        const std::vector<std::vector<uint8_t>>& encodedCerts
    );
    bool isTrustListSigner (
        const ByteArray* baEncodedCert
    );
    //  The trusted lists accepted: the last version of every list
    std::vector<AcceptedTrustList> getAcceptedTrustLists (void);
    //  The files of the lists kept in the directory (full names)
    int getStoredTrustLists (
        std::vector<std::string>& fileNames
    );
    //  The addresses the trusted lists are downloaded from (INIT, trustListCache.trustListUrls). When each of them was
    //  asked last is read from the directory of the trusted lists: a process that lives for one request does not ask the
    //  servers at every start. A file that is not read, a line of it that is not understood, or one of a list that is
    //  not accepted (so the lists of the directory are read before this call) means the address is due
    void setTrustListUrls (
        const std::vector<std::string>& urls
    );
    std::vector<TrustListUpdate> getTrustListUpdates (void);
    //  The outcome of asking an address: kept in memory and in the directory of the trusted lists (a temporary file and
    //  a rename, under the lock of the directory)
    void setTrustListUpdate (
        const TrustListUpdate& update
    );
    //  The stores this one is made of that keep trusted lists (of the session, of the shared memory) and have an address
    //  that is due: two numbers are compared for each store
    void getDueTrustListLayers (
        const uint64_t msNow,
        std::vector<CerStore*>& layers
    );
    //  One thread asks the addresses, the others go on with the lists that are there
    std::mutex& trustListUpdating (void) {
        return m_TrustListUpdating;
    }
    int removeCert (
        CerItem* cerSubject,
        const bool permanent
    );
    int removeMarkedCerts (void);
    //  The size of the certificates of this store itself, encoded
    size_t getSize (void);
    //  A signature on an object (its identifier - a hash) by the key of a signer. In a layered store of a document every pair is verified once, and
    //  the certificates of the document are not tried any more after MAX_FAILED signatures that do not fit: a document may have
    //  hundreds of certificates that only pretend to be of a CA
    int verifyOnce (
        const ByteArray* baObjectId,
        const CerItem& cerSigner,
        const std::function<int(void)>& verify
    );
    //  The certificate is signed with the key of the issuer
    bool isSignedBy (
        const CerItem& cerSubject,
        const CerItem& cerIssuer
    );
    //  The root of a path of a certificate: cerRoot - the root the path is to lead to, nullptr - any; find looks for the path
    //  and gives its root, nullptr - there is none. In a layered store of a document every path is looked for once: each CRL of
    //  the document asks for the same paths, and a search that finds nothing is the longest one. A certificate added to
    //  the store makes the paths be looked for again
    const CerItem* pathOnce (
        const CerItem* cerSubject,
        const CerItem* cerRoot,
        const std::function<const CerItem*(void)>& find
    );

private:
    //  The layered store of a session: a certificate of the session that is not trusted gives way to the same certificate
    //  of the shared memory - the trust and the services of a trusted list are with that one. The store of a document
    //  returns the certificate as it is: the certificates of the session are not kept there
    CerItem* sharedCopy (
        CerItem* cerItem
    );
    //  The certificates found in the session, from the place first: without the ones that give way (sharedCopy)
    void dropShared (
        std::vector<CerItem*>& cerItems,
        const size_t first
    );
    //  addItem - added unique item, return new-item or exists-item
    CerItem* addItem (
        CerItem* cerItem
    );
    //  The recent documents of the store: one, or all (ANY_DOCUMENT)
    void ofDocuments (
        const uint64_t documentId,
        const std::function<void(CerStore&)>& use
    );
    int loadDir (void);
    void loadBundle (
        const std::string& fileName
    );
    void reset (void);
    //  m_NoCheckFrom and m_NoCheckUntil by m_TrustListUpdates
    void setNoCheckTime (void);

public:
    void saveStatToLog (
        const std::string& message
    );

};  //  end class CerStore


}   //  end namespace Cert

}   //  end namespace UapkiNS


#endif
