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

#define FILE_MARKER "uapki/src/cer-store.cpp"

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <string.h>
#include "cer-store.h"
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <thread>
#include <sstream>
#include <set>
#include <tuple>
#ifdef _WIN32
#include <process.h>
#define getpid _getpid
#else
#include <unistd.h>
#endif
#include "ba-utils.h"
#include "cert-path-constraints.h"
#include "crl-item.h"
#include "dirent-internal.h"
#include "document-store.h"
#include "dstu-ns.h"
#include "extension-helper.h"
#include "macros-internal.h"
#include "oids.h"
#include "path-lock.h"
#include "signeddata-helper.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


namespace UapkiNS {

namespace Cert {

static bool set_ceritem_by_notbefore_internal (
        CerItem** cerItemActual,
        const CerItem* cerItemNew
)
{
    if (cerItemNew->isUniqueKeyId()) {
        // one cert - to break (return true)
        *cerItemActual = (CerItem*)cerItemNew;
        return true;
    }

    // few certs - to continue search (return false)
    if (*cerItemActual == nullptr) {
        *cerItemActual = (CerItem*)cerItemNew;
    }
    else {
        if (cerItemNew->getNotBefore() > (*cerItemActual)->getNotBefore()) {
            *cerItemActual = (CerItem*)cerItemNew;
        }
    }
    return false;
}

static int get_cert_by_keyid_internal (
        const vector<CerItem*>& cerItems,
        const ByteArray* baKeyId,
        CerItem** cerItem
)
{
    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto& it : cerItems) {
        if (ba_cmp(baKeyId, it->getKeyId()) == 0) {
            ret = RET_OK;
            if (set_ceritem_by_notbefore_internal(cerItem, it)) {
                break;
            }
        }
    }
    return ret;
}


CerStore::CerStore (
        const uint64_t documentId
)
    : m_Overlay(nullptr)
    , m_Base(nullptr)
    , m_DocumentId(documentId)
    , m_Recent(nullptr)
    , m_CountFailed(0)
    , m_NoCheckFrom(0)
    , m_NoCheckUntil(UINT64_MAX)
{
}

CerStore::CerStore (
        CerStore* overlay,
        CerStore* base,
        RecentDocuments* recentDocuments
)
    : m_Overlay(overlay)
    , m_Base(base)
    , m_DocumentId(overlay->m_DocumentId)
    , m_Recent(recentDocuments)
    , m_Documents(recentDocuments ? recentDocuments->list() : vector<shared_ptr<DocumentStore>>())
    , m_CountFailed(0)
    , m_NoCheckFrom(0)
    , m_NoCheckUntil(UINT64_MAX)
{
}

void CerStore::ofDocuments (
        const uint64_t documentId,
        const std::function<void(CerStore&)>& use
)
{
    if (documentId == 0) return;
    for (const auto& it : m_Documents) {
        if ((documentId == ANY_DOCUMENT) || (documentId == it->id)) use(it->certs);
    }
}

CerStore::~CerStore (void)
{
    reset();
}

void CerStore::setParams (
        const string& path
)
{
    if (m_Overlay) return m_Overlay->setParams(path);

    m_Path = path;
}

int CerStore::addCerts (
        const bool trusted,
        const bool permanent,
        const VectorBA& vbaEncodedCerts,
        vector<AddedCerItem>& addedCerItems
)
{
    if (m_Overlay) {
        if (permanent) {
            //  A new certificate may complete a path that was not found (pathOnce)
            m_Paths.clear();
            return m_Base->addCerts(trusted, permanent, vbaEncodedCerts, addedCerItems);
        }

        //  Certificates the shared base already holds are reported from there, only unknown ones enter the overlay
        addedCerItems.assign(vbaEncodedCerts.size(), AddedCerItem());
        VectorBA vba_unknown;
        vector<size_t> idx_unknown;
        for (size_t i = 0; i < vbaEncodedCerts.size(); i++) {
            CerItem* cer_item = nullptr;
            if (m_Overlay->getCertByEncoded(vbaEncodedCerts[i], &cer_item) == RET_OK) {
                addedCerItems[i].cerItem = sharedCopy(cer_item);
            }
            else if (m_Base->getCertByEncoded(vbaEncodedCerts[i], &cer_item) == RET_OK) {
                addedCerItems[i].cerItem = cer_item;
            }
            else {
                vba_unknown.push_back(vbaEncodedCerts[i]);
                idx_unknown.push_back(i);
            }
        }

        int ret = RET_OK;
        if (!vba_unknown.empty()) {
            m_Paths.clear();
            vector<AddedCerItem> added_unknown;
            ret = m_Overlay->addCerts(trusted, permanent, vba_unknown, added_unknown);
            for (size_t i = 0; (ret == RET_OK) && (i < added_unknown.size()); i++) {
                addedCerItems[idx_unknown[i]] = added_unknown[i];
            }
        }
        vba_unknown.clear();
        return ret;
    }

    if (vbaEncodedCerts.empty()) return RET_OK;

    addedCerItems.assign(vbaEncodedCerts.size(), AddedCerItem());
    std::vector<bool> parsed(vbaEncodedCerts.size(), false);
    // Parse only new certificates, outside the store lock. ApiGate keeps
    // returned items alive; addItem below resolves concurrent insertions.
    for (size_t i = 0; i < vbaEncodedCerts.size(); i++) {
        AddedCerItem& item = addedCerItems[i];
        if (getCertByEncoded(vbaEncodedCerts[i], &item.cerItem) == RET_OK) continue;
        item.errorCode = parseCert(vbaEncodedCerts[i], &item.cerItem);
        parsed[i] = (item.errorCode == RET_OK);
    }

    lock_guard<mutex> lock(m_Mutex);
    for (size_t i = 0; i < addedCerItems.size(); i++) {
        AddedCerItem& it = addedCerItems[i];
        if ((it.errorCode != RET_OK) || !it.cerItem) continue;

        if (parsed[i]) {
            CerItem* added_ceritem = addItem(it.cerItem);
            it.isUnique = (it.cerItem == added_ceritem);
            if (it.isUnique) {
                it.cerItem->setTrusted(trusted);
                it.cerItem->markToRemove(!trusted && !permanent);
                it.cerItem->setDocumentId(m_DocumentId);
                continue;
            }
            //  Delete parsed CerItem and set existing CerItem
            delete it.cerItem;
            it.cerItem = added_ceritem;
        }

        //  The certificate is already in the store: a permanent addition keeps a temporary one
        if (permanent) {
            it.cerItem->markToRemove(false);
        }
    }

    if (permanent && !m_Path.empty()) {
        for (auto& it : addedCerItems) {
            //  A new certificate or one that was temporary (not saved yet)
            if ((it.errorCode == RET_OK) && it.cerItem && it.cerItem->getFileName().empty()) {
                CerItem& cer_item = *it.cerItem;
                if (cer_item.setFileName(cer_item.generateFileName())) {
                    const string s_fullpath = m_Path + cer_item.getFileName();
                    it.errorCode = ba_to_file(cer_item.getEncoded(), s_fullpath.c_str());
                }
                else {
                    it.errorCode = RET_UAPKI_GENERAL_ERROR;
                }
            }
        }
    }

    return RET_OK;
}

vector<CerItem*> CerStore::getCerItems (
        const FilterListCerts& filter
)
{
    if (m_Overlay) {
        vector<CerItem*> rv_listcerts = m_Overlay->getCerItems(filter);
        for (auto& it : m_Base->getCerItems(filter)) {
            bool is_present = false;
            for (const auto& it_overlay : rv_listcerts) {
                if (ba_cmp(it->getCertId(), it_overlay->getCertId()) == RET_OK) {
                    is_present = true;
                    break;
                }
            }
            if (!is_present) {
                rv_listcerts.push_back(it);
            }
        }
        return rv_listcerts;
    }

    lock_guard<mutex> lock(m_Mutex);

    vector<CerItem*> rv_listcerts;
    rv_listcerts.reserve(m_Items.size());
    for (auto& it : m_Items) {
        if (filter.check(it)) {
            rv_listcerts.push_back(it);
        }
    }

    return rv_listcerts;
}

CerItem* CerStore::sharedCopy (
        CerItem* cerItem
)
{
    if (m_DocumentId != 0) return cerItem;

    CerItem* cer_base = nullptr;
    const bool is_found = !cerItem->isTrusted() && (m_Base->getCertByCertId(cerItem->getCertId(), &cer_base) == RET_OK);
    return is_found ? cer_base : cerItem;
}

void CerStore::dropShared (
        vector<CerItem*>& cerItems,
        const size_t first
)
{
    cerItems.erase(std::remove_if(cerItems.begin() + first, cerItems.end(), [this](CerItem* it) {
        return (sharedCopy(it) != it);
    }), cerItems.end());
}

int CerStore::getCertByCertId (
        const ByteArray* baCertId,
        CerItem** cerItem
)
{
    if (m_Overlay) {
        int ret = m_Overlay->getCertByCertId(baCertId, cerItem);
        if (ret == RET_OK) {
            *cerItem = sharedCopy(*cerItem);
        }
        if (ret == RET_UAPKI_CERT_NOT_FOUND) {
            ret = m_Base->getCertByCertId(baCertId, cerItem);
        }
        ofDocuments(ANY_DOCUMENT, [&ret, baCertId, cerItem](CerStore& certs) {
            if (ret == RET_UAPKI_CERT_NOT_FOUND) ret = certs.getCertByCertId(baCertId, cerItem);
        });
        return ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto& it : m_Items) {
        if (ba_cmp(baCertId, it->getCertId()) == RET_OK) {
            *cerItem = it;
            ret = RET_OK;
            break;
        }
    }
    return ret;
}

int CerStore::getCertByEncoded (
        const ByteArray* baEncoded,
        CerItem** cerItem
)
{
    if (m_Overlay) {
        int ret = m_Overlay->getCertByEncoded(baEncoded, cerItem);
        if (ret == RET_OK) {
            *cerItem = sharedCopy(*cerItem);
        }
        if (ret == RET_UAPKI_CERT_NOT_FOUND) {
            ret = m_Base->getCertByEncoded(baEncoded, cerItem);
        }
        ofDocuments(ANY_DOCUMENT, [&ret, baEncoded, cerItem](CerStore& certs) {
            if (ret == RET_UAPKI_CERT_NOT_FOUND) ret = certs.getCertByEncoded(baEncoded, cerItem);
        });
        return ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto& it : m_Items) {
        if (ba_cmp(baEncoded, it->getEncoded()) == RET_OK) {
            *cerItem = it;
            ret = RET_OK;
            break;
        }
    }
    return ret;
}

int CerStore::getCertByIndex (
        const size_t index,
        CerItem** cerItem
)
{
    if (m_Overlay) {
        size_t count_overlay = 0;
        (void)m_Overlay->getCount(count_overlay);
        return (index < count_overlay)
            ? m_Overlay->getCertByIndex(index, cerItem)
            : m_Base->getCertByIndex(index - count_overlay, cerItem);
    }

    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    if (index < m_Items.size()) {
        *cerItem = m_Items[index];
        ret = RET_OK;
    }
    return ret;
}

int CerStore::getCertByIssuerAndSN (
        const ByteArray* baIssuerAndSN,
        CerItem** cerItem
)
{
    //  Note: Use implicit lock_guard, see: getCertByIssuerAndSN()
    SmartBA sba_issuer, sba_serialnumber;
    int ret = parseIssuerAndSN(baIssuerAndSN, &sba_issuer, &sba_serialnumber);
    if (ret == RET_OK) {
        ret = getCertByIssuerAndSN(sba_issuer.get(), sba_serialnumber.get(), cerItem);
    }
    return ret;
}

int CerStore::getCertByIssuerAndSN (
        const ByteArray* baIssuer,
        const ByteArray* baSerialNumber,
        CerItem** cerItem
)
{
    if (m_Overlay) {
        const int ret = m_Overlay->getCertByIssuerAndSN(baIssuer, baSerialNumber, cerItem);
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->getCertByIssuerAndSN(baIssuer, baSerialNumber, cerItem) : ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto& it : m_Items) {
        if (
            (ba_cmp(baSerialNumber, it->getSerialNumber()) == RET_OK) &&
            (ba_cmp(baIssuer, it->getIssuer()) == RET_OK)
        ) {
            *cerItem = it;
            ret = RET_OK;
            break;
        }
    }
    return ret;
}

int CerStore::getCertByKeyId (
        const ByteArray* baKeyId,
        CerItem** cerItem
)
{
    if (!cerItem) return RET_UAPKI_INVALID_PARAMETER;
    *cerItem = nullptr;

    if (m_Overlay) {
        const int ret = m_Overlay->getCertByKeyId(baKeyId, cerItem);
        if (ret == RET_OK) {
            *cerItem = sharedCopy(*cerItem);
        }
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->getCertByKeyId(baKeyId, cerItem) : ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    return get_cert_by_keyid_internal(m_Items, baKeyId, cerItem);
}

int CerStore::getCertBySID (
        const ByteArray* baSID,
        CerItem** cerItem
)
{
    if (!cerItem) return RET_UAPKI_INVALID_PARAMETER;
    *cerItem = nullptr;

    if (m_Overlay) {
        const int ret = m_Overlay->getCertBySID(baSID, cerItem);
        if (ret == RET_UAPKI_CERT_NOT_FOUND) return m_Base->getCertBySID(baSID, cerItem);
        if ((ret == RET_OK) && !(*cerItem)->isTrusted()) {
            CerItem* cer_base = nullptr;
            if ((m_Base->getCertBySID(baSID, &cer_base) == RET_OK) && cer_base->isTrusted()) {
                *cerItem = cer_base;
            }
        }
        return ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    SmartBA sba_issuer, sba_keyid, sba_serialnum;

    int ret = parseSID(baSID, &sba_issuer, &sba_serialnum, &sba_keyid);
    if (ret != RET_OK) return ret;

    if (sba_keyid.size() > 0) {
        return get_cert_by_keyid_internal(m_Items, sba_keyid.get(), cerItem);
    }

    //  Several certificates may have this issuer and serial number (both are chosen by the one who makes
    //  a certificate): the trusted one of them, else the first one
    ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto& it : m_Items) {
        if (
            (ba_cmp(sba_serialnum.get(), it->getSerialNumber()) == RET_OK) &&
            (ba_cmp(sba_issuer.get(), it->getIssuer()) == RET_OK)
        ) {
            if (ret != RET_OK) {
                *cerItem = it;
                ret = RET_OK;
            }
            if (it->isTrusted()) {
                *cerItem = it;
                break;
            }
        }
    }
    return ret;
}

int CerStore::getCertBySPKI (
        const ByteArray* baSPKI,
        CerItem** cerItem
)
{
    if (!cerItem) return RET_UAPKI_INVALID_PARAMETER;
    *cerItem = nullptr;

    if (m_Overlay) {
        const int ret = m_Overlay->getCertBySPKI(baSPKI, cerItem);
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->getCertBySPKI(baSPKI, cerItem) : ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto& it : m_Items) {
        if (ba_cmp(baSPKI, it->getSpki()) == RET_OK) {
            ret = RET_OK;
            if (set_ceritem_by_notbefore_internal(cerItem, it)) {
                break;
            }
        }
    }
    return ret;
}

int CerStore::getCertBySubject (
        const ByteArray* baSubject,
        CerItem** cerItem
)
{
    if (!cerItem) return RET_UAPKI_INVALID_PARAMETER;
    *cerItem = nullptr;

    if (m_Overlay) {
        const int ret = m_Overlay->getCertBySubject(baSubject, cerItem);
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->getCertBySubject(baSubject, cerItem) : ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto& it : m_Items) {
        if (ba_cmp(baSubject, it->getSubject()) == RET_OK) {
            ret = RET_OK;
            if (set_ceritem_by_notbefore_internal(cerItem, it)) {
                break;
            }
        }
    }
    return ret;
}

int CerStore::getChainCerts (
        const CerItem* cerSubject,
        vector<CerItem*>& chainCerts
)
{
    //  Note: Use implicit lock_guard, see: getIssuerCert()
    int ret = RET_OK;
    CerItem* cer_subject = (CerItem*)cerSubject;
    CerItem* cer_issuer = nullptr;
    bool is_selfsigned = false;

    while (true) {
        DO(getIssuerCert(cer_subject, &cer_issuer, is_selfsigned));
        if (is_selfsigned) break;
        if (cer_issuer == cerSubject || std::find(chainCerts.begin(), chainCerts.end(), cer_issuer) != chainCerts.end()) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
        chainCerts.push_back(cer_issuer);
        cer_subject = cer_issuer;
    }

cleanup:
    return ret;
}

int CerStore::getChainCerts (
        const CerItem* cerSubject,
        vector<CerItem*>& chainCerts,
        const ByteArray** baIssuerKeyId
)
{
    //  Note: Use implicit lock_guard, see: getIssuerCert()
    int ret = RET_OK;
    CerItem* cer_subject = (CerItem*)cerSubject;
    CerItem* cer_issuer = nullptr;
    bool is_selfsigned = false;

    while (true) {
        ret = getIssuerCert(cer_subject, &cer_issuer, is_selfsigned);
        if (ret == RET_OK) {
            if (is_selfsigned) break;
            if (cer_issuer == cerSubject || std::find(chainCerts.begin(), chainCerts.end(), cer_issuer) != chainCerts.end()) {
                ret = RET_UAPKI_INVALID_STRUCT;
                break;
            }
            chainCerts.push_back(cer_issuer);
            cer_subject = cer_issuer;
        }
        else {
            if (ret == RET_UAPKI_CERT_ISSUER_NOT_FOUND) {
                *baIssuerKeyId = cer_subject->getAuthorityKeyId();
            }
            break;
        }
    }

    return ret;
}

void sortIssuers (
        vector<CerItem*>& issuers,
        const std::function<bool(const CerItem&)>& isFirst
)
{
    typedef std::tuple<bool, bool, bool, bool, uint64_t> Rank;
    vector<std::pair<Rank, CerItem*>> items;
    for (const auto& it : issuers) {
        items.push_back(std::make_pair(Rank(
            isFirst && isFirst(*it), (it->getDocumentId() == 0), !it->isMarkedToRemove(), it->getCertExtKeyUsage().isCa(), it->getNotBefore()
        ), it));
    }
    std::stable_sort(items.begin(), items.end(), [](const std::pair<Rank, CerItem*>& a, const std::pair<Rank, CerItem*>& b) { return (a.first > b.first); });
    for (size_t i = 0; i < items.size(); i++) {
        issuers[i] = items[i].second;
    }
}

bool CerStore::findChainCerts (
        const CerItem* cerSubject,
        const std::function<bool(const CerItem&)>& isAnchor,
        const std::function<bool(const vector<CerItem*>&)>& isValid,
        vector<CerItem*>& chainCerts,
        bool* isStopped
)
{
    //  The limits of the search: a set of certificates that issue one another must not take unlimited time
    static const size_t MAX_ISSUERS = 10;
    static const size_t MAX_STEPS = 10000;
    size_t cnt_steps = 0;

    const std::function<bool(const CerItem*, vector<CerItem*>&)> find = [&](const CerItem* cerItem, vector<CerItem*>& path) -> bool {
        if (cerItem->isSelfSigned() || (path.size() >= MAX_ISSUERS)) return false;

        //  The key identifiers only help to find the issuer (RFC 5280, 4.2.1.2; RFC 4158, 3.5.12): a CA certificate with
        //  another one, but with the name of the issuer and its key, is the issuer too
        vector<CerItem*> issuers, named;
        if (cerItem->getAuthorityKeyId()) {
            getCertsByKeyId(cerItem->getAuthorityKeyId(), issuers, cerSubject->getDocumentId());
        }
        getCertsBySubject(cerItem->getIssuer(), named, cerSubject->getDocumentId());
        for (const auto& it : named) {
            (void)addCertIfUnique(issuers, it);
        }
        //  The trust anchors first, then the better ones. What is an anchor is asked once: another thread may change it meanwhile
        set<const CerItem*> anchors;
        for (const auto& it : issuers) {
            if (isAnchor(*it)) anchors.insert(it);
        }
        sortIssuers(issuers, [&anchors](const CerItem& it) { return (anchors.count(&it) > 0); });
        for (const auto& it : issuers) {
            if (
                (it == cerSubject) || (std::find(path.begin(), path.end(), it) != path.end()) ||
                !CertValidator::sameName(it->getSubject(), cerItem->getIssuer())
            ) continue;
            if (cnt_steps++ >= MAX_STEPS) return false;
            if (!isSignedBy(*cerItem, *it)) continue;

            path.push_back(it);
            if ((anchors.count(it) > 0) ? (!isValid || isValid(path)) : find(it, path)) return true;
            path.pop_back();
        }
        return false;
    };

    vector<CerItem*> path;
    const bool is_found = cerSubject && find(cerSubject, path);
    if (isStopped) *isStopped = (cnt_steps > MAX_STEPS);
    if (!is_found) return false;
    chainCerts = path;
    return true;
}

int CerStore::getCount (
        size_t& count
)
{
    if (m_Overlay) {
        size_t count_base = 0;
        (void)m_Overlay->getCount(count);
        (void)m_Base->getCount(count_base);
        count += count_base;
        return RET_OK;
    }

    lock_guard<mutex> lock(m_Mutex);

    count = m_Items.size();
    return RET_OK;
}

int CerStore::getCount (
        size_t& count,
        size_t& countTrusted
)
{
    if (m_Overlay) {
        size_t count_base = 0, counttrusted_base = 0;
        (void)m_Overlay->getCount(count, countTrusted);
        (void)m_Base->getCount(count_base, counttrusted_base);
        count += count_base;
        countTrusted += counttrusted_base;
        return RET_OK;
    }

    lock_guard<mutex> lock(m_Mutex);

    count = m_Items.size();
    countTrusted = 0;
    for (auto& it : m_Items) {
        countTrusted += (it->isTrusted()) ? 1 : 0;
    }
    return RET_OK;
}

int CerStore::getIssuerCert (
        CerItem* cerSubject,
        CerItem** cerIssuer,
        bool& isSelfSigned
)
{
    //  Note: Use implicit lock_guard, see: getCertsByKeyId()
    if (!cerSubject || !cerIssuer) return RET_UAPKI_INVALID_PARAMETER;

    isSelfSigned = cerSubject->isSelfSigned();
    if (isSelfSigned) {
        *cerIssuer = cerSubject;
        return RET_OK;
    }

    //  The candidates by the key identifier; without authorityKeyIdentifier (RFC 5280, 4.2.1.1: it only helps to choose the
    //  key of the issuer) by the name of the issuer
    const bool by_keyid = cerSubject->hasAuthorityKeyIdExtension();
    vector<CerItem*> cer_candidates;
    if (by_keyid) {
        getCertsByKeyId(cerSubject->getAuthorityKeyId(), cer_candidates, cerSubject->getDocumentId());
    }
    else {
        getCertsBySubject(cerSubject->getIssuer(), cer_candidates, cerSubject->getDocumentId());
    }
    //  The issuer has the name the certificate names (RFC 5280, 6.1.3 (a)(4)): the key identifier is not enough
    cer_candidates.erase(std::remove_if(cer_candidates.begin(), cer_candidates.end(), [cerSubject](const CerItem* it) {
        return (it == cerSubject) || !CertValidator::sameName(it->getSubject(), cerSubject->getIssuer());
    }), cer_candidates.end());
    sortIssuers(cer_candidates);

    //  The first of those whose key signed the certificate. The only one with this key identifier is the issuer even
    //  when its key did not sign it: the certificate has an invalid signature then
    *cerIssuer = nullptr;
    if (by_keyid && !cer_candidates.empty()) {
        *cerIssuer = cer_candidates[0];
        if (cer_candidates.size() == 1) return RET_OK;
    }
    for (const auto& it : cer_candidates) {
        if (isSignedBy(*cerSubject, *it)) {
            *cerIssuer = it;
            break;
        }
    }
    return *cerIssuer ? RET_OK : RET_UAPKI_CERT_ISSUER_NOT_FOUND;
}

int CerStore::load (void)
{
    if (m_Overlay) return m_Overlay->load();

    lock_guard<mutex> lock_path(lockPath(m_Path));
    lock_guard<mutex> lock(m_Mutex);

    const int ret = loadDir();
    if (ret != RET_OK) {
        reset();
    }
    return ret;
}

static bool write_file_utf8 (
        const string& fileName,
        const void* data,
        const size_t size
)
{
    FILE* f = fopen_utf8(fileName.c_str(), 1);
    if (!f) return false;
    const bool ok = (size == 0) || (fwrite(data, 1, size, f) == size);
    return (fclose(f) == 0) && ok;
}

//  One line per trusted list: "<sequence number> <identifier of the list>"
static const char* TRUST_LIST_SEQUENCES_FILE = "trust-lists.seq";
static const char* TRUST_LIST_EXT = ".xml";
//  One line per address of a trusted list, the fields are separated by a tab: the time the address was asked last
//  (milliseconds), the outcome, the error code, the address, ETag and Last-Modified of the answer the list came with,
//  the identifier of the list
static const char* TRUST_LIST_UPDATES_FILE = "trust-lists.updates";
static const char* TRUST_LIST_UPDATE_STATES[] = { "NONE", "UPDATED", "NOT_MODIFIED", "FAILED" };

void CerStore::setTrustListPath (
        const string& path
)
{
    if (m_Base) return m_Base->setTrustListPath(path);

    lock_guard<mutex> lock(m_Mutex);
    m_TrustListPath = path;
}

void CerStore::setTrustListSigners (
        const vector<vector<uint8_t>>& encodedCerts
)
{
    if (m_Base) return m_Base->setTrustListSigners(encodedCerts);

    lock_guard<mutex> lock(m_Mutex);
    m_TrustListSigners = encodedCerts;
}

bool CerStore::isTrustListSigner (
        const ByteArray* baEncodedCert
)
{
    if (m_Base) return m_Base->isTrustListSigner(baEncodedCert);

    const uint8_t* buf = ba_get_buf_const(baEncodedCert);
    const size_t len = ba_get_len(baEncodedCert);
    lock_guard<mutex> lock(m_Mutex);
    for (const auto& it : m_TrustListSigners) {
        if (buf && (it.size() == len) && (memcmp(it.data(), buf, len) == 0)) return true;
    }
    return false;
}

string CerStore::getTrustListPath (void)
{
    if (m_Base) return m_Base->getTrustListPath();

    lock_guard<mutex> lock(m_Mutex);
    return m_TrustListPath;
}

vector<string> AcceptedTrustList::warnings (void) const
{
    vector<string> rv;
    //  ETSI TS 119 612, 5.3.15: the list is to be issued again before its next update
    if ((msNextUpdate > 0) && (msNextUpdate < TimeUtil::mtimeNow())) rv.push_back("LIST_NEXT_UPDATE_PASSED");
    if (!isKnownVersion) rv.push_back("LIST_VERSION_NOT_KNOWN");
    return rv;
}

vector<AcceptedTrustList> CerStore::getAcceptedTrustLists (void)
{
    if (m_Base) return m_Base->getAcceptedTrustLists();
    lock_guard<mutex> lock(m_Mutex);
    vector<AcceptedTrustList> rv;
    for (const auto& it : m_AcceptedTrustLists) {
        rv.push_back(it.second);
    }
    return rv;
}

int CerStore::getStoredTrustLists (
        vector<string>& fileNames
)
{
    const string path = getTrustListPath();
    if (path.empty()) return RET_OK;

    DIR* dir = opendir(path.c_str());
    if (!dir) return RET_UAPKI_FILE_OPEN_ERROR;

    struct dirent* in_file;
    while ((in_file = readdir(dir))) {
        const string s_name = string(in_file->d_name);
        const size_t len_ext = strlen(TRUST_LIST_EXT);
        if ((s_name.length() <= len_ext) || (s_name.compare(s_name.length() - len_ext, len_ext, TRUST_LIST_EXT) != 0)) continue;
        const string s_fullpath = path + s_name;
        if (is_file(s_fullpath.c_str())) {
            fileNames.push_back(s_fullpath);
        }
    }
    closedir(dir);
    std::sort(fileNames.begin(), fileNames.end());
    return RET_OK;
}

const char* TrustListUpdate::stateStr (void) const
{
    return TRUST_LIST_UPDATE_STATES[(size_t)state];
}

void CerStore::setTrustListUrls (
        const vector<string>& urls
)
{
    if (m_Base) return m_Base->setTrustListUrls(urls);

    const string list_path = getTrustListPath();
    lock_guard<mutex> lock_path(lockPath(list_path));
    lock_guard<mutex> lock(m_Mutex);

    //  An address given twice is asked once
    m_TrustListUpdates.clear();
    for (const auto& it : urls) {
        bool is_given = false;
        for (const auto& it_update : m_TrustListUpdates) {
            is_given |= (it_update.url == it);
        }
        if (is_given) continue;
        TrustListUpdate update;
        update.url = it;
        m_TrustListUpdates.push_back(update);
    }

    //  Without addresses the file is not read
    SmartBA sba_file;
    string s_file;
    if (
        !m_TrustListUpdates.empty() && !list_path.empty() &&
        (ba_alloc_from_file((list_path + TRUST_LIST_UPDATES_FILE).c_str(), &sba_file) == RET_OK) && (sba_file.size() > 0)
    ) {
        s_file.assign((const char*)sba_file.buf(), sba_file.size());
    }
    istringstream file(s_file);
    string line;
    while (getline(file, line)) {
        vector<string> fields;
        size_t pos = 0;
        while (fields.size() < 6) {
            const size_t tab = line.find('\t', pos);
            if (tab == string::npos) break;
            fields.push_back(line.substr(pos, tab - pos));
            pos = tab + 1;
        }
        if (fields.size() != 6) continue;
        //  The identifier of the list is the rest of the line
        fields.push_back(line.substr(pos));

        TrustListUpdate update;
        update.msCheckTime = strtoull(fields[0].c_str(), nullptr, 10);
        for (size_t i = 1; i < 4; i++) {
            if (fields[1] == TRUST_LIST_UPDATE_STATES[i]) update.state = (TrustListUpdate::State)i;
        }
        update.errorCode = atoi(fields[2].c_str());
        update.url = fields[3];
        update.etag = fields[4];
        update.lastModified = fields[5];
        update.listId = fields[6];
        if (m_AcceptedTrustLists.count(update.listId) == 0) {
            //  The list the line names is not accepted (its file is deleted or refused, the file of the state is of
            //  another directory): only the hour after a failure counts, another line means the address is due
            if (update.state != TrustListUpdate::State::FAILED) continue;
            update.listId.clear();
        }
        for (auto& it : m_TrustListUpdates) {
            if ((it.url == update.url) && (update.state != TrustListUpdate::State::NONE)) it = update;
        }
    }
    setNoCheckTime();
}

vector<TrustListUpdate> CerStore::getTrustListUpdates (void)
{
    if (m_Base) return m_Base->getTrustListUpdates();

    lock_guard<mutex> lock(m_Mutex);
    return m_TrustListUpdates;
}

void CerStore::setTrustListUpdate (
        const TrustListUpdate& update
)
{
    if (m_Base) return m_Base->setTrustListUpdate(update);

    const string list_path = getTrustListPath();
    lock_guard<mutex> lock_path(lockPath(list_path));
    lock_guard<mutex> lock(m_Mutex);

    ostringstream file;
    for (auto& it : m_TrustListUpdates) {
        if (it.url == update.url) it = update;
        if (it.state == TrustListUpdate::State::NONE) continue;
        file << it.msCheckTime << '\t' << it.stateStr() << '\t' << it.errorCode << '\t' << it.url << '\t'
            << it.etag << '\t' << it.lastModified << '\t' << it.listId << '\n';
    }
    setNoCheckTime();

    //  A file that is not written means that another process asks the address at its start
    if (!list_path.empty()) {
        const string s_file = list_path + TRUST_LIST_UPDATES_FILE, s_temp = s_file + "." + to_string(getpid()) + ".tmp", s_updates = file.str();
        if (write_file_utf8(s_temp, s_updates.data(), s_updates.size())) {
            (void)rename_file(s_temp.c_str(), s_file.c_str());
        }
    }
}

void CerStore::setNoCheckTime (void)
{
    uint64_t ms_from = 0, ms_until = UINT64_MAX;
    for (const auto& it : m_TrustListUpdates) {
        ms_from = max(ms_from, it.msCheckTime);
        ms_until = min(ms_until, (it.state == TrustListUpdate::State::NONE) ? 0 : it.msNextCheck());
    }
    m_NoCheckFrom = ms_from;
    m_NoCheckUntil = ms_until;
}

void CerStore::getDueTrustListLayers (
        const uint64_t msNow,
        vector<CerStore*>& layers
)
{
    if (m_Base) {
        m_Overlay->getDueTrustListLayers(msNow, layers);
        m_Base->getDueTrustListLayers(msNow, layers);
    }
    else if ((msNow < m_NoCheckFrom) || (msNow >= m_NoCheckUntil)) {
        layers.push_back(this);
    }
}

int CerStore::applyTrustList (
        AcceptedTrustList& trustList,
        const vector<pair<CerItem*, TrustService>>& services,
        const ByteArray* baList,
        const string& storeName
)
{
    if (m_Base) return m_Base->applyTrustList(trustList, services, baList, storeName);

    const string list_path = getTrustListPath();
    const string& seq_path = list_path.empty() ? m_Path : list_path;
    lock_guard<mutex> lock_path(lockPath(seq_path));
    lock_guard<mutex> lock(m_Mutex);

    //  The numbers accepted before, also by another instance of the library with the same directory
    const string file_name = seq_path.empty() ? string() : (seq_path + TRUST_LIST_SEQUENCES_FILE);
    if (!file_name.empty()) {
        //  The path is UTF-8 (on Windows the streams of the C++ library take it in the ANSI code page)
        SmartBA sba_file;
        string s_file;
        if ((ba_alloc_from_file(file_name.c_str(), &sba_file) == RET_OK) && (sba_file.size() > 0)) {
            s_file.assign((const char*)sba_file.buf(), sba_file.size());
        }
        istringstream file(s_file);
        string line;
        while (getline(file, line)) {
            if (!line.empty() && (line.back() == '\r')) line.pop_back();
            const size_t pos = line.find(' ');
            if ((pos == string::npos) || (pos == 0)) continue;
            const string id = line.substr(pos + 1);
            const uint64_t number = strtoull(line.substr(0, pos).c_str(), nullptr, 10);
            const auto it = m_TrustListSequences.find(id);
            if ((it == m_TrustListSequences.end()) || (it->second < number)) {
                m_TrustListSequences[id] = number;
            }
        }
    }
    {
        const auto it = m_TrustListSequences.find(trustList.listId);
        if ((it != m_TrustListSequences.end()) && (trustList.sequenceNumber < it->second)) return RET_UAPKI_TRUST_LIST_OBSOLETE;
    }
    //  The accepted list replaces its previous version in the directory of the lists. First the list, then its number: with the number
    //  alone the next INIT would refuse the previous version, and there would be no list
    if (!storeName.empty() && !list_path.empty()) {
        const string s_file = list_path + storeName + TRUST_LIST_EXT;
        const string s_temp = s_file + "." + to_string(getpid()) + ".tmp";
        if (!write_file_utf8(s_temp, ba_get_buf_const(baList), ba_get_len(baList))) return RET_UAPKI_FILE_WRITE_ERROR;
        //  Another process with the same directory may store this very list at the same moment. While it replaces the
        //  file, Windows gives the file neither for a replacement nor for reading: wait a little and try again
        bool is_stored = false;
        for (int i = 0; !is_stored && (i < 50); i++) {
            SmartBA sba_stored;
            is_stored = (rename_file(s_temp.c_str(), s_file.c_str()) == RET_OK) ||
                ((ba_alloc_from_file(s_file.c_str(), &sba_stored) == RET_OK) && (ba_cmp(sba_stored.get(), baList) == 0));
            if (!is_stored) this_thread::sleep_for(chrono::milliseconds(10));
        }
        if (!is_stored) {
            (void)delete_file(s_temp.c_str());
            return RET_UAPKI_FILE_WRITE_ERROR;
        }
        (void)delete_file(s_temp.c_str());
        trustList.fileName = s_file;

        //  The file of the same list with another name (put there by hand) would be read by the next INIT
        const auto it = m_AcceptedTrustLists.find(trustList.listId);
        if ((it != m_AcceptedTrustLists.end()) && !it->second.fileName.empty() && (it->second.fileName != s_file)) {
            (void)delete_file(it->second.fileName.c_str());
        }
    }
    map<string, uint64_t> sequences = m_TrustListSequences;
    sequences[trustList.listId] = trustList.sequenceNumber;
    if (!file_name.empty()) {
        ostringstream file;
        for (const auto& it : sequences) {
            file << it.second << ' ' << it.first << '\n';
        }
        const string s_seqs = file.str();
        if (!write_file_utf8(file_name, s_seqs.data(), s_seqs.size())) return RET_UAPKI_FILE_WRITE_ERROR;
    }
    m_TrustListSequences = sequences;

    size_t count_trusted = 0;
    replaceTrustServices(trustList.listId, services, count_trusted);
    trustList.countTrustedCerts = (uint32_t)count_trusted;
    m_AcceptedTrustLists[trustList.listId] = trustList;
    return RET_OK;
}

int CerStore::removeTrustList (
        const string& listId
)
{
    if (m_Base) return m_Base->removeTrustList(listId);

    //  The same locks in the same order as applyTrustList()
    const string list_path = getTrustListPath();
    lock_guard<mutex> lock_path(lockPath(list_path.empty() ? m_Path : list_path));
    lock_guard<mutex> lock(m_Mutex);
    const auto it = m_AcceptedTrustLists.find(listId);
    if (it == m_AcceptedTrustLists.end()) return RET_UAPKI_TRUST_LIST_NOT_FOUND;

    //  A list whose file is not deleted would come back with the next INIT, so it stays; a file that is not there is deleted
    const string& file_name = it->second.fileName;
    if (!file_name.empty() && (delete_file(file_name.c_str()) != RET_OK) && (errno != ENOENT)) return RET_UAPKI_FILE_DELETE_ERROR;

    size_t count_trusted = 0;
    replaceTrustServices(listId, vector<pair<CerItem*, TrustService>>(), count_trusted);
    m_AcceptedTrustLists.erase(it);
    return RET_OK;
}

//  The services of this list replace the ones it gave before; the services of the other lists stay
void CerStore::replaceTrustServices (
        const string& listId,
        const vector<pair<CerItem*, TrustService>>& services,
        size_t& countTrusted
)
{
    set<CerItem*> cer_items(m_Items.begin(), m_Items.end());
    for (const auto& it : services) {
        cer_items.insert(it.first);
    }
    countTrusted = 0;
    for (const auto& it_cer : cer_items) {
        const shared_ptr<const TrustServices> current = it_cer->getTrustServices();
        shared_ptr<TrustServices> updated = make_shared<TrustServices>();
        bool changed = false;
        if (current) {
            for (const auto& it : *current) {
                if (it.listId == listId) changed = true;
                else updated->push_back(it);
            }
        }
        bool in_list = false;
        for (const auto& it : services) {
            if (it.first != it_cer) continue;
            updated->push_back(it.second);
            changed = in_list = true;
        }
        if (changed) {
            it_cer->setTrustServices(updated->empty() ? shared_ptr<const TrustServices>() : shared_ptr<const TrustServices>(updated));
        }
        if (in_list && it_cer->isTrusted()) countTrusted++;
    }
}

int CerStore::removeCert (
        CerItem* cerSubject,
        const bool permanent
)
{
    if (m_Recent && cerSubject && (cerSubject->getDocumentId() != 0)) {
        m_Recent->remove(cerSubject->getDocumentId());
        return RET_OK;
    }
    if (m_Overlay) {
        //  The certificate of the session itself, also when the one of the shared memory was found instead of it (sharedCopy)
        CerItem* cer_own = nullptr;
        if (cerSubject && (m_Overlay->getCertByCertId(cerSubject->getCertId(), &cer_own) == RET_OK)) {
            return m_Overlay->removeCert(cer_own, permanent);
        }
        return m_Base->removeCert(cerSubject, permanent);
    }

    lock_guard<mutex> lock(m_Mutex);

    if (!cerSubject) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto it = m_Items.begin(); it != m_Items.end(); it++) {
        if (*it == cerSubject) {
            //  A certificate trusted by INIT (certCache.trustedCerts) is not removed: the trust is set for the
            //  whole work of the library
            if (cerSubject->isTrustedInit()) return RET_UAPKI_CERT_TRUSTED_NOT_REMOVABLE;
            //  It would come back from the bundle with the next INIT
            if (permanent && cerSubject->isInBundle()) return RET_UAPKI_NOT_ALLOWED;
            m_Items.erase(it);
            ret = RET_OK;
            break;
        }
    }
    if (ret != RET_OK) return ret;

    if (permanent && !m_Path.empty() && !cerSubject->getFileName().empty()) {
        const string fn_cert = m_Path + cerSubject->getFileName();
        //  A file that is not there is deleted
        if ((delete_file(fn_cert.c_str()) != 0) && (errno != ENOENT)) {
            ret = RET_UAPKI_FILE_DELETE_ERROR;
        }
    }

    delete cerSubject;
    return ret;
}

int CerStore::removeMarkedCerts (void)
{
    if (m_Overlay) return m_Overlay->removeMarkedCerts();

    lock_guard<mutex> lock(m_Mutex);

    vector<CerItem*> new_items, removing_items;
    new_items.reserve(m_Items.capacity());
    removing_items.reserve(m_Items.capacity());

    for (const auto& it : m_Items) {
        if (!it->isMarkedToRemove()) {
            new_items.push_back(it);
        }
        else {
            removing_items.push_back(it);
        }
    }

    m_Items = new_items;
    for (auto it = removing_items.begin(); it != removing_items.end(); it++) {
        CerItem* cer_item = *it;
        delete cer_item;
    }

    return RET_OK;
}

size_t CerStore::getSize (void)
{
    lock_guard<mutex> lock(m_Mutex);

    size_t size = 0;
    for (const auto& it : m_Items) {
        size += ba_get_len(it->getEncoded());
    }
    return size;
}

int CerStore::verifyOnce (
        const ByteArray* baObjectId,
        const CerItem& cerSigner,
        const std::function<int(void)>& verify
)
{
    static const size_t MAX_FAILED = 5000;
    if (m_DocumentId == 0) return verify();

    string s_key((const char*)ba_get_buf_const(baObjectId), ba_get_len(baObjectId));
    s_key.append((const char*)ba_get_buf_const(cerSigner.getSpki()), ba_get_len(cerSigner.getSpki()));
    const auto known = m_Verified.find(s_key);
    if (known != m_Verified.end()) return known->second;
    if ((cerSigner.getDocumentId() != 0) && (m_CountFailed >= MAX_FAILED)) return RET_VERIFY_FAILED;

    const int ret = verify();
    m_CountFailed += (ret == RET_OK) ? 0 : 1;
    m_Verified[s_key] = ret;
    return ret;
}

bool CerStore::isSignedBy (
        const CerItem& cerSubject,
        const CerItem& cerIssuer
)
{
    return (verifyOnce(cerSubject.getCertId(), cerIssuer, [&cerSubject, &cerIssuer]() {
        return cerSubject.verifySignatureBy(cerIssuer.getSpki());
    }) == RET_OK);
}

const CerItem* CerStore::pathOnce (
        const CerItem* cerSubject,
        const CerItem* cerRoot,
        const std::function<const CerItem*(void)>& find
)
{
    if (m_DocumentId == 0) return find();

    const auto key = std::make_pair(cerSubject, cerRoot);
    const auto known = m_Paths.find(key);
    if (known != m_Paths.end()) return known->second;

    const CerItem* rv_root = find();
    m_Paths[key] = rv_root;
    return rv_root;
}

CerItem* CerStore::addItem (
        CerItem* item
)
{
    for (auto& it : m_Items) {
        if (ba_cmp(item->getKeyId(), it->getKeyId()) != 0) continue;

        //  The same certificate is only the same encoded certificate
        if (ba_cmp(item->getEncoded(), it->getEncoded()) == 0) {
            DEBUG_OUTCON(printf("CerStore::addItem(), cert is found. keyId: "); ba_print(stdout, it->getKeyId()));
            return it;
        }

        //  Another certificate with this keyId (any authorityKeyId and notBefore)
        DEBUG_OUTCON(printf("CerStore::addItem(), detected duplicate keyId, reset flag for both. keyId: "); ba_print(stdout, it->getKeyId()));
        item->setUniqueKeyId(false);
        if (it->isUniqueKeyId()) {
            it->setUniqueKeyId(false);
        }
    }

    m_Items.push_back(item);
    DEBUG_OUTCON(printf("CerStore::addItem(), cert is unique - add it. keyId: "); ba_print(stdout, item->getKeyId()));
    return item;
}

void CerStore::getCertsBySubject (
        const ByteArray* baSubject,
        vector<CerItem*>& cerItems,
        const uint64_t documentId
)
{
    if (m_Overlay) {
        const size_t first = cerItems.size();
        m_Overlay->getCertsBySubject(baSubject, cerItems, documentId);
        dropShared(cerItems, first);
        m_Base->getCertsBySubject(baSubject, cerItems, documentId);
        ofDocuments(documentId, [baSubject, &cerItems](CerStore& certs) { certs.getCertsBySubject(baSubject, cerItems); });
        return;
    }

    lock_guard<mutex> lock(m_Mutex);

    for (const auto& it : m_Items) {
        if (ba_cmp(baSubject, it->getSubject()) == 0) {
            cerItems.push_back(it);
        }
    }
}

void CerStore::getCertsByKeyId (
        const ByteArray* baKeyId,
        vector<CerItem*>& cerItems,
        const uint64_t documentId
)
{
    if (m_Overlay) {
        const size_t first = cerItems.size();
        m_Overlay->getCertsByKeyId(baKeyId, cerItems, documentId);
        dropShared(cerItems, first);
        m_Base->getCertsByKeyId(baKeyId, cerItems, documentId);
        ofDocuments(documentId, [baKeyId, &cerItems](CerStore& certs) { certs.getCertsByKeyId(baKeyId, cerItems); });
        return;
    }

    lock_guard<mutex> lock(m_Mutex);

    for (const auto& it : m_Items) {
        if (it->equalKeyId(baKeyId)) {
            cerItems.push_back(it);
        }
    }
}

void CerStore::getCertsBySID (
        const ByteArray* baSID,
        vector<CerItem*>& cerItems
)
{
    SmartBA sba_issuer, sba_keyid, sba_serialnum;
    if (parseSID(baSID, &sba_issuer, &sba_serialnum, &sba_keyid) != RET_OK) return;

    if (sba_keyid.size() > 0) {
        getCertsByKeyId(sba_keyid.get(), cerItems);
        return;
    }
    getCertsIf([&sba_issuer, &sba_serialnum](const CerItem& it) {
        return (ba_cmp(sba_serialnum.get(), it.getSerialNumber()) == 0) && CertValidator::sameName(sba_issuer.get(), it.getIssuer());
    }, cerItems);
}

void CerStore::getCertsIf (
        const std::function<bool(const CerItem&)>& isWanted,
        vector<CerItem*>& cerItems
)
{
    if (m_Overlay) {
        const size_t first = cerItems.size();
        m_Overlay->getCertsIf(isWanted, cerItems);
        dropShared(cerItems, first);
        m_Base->getCertsIf(isWanted, cerItems);
        return;
    }

    lock_guard<mutex> lock(m_Mutex);

    for (const auto& it : m_Items) {
        if (isWanted(*it)) {
            cerItems.push_back(it);
        }
    }
}

static bool has_extension (
        const string& fileName,
        const char* ext
)
{
    const size_t len = strlen(ext);
    return (fileName.length() > len) && (fileName.compare(fileName.length() - len, len, ext) == 0);
}

int CerStore::loadDir (void)
{
    DIR* dir = nullptr;
    struct dirent* in_file;
    vector<string> bundles;

    if (m_Path.empty()) return RET_OK;

    dir = opendir(m_Path.c_str());
    if (!dir) return RET_UAPKI_CERT_STORE_LOAD_ERROR;

    while ((in_file = readdir(dir))) {
        const string s_name = string(in_file->d_name);
        const string s_fullpath = m_Path + s_name;
        if (has_extension(s_name, BUNDLE_EXT)) {
            if (is_file(s_fullpath.c_str())) {
                bundles.push_back(s_fullpath);
            }
            continue;
        }
        if (!has_extension(s_name, CER_EXT) || !is_file(s_fullpath.c_str())) continue;

        SmartBA sba_encoded;
        CerItem* parsed_item = nullptr;
        if (
            (ba_alloc_from_file(s_fullpath.c_str(), &sba_encoded) != RET_OK) ||
            (parseCert(sba_encoded.get(), &parsed_item) != RET_OK)
        ) continue;

        (void)parsed_item->setFileName(s_name);
        CerItem* added_item = addItem(parsed_item);
        if (added_item != parsed_item) {
            //  A trusted certificate of INIT keeps its file, a second file of a certificate is deleted
            if (added_item->getFileName().empty()) {
                (void)added_item->setFileName(s_name);
            }
            else {
                (void)delete_file(s_fullpath.c_str());
            }
            delete parsed_item;
        }
    }

    closedir(dir);

    for (auto& it : m_Items) {
        const string s_genname = it->generateFileName();
        if (!it->getFileName().empty() && (s_genname != it->getFileName())) {
            const string s_oldpath = m_Path + it->getFileName();
            const string s_newpath = m_Path + s_genname;
            if (rename_file(s_oldpath.c_str(), s_newpath.c_str()) == RET_OK) {
                (void)it->setFileName(s_genname);
            }
        }
    }

    //  After the certificates with files of their own
    std::sort(bundles.begin(), bundles.end());
    for (const auto& it : bundles) {
        loadBundle(it);
    }
    return RET_OK;
}

//  A bundle of certificates (.p7b) stays as it is: only the certificates that are not in the store yet are parsed
void CerStore::loadBundle (
        const string& fileName
)
{
    SmartBA sba_encoded;
    Pkcs7::SignedDataParser sdata_parser;
    if (
        (ba_alloc_from_file(fileName.c_str(), &sba_encoded) != RET_OK) ||
        (sdata_parser.parse(sba_encoded.get()) != RET_OK)
    ) return;

    map<vector<uint8_t>, CerItem*> known;
    const auto id_of = [](const ByteArray* baCertId) {
        return vector<uint8_t>(ba_get_buf_const(baCertId), ba_get_buf_const(baCertId) + ba_get_len(baCertId));
    };
    for (const auto& it : m_Items) {
        known[id_of(it->getCertId())] = it;
    }
    for (const auto& it : sdata_parser.getCerts()) {
        SmartBA sba_certid;
        CerItem* parsed_item = nullptr;
        if (::hash(HASH_ALG_SHA256, it, &sba_certid) != RET_OK) continue;
        CerItem*& cer_item = known[id_of(sba_certid.get())];
        if (!cer_item) {
            if (parseCert(it, &parsed_item) != RET_OK) continue;
            cer_item = addItem(parsed_item);
        }
        cer_item->setInBundle();
    }
}

void CerStore::reset (void)
{
    for (auto& it : m_Items) {
        delete it;
    }
    m_Items.clear();
}

void CerStore::saveStatToLog (
        const string& message
)
{
    if (m_Overlay) return m_Overlay->saveStatToLog(message);

    static size_t ctr_stat = 0;

    FILE* f = fopen("uapki-cer-store.log", "a");
    if (!f) return;

    uint64_t ms = TimeUtil::mtimeNow();
    string s_line = string("*** STAT[") + to_string(ctr_stat) + string("] BEGIN *** '") + message;
    s_line += string("' TIME ") + TimeUtil::mtimeToFtime(ms) + string(" ***\n");
    fputs(s_line.c_str(), f);

    size_t idx = 0;
    for (const auto& it : m_Items) {
        CertStatusInfo& certstatus_byocsp = it->getCertStatusByOcsp();
        s_line = string("CER[") + to_string(idx++) + string("]\n");
        s_line += string("KeyId: ") + Util::baToHex(it->getKeyId()) + string("\n");
        s_line += string("SerialNumber: ") + Util::baToHex(it->getSerialNumber()) + string("\n");
        s_line += string("OCSP, status: ") + Crl::certStatusToStr(certstatus_byocsp.status) + string("\n");
        s_line += string("OCSP, validTime: ") + string(certstatus_byocsp.isExpired(ms) ? "IS EXPIRED " : "IS VALID   ");
        s_line += TimeUtil::mtimeToFtime(certstatus_byocsp.validTime) + string("\n");
        s_line += string("\n");
        fputs(s_line.c_str(), f);
    }

    s_line = string("*** STAT[") + to_string(ctr_stat++) + string("] END *****\n\n");
    fputs(s_line.c_str(), f);

    fclose(f);
}

bool CerStore::FilterListCerts::check (
    const Cert::CerItem* cerItem
) const
{
    if (!subjectKeyIds.empty()) {
        bool is_equal = false;
        for (const auto& it : subjectKeyIds) {
            if (ba_cmp(it, cerItem->getKeyId()) == 0) {
                is_equal = true;
                break;
            }
        }
        if (!is_equal) {
            return false;
        }
    }

    if (!publicKeyBytes.empty()) {
        if (publicKeyBytes.size() != cerItem->getPublicKeySize()) {
            return false;
        }
        const ByteArray* ba_spki = cerItem->getSpki();
        if (ba_get_len(ba_spki) > publicKeyBytes.size()) {
            if (memcmp(ba_get_buf((ByteArray*)ba_spki) + ba_get_len(ba_spki) - publicKeyBytes.size(), publicKeyBytes.buf(), publicKeyBytes.size()) != 0) {
                return false;
            }
        }
        else {
            return false;
        }
    }

    return true;
}


}   //  end namespace Cert

}   //  end namespace UapkiNS
