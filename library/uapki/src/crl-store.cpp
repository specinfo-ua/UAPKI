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

#define FILE_MARKER "uapki/crl-store.cpp"

#include <algorithm>
#include <string.h>
#include "crl-store.h"
#include "ba-utils.h"
#include "dirent-internal.h"
#include "document-store.h"
#include "extension-helper.h"
#include "macros-internal.h"
#include "oids.h"
#include "path-lock.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;

namespace UapkiNS {

namespace Crl {


//  setUnreachable()
static const uint64_t UNREACHABLE_TIME = 10 * 60 * 1000;
static const size_t MAX_UNREACHABLE = 1000;
static const size_t MAX_UNREACHABLE_URI = 2048;


CrlStore::CrlStore (
        CrlStore* base
)
    : m_Base(base)
    , m_UseDeltaCrl(true)
{
}

CrlStore::~CrlStore (void)
{
    reset();
}

void CrlStore::setParams (
        const string& path,
        bool useDelta
)
{
    m_Path = path;
    m_UseDeltaCrl = useDelta;
}

int CrlStore::addCrl (
        const ByteArray* baEncoded,
        const bool permanent,
        const bool isKnownCa,
        bool& isUnique,
        CrlItem** crlItem
)
{
    if (m_Base && permanent && isKnownCa) return m_Base->addCrl(baEncoded, permanent, isKnownCa, isUnique, crlItem);

    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_OK;
    CrlItem* parsed_item = nullptr;
    CrlItem* added_item = nullptr;
    SmartBA encoded;

    // Borrow the caller's bytes even on persistence failure. The stored item
    // owns its copy as soon as it is published in m_Items.
    CHECK_NOT_NULL(*encoded = ba_copy_with_alloc(baEncoded, 0, 0));
    DO(parseCrl(encoded.get(), &parsed_item));
    encoded.pop();

    if (m_Base) {
        //  The session has the same CRL
        const vector<CrlItem*> known = m_Base->getCrlItems();
        const auto same = std::find_if(known.begin(), known.end(), [parsed_item](const CrlItem* it) {
            return (ba_cmp(it->getFingerprint(), parsed_item->getFingerprint()) == 0);
        });
        if (same != known.end()) {
            isUnique = false;
            if (crlItem) *crlItem = *same;
            goto cleanup;
        }
    }

    added_item = addItem(parsed_item);
    isUnique = (added_item == parsed_item);
    if (isUnique) {
        parsed_item = nullptr;
        added_item->markToRemove(!permanent || !isKnownCa);
        if (isKnownCa) markObsolete(added_item);
    }
    else if (permanent && isKnownCa) {
        //  The CRL is already in the store: a permanent addition keeps a temporary one
        added_item->markToRemove(false);
        markObsolete(added_item);
    }
    if (crlItem) {
        *crlItem = added_item;
    }

    //  A new CRL or one that was temporary; not an obsolete one (a newer CRL of its scope is in the store)
    if (
        permanent && isKnownCa && !m_Path.empty() && added_item->getFileName().empty() &&
        (added_item->getActuality() != CrlItem::Actuality::OBSOLETE)
    ) {
        if (added_item->setFileName(added_item->generateFileName())) {
            ret = added_item->saveToFile(m_Path);
        }
        else {
            ret = RET_UAPKI_GENERAL_ERROR;
        }
    }

cleanup:
    delete parsed_item;
    return ret;
}

int CrlStore::getCount (
        size_t& count
)
{
    lock_guard<mutex> lock(m_Mutex);

    count = m_Items.size();
    return RET_OK;
}

std::mutex& CrlStore::getDownloadMutex(const ByteArray* authorityKeyId)
{
    if (m_Base) return m_Base->getDownloadMutex(authorityKeyId);

    const std::string key((const char*)ba_get_buf_const(authorityKeyId), ba_get_len(authorityKeyId));
    return m_DownloadMutexes[std::hash<std::string>()(key) % DOWNLOAD_MUTEXES];
}

void CrlStore::setUnreachable (
        const string& uri
)
{
    if (m_Base) return m_Base->setUnreachable(uri);

    lock_guard<mutex> lock(m_Mutex);
    const uint64_t ms_now = TimeUtil::mtimeNow();
    //  The addresses are of certificates that anyone can make: the old ones are not kept, a long one is not remembered,
    //  the oldest one gives its place to a new one
    if (uri.size() > MAX_UNREACHABLE_URI) return;
    auto oldest = m_UnreachableUris.end();
    for (auto it = m_UnreachableUris.begin(); it != m_UnreachableUris.end(); ) {
        if (it->second + UNREACHABLE_TIME < ms_now) {
            it = m_UnreachableUris.erase(it);
            continue;
        }
        if ((oldest == m_UnreachableUris.end()) || (it->second < oldest->second)) oldest = it;
        it++;
    }
    if ((m_UnreachableUris.size() >= MAX_UNREACHABLE) && (m_UnreachableUris.count(uri) == 0)) {
        m_UnreachableUris.erase(oldest);
    }
    m_UnreachableUris[uri] = ms_now;
}

bool CrlStore::isUnreachable (
        const string& uri
)
{
    const uint64_t ms_marked = getUnreachableTime(uri);
    return (ms_marked > 0) && (ms_marked + UNREACHABLE_TIME >= TimeUtil::mtimeNow());
}

uint64_t CrlStore::getUnreachableTime (
        const string& uri
)
{
    if (m_Base) return m_Base->getUnreachableTime(uri);

    lock_guard<mutex> lock(m_Mutex);
    const auto it = m_UnreachableUris.find(uri);
    return (it != m_UnreachableUris.end()) ? it->second : 0;
}

vector<CrlItem*> CrlStore::getCrls (
        const Cert::CerItem* cerSubject,
        const Type crlType,
        const bool isOwn
)
{
    vector<CrlItem*> rv_items = m_Base ? m_Base->getCrls(cerSubject, crlType, isOwn) : vector<CrlItem*>();
    const string s_keyid = Util::baToHex(cerSubject->getAuthorityKeyId());
    {
        lock_guard<mutex> lock(m_Mutex);
        for (auto& it : m_Items) {
            const bool is_own = (Util::baToHex(it->getAuthorityKeyId()) == s_keyid) || it->isObtainedFor(s_keyid);
            if (
                (it->getType() == crlType) &&
                (is_own == isOwn) &&
                (is_own || (ba_cmp(it->getIssuer(), cerSubject->getIssuer()) == 0)) &&
                it->coversCert(cerSubject)
            ) {
                rv_items.push_back(it);
            }
        }
    }
    std::stable_sort(rv_items.begin(), rv_items.end(), [](const CrlItem* a, const CrlItem* b) {
        return (a->getThisUpdate() != b->getThisUpdate())
            ? (a->getThisUpdate() > b->getThisUpdate())
            : (ba_cmp(a->getCrlNumber(), b->getCrlNumber()) > 0);
    });
    return rv_items;
}

void CrlStore::setObtainedFor (
        CrlItem* crlItem,
        const Cert::CerItem* cerSubject,
        const string& uri
)
{
    if (m_Base) m_Base->setObtainedFor(crlItem, cerSubject, uri);

    lock_guard<mutex> lock(m_Mutex);

    if (std::find(m_Items.begin(), m_Items.end(), crlItem) == m_Items.end()) return;

    crlItem->setObtainedFor(Util::baToHex(cerSubject->getAuthorityKeyId()));
    crlItem->setSourceUri(uri);
}

bool CrlStore::findDownloaded (
        const string& uri,
        const std::function<bool(const CrlItem&)>& isUsable,
        ByteArray** baEncoded
)
{
    for (const auto& it_doc : m_Documents) {
        for (const auto& it : it_doc->crls.getCrlItems()) {
            if ((it->getSourceUri() == uri) && isUsable(*it)) {
                *baEncoded = ba_copy_with_alloc(it->getEncoded(), 0, 0);
                return (*baEncoded != nullptr);
            }
        }
    }
    return false;
}

void CrlStore::setDocuments (
        const vector<shared_ptr<DocumentStore>>& documents
)
{
    m_Documents = documents;
}

void CrlStore::leaveSession (void)
{
    m_Base = nullptr;
    m_Documents.clear();
}

int CrlStore::getCrlByCrlId (
        const ByteArray* baCrlId,
        CrlItem** crlItem
)
{
    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CRL_NOT_FOUND;
    for (auto& it : m_Items) {
        if (ba_cmp(baCrlId, it->getCrlId()) == RET_OK) {
            *crlItem = it;
            ret = RET_OK;
            break;
        }
    }

    if ((ret != RET_OK) && m_Base) {
        ret = m_Base->getCrlByCrlId(baCrlId, crlItem);
    }
    for (const auto& it : m_Documents) {
        if (ret == RET_OK) break;
        ret = it->crls.getCrlByCrlId(baCrlId, crlItem);
    }
    return ret;
}

int CrlStore::getCrlByIndex (
        const size_t index,
        CrlItem** crlItem
)
{
    lock_guard<mutex> lock(m_Mutex);

    int ret = RET_UAPKI_CRL_NOT_FOUND;
    if (index < m_Items.size()) {
        *crlItem = m_Items[index];
        ret = RET_OK;
    }

    return ret;
}

vector<CrlItem*> CrlStore::getCrlItems (void)
{
    lock_guard<mutex> lock(m_Mutex);

    return m_Items;
}

int CrlStore::load (void)
{
    lock_guard<mutex> lock_path(lockPath(m_Path));
    lock_guard<mutex> lock(m_Mutex);

    const int ret = loadDir();
    if (ret != RET_OK) {
        reset();
    }
    return ret;
}

int CrlStore::removeCrl (
        const ByteArray* baCrlId,
        const bool permanent
)
{
    lock_guard<mutex> lock(m_Mutex);

    vector<CrlItem*> deleting_items, items;
    for (auto& it : m_Items) {
        const bool is_removed = baCrlId ? (ba_cmp(baCrlId, it->getCrlId()) == 0) : it->isMarkedToRemove();
        (is_removed ? deleting_items : items).push_back(it);
    }
    if (baCrlId && deleting_items.empty()) return RET_UAPKI_CRL_NOT_FOUND;

    //  A CRL is obsolete while a newer one stays. The one that only a removed CRL has replaced is the last one again
    m_Items.clear();
    for (auto& it : items) {
        const bool is_obsolete = (it->getActuality() == CrlItem::Actuality::OBSOLETE);
        if (is_obsolete && std::any_of(items.begin(), items.end(), [&](const CrlItem* other) {
            return (other->getThisUpdate() > it->getThisUpdate()) && other->sameSeries(*it);
        })) {
            deleting_items.push_back(it);
            continue;
        }
        if (is_obsolete) {
            it->setActuality(CrlItem::Actuality::UNDEFINED);
        }
        m_Items.push_back(it);
    }

    for (auto& it : deleting_items) {
        if (permanent && !it->getFileName().empty()) {
            const string s_fullpath = m_Path + it->getFileName();
            (void)delete_file(s_fullpath.c_str());
        }
        delete it;
    }

    return RET_OK;
}

size_t CrlStore::getSize (void)
{
    lock_guard<mutex> lock(m_Mutex);

    size_t size = 0;
    for (const auto& it : m_Items) {
        size += ba_get_len(it->getEncoded());
    }
    return size;
}

CrlItem* CrlStore::addItem (
        CrlItem* item
)
{
    for (auto& it : m_Items) {
        if (ba_cmp(item->getFingerprint(), it->getFingerprint()) == 0) {
            DEBUG_OUTCON(
                printf("CrlStore::addItem(), CRL is found. AuthorityKeyId and CrlNumber: ");
                ba_print(stdout, it->getAuthorityKeyId());
                ba_print(stdout, it->getCrlNumber());
            )
            return it;
        }
    }

    DEBUG_OUTCON(printf("CRL info:\n  crlType: %d\n  m_ThisUpdate: %llu\n  m_nextUpdate: %llu\n", (int)item->getType(), item->getThisUpdate(), item->getNextUpdate()));
    DEBUG_OUTCON(if (item->getCrl()->tbsCertList.revokedCertificates) { printf("  count revoked certs: %d\n", item->getCrl()->tbsCertList.revokedCertificates->list.count); });
    DEBUG_OUTCON(printf("  AuthorityKeyId,    hex: ");  ba_print(stdout, item->getAuthorityKeyId()));
    DEBUG_OUTCON(printf("  CrlNumber,         hex: ");  ba_print(stdout, item->getCrlNumber()));
    DEBUG_OUTCON(if (item->getType() == Type::DELTA) { printf("  DeltaCrlIndicator, hex: ");  ba_print(stdout, item->getDeltaCrl()); });
    m_Items.push_back(item);
    DEBUG_OUTCON(
        printf("CrlStore::addItem(), CRL is unique - add it. AuthorityKeyId and CrlNumber: ");
        ba_print(stdout, item->getAuthorityKeyId());
        ba_print(stdout, item->getCrlNumber());
    )
    return item;
}

int CrlStore::loadDir (void)
{
    DIR* dir = nullptr;
    struct dirent* in_file;

    if (m_Path.empty()) return RET_OK;

    dir = opendir(m_Path.c_str());
    if (!dir) return RET_UAPKI_CRL_STORE_LOAD_ERROR;

    while ((in_file = readdir(dir))) {
        if (!strcmp(in_file->d_name, ".") || !strcmp(in_file->d_name, "..")) {
            continue;
        }

        //  Check file-extension
        const string s_name = string(in_file->d_name);
        const size_t pos = s_name.rfind(CRL_EXT);
        if (pos != s_name.length() - CRL_EXT_LEN) {
            continue;
        }

        const string s_fullpath = m_Path + s_name;
        if (is_file(s_fullpath.c_str())) {
            SmartBA sba_encoded;
            int ret = ba_alloc_from_file(s_fullpath.c_str(), &sba_encoded);
            if (ret != RET_OK) continue;

            CrlItem* parsed_item = nullptr;
            ret = parseCrl(sba_encoded.get(), &parsed_item);
            if (ret == RET_OK) {
                (void)sba_encoded.set(nullptr);
                (void)parsed_item->setFileName(s_name);
                CrlItem* added_item = addItem(parsed_item);
                if (added_item != parsed_item) {
                    (void)delete_file(s_fullpath.c_str());
                    delete parsed_item;
                }
            }
        }
    }

    closedir(dir);

    for (auto& it : m_Items) {
        const string s_genname = it->generateFileName();
        if (s_genname != it->getFileName()) {
            const string s_oldpath = m_Path + it->getFileName();
            const string s_newpath = m_Path + s_genname;
            if (rename_file(s_oldpath.c_str(), s_newpath.c_str()) == RET_OK) {
                (void)it->setFileName(s_genname);
            }
        }
    }

    return removeObsolete();
}

void CrlStore::markObsolete (
        CrlItem* crlItem
)
{
    for (auto& it : m_Items) {
        if ((it == crlItem) || !it->sameSeries(*crlItem)) continue;
        if ((it->getActuality() == CrlItem::Actuality::OBSOLETE) && it->getFileName().empty()) continue;

        CrlItem* obsolete_item = nullptr;
        if (it->getThisUpdate() < crlItem->getThisUpdate()) {
            obsolete_item = it;
        }
        else if (it->getThisUpdate() > crlItem->getThisUpdate()) {
            obsolete_item = crlItem;
        }
        if (!obsolete_item) continue;

        obsolete_item->setActuality(CrlItem::Actuality::OBSOLETE);
        //  The file stays while the newer CRL is only in memory: it will be the freshest one after a restart
        const CrlItem* newer_item = (obsolete_item == it) ? crlItem : it;
        if (!m_Path.empty() && !obsolete_item->getFileName().empty() && !newer_item->isMarkedToRemove()) {
            const string s_fullpath = m_Path + obsolete_item->getFileName();
            (void)delete_file(s_fullpath.c_str());
            (void)obsolete_item->setFileName(string());
        }
        if (obsolete_item == crlItem) break;
    }
}

int CrlStore::removeObsolete (void)
{
    const uint64_t ms_now = TimeUtil::mtimeNow();
    vector<CrlItem*> items;
    for (const auto& it : m_Items) {
        const bool is_obsolete = std::any_of(m_Items.begin(), m_Items.end(), [it](const CrlItem* other) {
            return other->sameSeries(*it) && ((other->getThisUpdate() > it->getThisUpdate()) || ((other->getThisUpdate() == it->getThisUpdate()) && (other < it)));
        });
        //  A delta CRL without the full one it updates: a newer full CRL may be downloaded while the delta CRL is in force
        const bool is_useless = (it->getType() == Type::DELTA) && (it->getNextUpdate() < ms_now) &&
            std::none_of(m_Items.begin(), m_Items.end(), [it](const CrlItem* other) {
                return (other->getType() == Type::FULL) && other->sameScope(*it) && (ba_cmp(it->getDeltaCrl(), other->getCrlNumber()) <= 0);
            });
        if (!is_obsolete && !is_useless) {
            items.push_back(it);
        }
    }
    for (const auto& it : m_Items) {
        if (std::find(items.begin(), items.end(), it) != items.end()) continue;
        if (std::none_of(items.begin(), items.end(), [it](const CrlItem* other) { return (other->getFileName() == it->getFileName()); })) {
            const string s_fullpath = m_Path + it->getFileName();
            (void)delete_file(s_fullpath.c_str());
        }
        delete it;
    }
    m_Items = items;
    return RET_OK;
}

void CrlStore::reset (void)
{
    for (auto& it : m_Items) {
        delete it;
    }
    m_Items.clear();
}


}   //  end namespace Crl

}   //  end namespace UapkiNS
