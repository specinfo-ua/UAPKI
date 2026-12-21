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
#include <sstream>
#include <set>
#include "ba-utils.h"
#include "crl-item.h"
#include "dirent-internal.h"
#include "dstu-ns.h"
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


static const size_t CERSTORE_RESERVE_ITEMS = 10000;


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


CerStore::CerStore (void)
    : m_Overlay(nullptr)
    , m_Base(nullptr)
{
    m_Items.reserve(CERSTORE_RESERVE_ITEMS);
}

CerStore::CerStore (
        CerStore* overlay,
        CerStore* base
)
    : m_Overlay(overlay)
    , m_Base(base)
{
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
        if (permanent) return m_Base->addCerts(trusted, permanent, vbaEncodedCerts, addedCerItems);

        //  Certificates the shared base already holds are reported from there, only unknown ones enter the overlay
        addedCerItems.assign(vbaEncodedCerts.size(), AddedCerItem());
        VectorBA vba_unknown;
        vector<size_t> idx_unknown;
        for (size_t i = 0; i < vbaEncodedCerts.size(); i++) {
            CerItem* cer_item = nullptr;
            if (m_Overlay->getCertByEncoded(vbaEncodedCerts[i], &cer_item) == RET_OK ||
                m_Base->getCertByEncoded(vbaEncodedCerts[i], &cer_item) == RET_OK) {
                addedCerItems[i].cerItem = cer_item;
            }
            else {
                vba_unknown.push_back(vbaEncodedCerts[i]);
                idx_unknown.push_back(i);
            }
        }

        int ret = RET_OK;
        if (!vba_unknown.empty()) {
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

int CerStore::getCertByCertId (
        const ByteArray* baCertId,
        CerItem** cerItem
)
{
    if (m_Overlay) {
        const int ret = m_Overlay->getCertByCertId(baCertId, cerItem);
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->getCertByCertId(baCertId, cerItem) : ret;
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
        const int ret = m_Overlay->getCertByEncoded(baEncoded, cerItem);
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->getCertByEncoded(baEncoded, cerItem) : ret;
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
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->getCertByKeyId(baKeyId, cerItem) : ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    const int ret = get_cert_by_keyid_internal(m_Items, baKeyId, cerItem);
    return ret;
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
        ret = get_cert_by_keyid_internal(m_Items, sba_keyid.get(), cerItem);
        return ret;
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
    //  Note: Use implicit lock_guard, see: getCertByKeyId()
    if (!cerSubject || !cerIssuer) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    isSelfSigned = cerSubject->isSelfSigned();
    if (!isSelfSigned && !cerSubject->hasAuthorityKeyIdExtension()) {
        //  No authorityKeyIdentifier (RFC 5280, 4.2.1.1: it only helps to choose the key of the issuer): the issuer
        //  is the newest certificate with the issuer name whose key signed the certificate (RFC 5280, 6.1.3 (a))
        vector<CerItem*> cer_candidates;
        CerItem* cer_signer = nullptr;
        getCertsBySubject(cerSubject->getIssuer(), cer_candidates);
        for (const auto& it : cer_candidates) {
            if (
                (it != cerSubject) &&
                (!cer_signer || (it->getNotBefore() > cer_signer->getNotBefore())) &&
                (cerSubject->verifySignatureBy(it->getSpki()) == RET_OK)
            ) {
                cer_signer = it;
            }
        }
        *cerIssuer = cer_signer;
        ret = cer_signer ? RET_OK : RET_UAPKI_CERT_ISSUER_NOT_FOUND;
    }
    else if (!isSelfSigned) {
        ret = getCertByKeyId(cerSubject->getAuthorityKeyId(), cerIssuer);
        if (ret == RET_UAPKI_CERT_NOT_FOUND) {
            ret = RET_UAPKI_CERT_ISSUER_NOT_FOUND;
        }
        else if (ret == RET_OK) {
            //  Several certificates with this key identifier (re-issued by another CA, or another key):
            //  the issuer is the newest of those whose key signed the certificate
            vector<CerItem*> cer_candidates;
            getCertsByKeyId(cerSubject->getAuthorityKeyId(), cer_candidates);
            if (cer_candidates.size() > 1) {
                CerItem* cer_signer = nullptr;
                for (const auto& it : cer_candidates) {
                    if (
                        (!cer_signer || (it->getNotBefore() > cer_signer->getNotBefore())) &&
                        (cerSubject->verifySignatureBy(it->getSpki()) == RET_OK)
                    ) {
                        cer_signer = it;
                    }
                }
                if (cer_signer) {
                    *cerIssuer = cer_signer;
                }
            }
        }
    }
    else {
        *cerIssuer = cerSubject;
    }

    return ret;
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

void CerStore::setAcceptedTrustList (
        const AcceptedTrustList& trustList
)
{
    if (m_Base) { m_Base->setAcceptedTrustList(trustList); return; }
    lock_guard<mutex> lock(m_Mutex);
    m_AcceptedTrustLists[trustList.listId] = trustList;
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
        if (!is_dir(s_fullpath.c_str())) {
            fileNames.push_back(s_fullpath);
        }
    }
    closedir(dir);
    std::sort(fileNames.begin(), fileNames.end());
    return RET_OK;
}

int CerStore::applyTrustList (
        const string& listId,
        const uint64_t sequenceNumber,
        const vector<pair<CerItem*, TrustService>>& services,
        size_t& countTrusted,
        const ByteArray* baList,
        const string& storeName,
        bool* stored
)
{
    if (m_Base) return m_Base->applyTrustList(listId, sequenceNumber, services, countTrusted, baList, storeName, stored);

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
        const auto it = m_TrustListSequences.find(listId);
        if ((it != m_TrustListSequences.end()) && (sequenceNumber < it->second)) return RET_UAPKI_TRUST_LIST_OBSOLETE;
    }
    m_TrustListSequences[listId] = sequenceNumber;
    if (!file_name.empty()) {
        ostringstream file;
        for (const auto& it : m_TrustListSequences) {
            file << it.second << ' ' << it.first << '\n';
        }
        const string s_seqs = file.str();
        if (!write_file_utf8(file_name, s_seqs.data(), s_seqs.size())) return RET_UAPKI_FILE_WRITE_ERROR;
    }
    //  The accepted list replaces its previous version in the directory of the lists
    if (stored) *stored = false;
    if (baList && !storeName.empty() && !list_path.empty()) {
        const string s_file = list_path + storeName + TRUST_LIST_EXT;
        const string s_temp = s_file + ".tmp";
        if (!write_file_utf8(s_temp, ba_get_buf_const(baList), ba_get_len(baList))) return RET_UAPKI_FILE_WRITE_ERROR;
        if (rename_file(s_temp.c_str(), s_file.c_str()) != RET_OK) return RET_UAPKI_FILE_WRITE_ERROR;
        if (stored) *stored = true;
    }

    //  The services of this list replace the ones it gave before; the services of the other lists stay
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
    return RET_OK;
}

int CerStore::removeCert (
        CerItem* cerSubject,
        const bool permanent
)
{
    if (m_Overlay) {
        const int ret = m_Overlay->removeCert(cerSubject, permanent);
        return (ret == RET_UAPKI_CERT_NOT_FOUND) ? m_Base->removeCert(cerSubject, permanent) : ret;
    }

    lock_guard<mutex> lock(m_Mutex);

    if (!cerSubject) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_UAPKI_CERT_NOT_FOUND;
    for (auto it = m_Items.begin(); it != m_Items.end(); it++) {
        if (*it == cerSubject) {
            //  A certificate trusted by INIT (certCache.trustedCerts) is not removed: the trust is set for the
            //  whole work of the library
            if (cerSubject->isTrustedInit()) return RET_UAPKI_CERT_TRUSTED_NOT_REMOVABLE;
            m_Items.erase(it);
            ret = RET_OK;
            break;
        }
    }
    if (ret != RET_OK) return ret;

    if (permanent && !m_Path.empty() && !cerSubject->getFileName().empty()) {
        const string fn_cert = m_Path + cerSubject->getFileName();
        if (delete_file(fn_cert.c_str()) != 0) {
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
        vector<CerItem*>& cerItems
)
{
    if (m_Overlay) {
        m_Overlay->getCertsBySubject(baSubject, cerItems);
        m_Base->getCertsBySubject(baSubject, cerItems);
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
        vector<CerItem*>& cerItems
)
{
    if (m_Overlay) {
        m_Overlay->getCertsByKeyId(baKeyId, cerItems);
        m_Base->getCertsByKeyId(baKeyId, cerItems);
        return;
    }

    lock_guard<mutex> lock(m_Mutex);

    for (const auto& it : m_Items) {
        if (it->equalKeyId(baKeyId)) {
            cerItems.push_back(it);
        }
    }
}

int CerStore::loadDir (void)
{
    DIR* dir = nullptr;
    struct dirent* in_file;

    if (m_Path.empty()) return RET_OK;

    dir = opendir(m_Path.c_str());
    if (!dir) return RET_UAPKI_CERT_STORE_LOAD_ERROR;

    while ((in_file = readdir(dir))) {
        if (!strcmp(in_file->d_name, ".") || !strcmp(in_file->d_name, "..")) {
            continue;
        }

        //  Check file-extension
        const string s_name = string(in_file->d_name);
        const size_t pos = s_name.rfind(CER_EXT);
        if (pos != s_name.length() - CER_EXT_LEN) {
            continue;
        }

        const string s_fullpath = m_Path + s_name;
        if (!is_dir(s_fullpath.c_str())) {
            SmartBA sba_encoded;
            int ret = ba_alloc_from_file(s_fullpath.c_str(), &sba_encoded);
            if (ret != RET_OK) continue;

            CerItem* parsed_item = nullptr;
            ret = parseCert(sba_encoded.get(), &parsed_item);
            if (ret == RET_OK) {
                (void)parsed_item->setFileName(s_name);
                CerItem* added_item = addItem(parsed_item);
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

    return RET_OK;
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
