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

#define FILE_MARKER "uapki/src/document-store.cpp"

#include "document-store.h"
#include <algorithm>
#include <atomic>


using namespace std;


namespace UapkiNS {


static const size_t MAX_COUNT = 1000;
static const size_t MAX_SIZE = 32 * 1024 * 1024;


static uint64_t new_id (void)
{
    static atomic<uint64_t> last_id(0);
    return ++last_id;
}

DocumentStore::DocumentStore (
        Crl::CrlStore* baseCrls
)
    : id(new_id())
    , certs(id)
    , crls(baseCrls)
{
}


RecentDocuments::RecentDocuments (void)
    : m_Size(0)
{
}

void RecentDocuments::add (
        const shared_ptr<DocumentStore>& document
)
{
    const size_t size = document->getSize();
    if (size == 0) return;

    document->crls.leaveSession();
    lock_guard<mutex> lock(m_Mutex);
    m_Items.push_back(document);
    m_Size += size;
    //  The last one stays whatever it is
    while ((m_Items.size() > 1) && ((m_Items.size() > MAX_COUNT) || (m_Size > MAX_SIZE))) {
        m_Size -= m_Items.front()->getSize();
        m_Items.pop_front();
    }
}

vector<shared_ptr<DocumentStore>> RecentDocuments::list (void)
{
    lock_guard<mutex> lock(m_Mutex);
    //  The newest first
    return vector<shared_ptr<DocumentStore>>(m_Items.rbegin(), m_Items.rend());
}

void RecentDocuments::remove (
        const uint64_t id
)
{
    lock_guard<mutex> lock(m_Mutex);
    for (auto it = m_Items.begin(); it != m_Items.end(); it++) {
        if ((*it)->id != id) continue;
        m_Size -= (*it)->getSize();
        m_Items.erase(it);
        break;
    }
}

void RecentDocuments::clear (void)
{
    lock_guard<mutex> lock(m_Mutex);
    m_Items.clear();
    m_Size = 0;
}


}   //  end namespace UapkiNS
