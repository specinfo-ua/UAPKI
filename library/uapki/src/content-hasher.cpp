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

#define FILE_MARKER "uapki/content-hasher.cpp"

#include "content-hasher.h"
#include "ba-utils.h"
#include "macros-internal.h"
#include "uapkic-errors.h"
#include "uapki-errors.h"
#include <cstring>


#define FILE_BLOCK_SIZE (10 * 1024 * 1024)


 //  See: byte-array-internal.h
struct ByteArray_st {
    const uint8_t*  buf;
    size_t          len;
};


using namespace std;

namespace UapkiNS {


ContentHasher::ContentHasher (void)
    : m_SourceType(SourceType::UNDEFINED)
    , m_HashAlgo(HASH_ALG_UNDEFINED)
    , m_Bytes(nullptr)
    , m_AutoReleaseBytes(false)
    , m_MemoryPtr(nullptr)
    , m_MemorySize(0)
{
}

ContentHasher::~ContentHasher (void)
{
    reset();
}

int ContentHasher::digest (
        const HashAlg hashAlgo
)
{
    if (
        (hashAlgo == HASH_ALG_UNDEFINED) ||
        (m_SourceType == SourceType::UNDEFINED)
    ) return RET_UAPKI_INVALID_PARAMETER;

    if (m_HashAlgo == hashAlgo) return RET_OK;

    setSourceType(m_SourceType);

    int ret = RET_OK;
    switch (m_SourceType) {
    case SourceType::BYTEARRAY:
        ret = ::hash(hashAlgo, m_Bytes, &m_Value);
        break;
    case SourceType::FILE:
        ret = digestFile(hashAlgo);
        break;
    case SourceType::MEMORY:
        ret = digestMemory(hashAlgo);
        break;
    default:
        ret = RET_UAPKI_INVALID_PARAMETER;
        break;
    }

    if (ret == RET_OK) {
        m_HashAlgo = hashAlgo;
    }
    return ret;
}

int ContentHasher::digestWithAffixes (
        const HashAlg hashAlgo,
        const std::vector<uint8_t>& prefix,
        const std::vector<uint8_t>& suffix,
        ByteArray** baHash
) const
{
    if ((hashAlgo == HASH_ALG_UNDEFINED) || (m_SourceType == SourceType::UNDEFINED) || !baHash) return RET_UAPKI_INVALID_PARAMETER;

    int ret = RET_OK;
    HashCtx* hash_ctx = nullptr;
    ByteArray ba_prefix = { (uint8_t*)prefix.data(), prefix.size() };
    ByteArray ba_suffix = { (uint8_t*)suffix.data(), suffix.size() };

    CHECK_NOT_NULL(hash_ctx = hash_alloc(hashAlgo));
    if (!prefix.empty()) {
        DO(hash_update(hash_ctx, &ba_prefix));
    }
    DO(update(hash_ctx));
    if (!suffix.empty()) {
        DO(hash_update(hash_ctx, &ba_suffix));
    }
    DO(hash_final(hash_ctx, baHash));

cleanup:
    hash_free(hash_ctx);
    return ret;
}

int ContentHasher::update (
        HashCtx* hashCtx
) const
{
    int ret = RET_OK;
    ByteArray* ba_data = nullptr;
    FILE* f = nullptr;

    switch (m_SourceType) {
    case SourceType::BYTEARRAY:
        if (ba_get_len(m_Bytes) > 0) {
            DO(hash_update(hashCtx, m_Bytes));
        }
        break;
    case SourceType::MEMORY:
        if (m_MemorySize > 0) {
            ByteArray ba_local = { (uint8_t*)m_MemoryPtr, m_MemorySize };
            DO(hash_update(hashCtx, &ba_local));
        }
        break;
    case SourceType::FILE:
        f = fopen_utf8(m_Filename.c_str(), 0);
        if (!f) {
            SET_ERROR(RET_UAPKI_FILE_OPEN_ERROR);
        }
        CHECK_NOT_NULL(ba_data = ba_alloc_by_len(FILE_BLOCK_SIZE));
        while (true) {
            const size_t len = fread(ba_get_buf(ba_data), 1, FILE_BLOCK_SIZE, f);
            if (len > 0) {
                ByteArray ba_block = { ba_get_buf(ba_data), len };
                DO(hash_update(hashCtx, &ba_block));
            }
            if (len < FILE_BLOCK_SIZE) break;
        }
        if (ferror(f)) {
            SET_ERROR(RET_UAPKI_FILE_READ_ERROR);
        }
        break;
    default:
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

cleanup:
    if (f) {
        fclose(f);
    }
    ba_free(ba_data);
    return ret;
}

int ContentHasher::getBytes (
        ByteArray** baBytes
) const
{
    switch (m_SourceType) {
    case SourceType::BYTEARRAY:
        *baBytes = ba_copy_with_alloc(m_Bytes, 0, 0);
        break;
    case SourceType::MEMORY:
        *baBytes = ba_alloc_from_uint8(m_MemoryPtr, m_MemorySize);
        break;
    case SourceType::FILE:
        return ba_alloc_from_file(m_Filename.c_str(), baBytes);
    default:
        return RET_UAPKI_CONTENT_NOT_PRESENT;
    }
    return (*baBytes) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
}

void ContentHasher::reset (void)
{
    if (m_AutoReleaseBytes && m_Bytes) {
        ba_free(m_Bytes);
        m_Bytes = nullptr;
    }
    m_Filename.clear();
    m_MemoryPtr = nullptr;
    m_MemorySize = 0;
    m_SourceType = SourceType::UNDEFINED;
}

int ContentHasher::setContent (
        const ByteArray* baBytes,
        const bool autoRelease
)
{
    if (!baBytes) return RET_UAPKI_INVALID_PARAMETER;

    setSourceType(SourceType::BYTEARRAY);
    m_Bytes = (ByteArray*)baBytes;
    m_AutoReleaseBytes = autoRelease;
    return RET_OK;
}

int ContentHasher::setContent (
        const char* filename
)
{
    if (!filename) return RET_UAPKI_INVALID_PARAMETER;

    setSourceType(SourceType::FILE);
    m_Filename = string(filename);
    return RET_OK;
}

int ContentHasher::setContent (
        const uint8_t* ptr,
        const size_t size
)
{
    if (!ptr) return RET_UAPKI_INVALID_PARAMETER;

    setSourceType(SourceType::MEMORY);
    m_MemoryPtr = ptr;
    m_MemorySize = size;
    return RET_OK;
}

const uint8_t* ContentHasher::baToPtr (
        const ByteArray* baPtr
)
{
    if (ba_get_len(baPtr) != sizeof(uintptr_t)) return nullptr;
    uintptr_t address = 0;
    const uint8_t* bytes = ba_get_buf_const(baPtr);
    for (size_t i = 0; i < sizeof(address); i++) address = (address << 8) | bytes[i];
    return reinterpret_cast<const uint8_t*>(address);
}

bool ContentHasher::numberToSize (
        const double fSize,
        size_t& size
)
{
    //  The range is checked before the conversion: beyond it the result is undefined
    if (!(fSize >= 0) || (fSize >= (double)SIZE_MAX)) return false;

    size = (size_t)fSize;
    return ((double)size == fSize);
}

int ContentHasher::digestFile (
        const HashAlg hashAlgo
)
{
    int ret = RET_OK;
    HashCtx* hash_ctx = nullptr;
    ByteArray* ba_data = nullptr;
    FILE* f = nullptr;

    f = fopen_utf8(m_Filename.c_str(), 0);
    if (!f) {
        SET_ERROR(RET_UAPKI_FILE_OPEN_ERROR);
    }

    CHECK_NOT_NULL(hash_ctx = hash_alloc(hashAlgo));

    CHECK_NOT_NULL(ba_data = ba_alloc_by_len(FILE_BLOCK_SIZE));

    do {
        ba_data->len = fread(ba_get_buf(ba_data), 1, FILE_BLOCK_SIZE, f);
        DO(hash_update(hash_ctx, ba_data));
    } while (ba_data->len == FILE_BLOCK_SIZE);

    if (ferror(f)) {
        SET_ERROR(RET_UAPKI_FILE_READ_ERROR);
    }

    DO(hash_final(hash_ctx, &m_Value));

cleanup:
    if (f) {
        fclose(f);
    }
    ba_free(ba_data);
    hash_free(hash_ctx);
    return ret;
}

int ContentHasher::digestMemory (
        const HashAlg hashAlgo
)
{
    ByteArray ba_local = { m_MemoryPtr, m_MemorySize };
    return ::hash(hashAlgo, &ba_local, &m_Value);
}

void ContentHasher::setSourceType (
        const SourceType sourceType
)
{
    m_SourceType = sourceType;
    m_HashAlgo = HASH_ALG_UNDEFINED;
    m_Value.clear();
}


}   //  end namespace UapkiNS
