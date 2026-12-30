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

#define FILE_MARKER "uapki/data-io.cpp"

#include "data-io.h"
#include "ba-utils.h"
#include "cm-api.h"
#include "content-hasher.h"
#include "drbg.h"
#include "macros-internal.h"
#include "parson-ba-utils.h"
#include "parson-helper.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif


using namespace std;


namespace UapkiNS {


//  "ptr" and "size": the memory of the user
static int memory_from_json (
        const JSON_Object* joData,
        const uint8_t** ptr,
        size_t& size
)
{
    SmartBA sba_ptr;
    (void)sba_ptr.set(json_object_get_hex(joData, "ptr"));
    *ptr = ContentHasher::baToPtr(sba_ptr.get());
    if (
        !*ptr || !json_object_has_value_of_type(joData, "size", JSONNumber) ||
        !ContentHasher::numberToSize(json_object_get_number(joData, "size"), size)
    ) return RET_UAPKI_INVALID_PARAMETER;
    return RET_OK;
}   //  memory_from_json


DataInput::DataInput (void)
    : m_IsPresent(false)
    , m_Data(nullptr)
    , m_Size(0)
{
}

int DataInput::open (
        const JSON_Object* joData
)
{
    int ret = RET_OK;

    m_IsPresent = true;
    if (json_object_has_value_of_type(joData, "bytes", JSONString)) {
        if (!m_Bytes.set(json_object_get_base64(joData, "bytes"))) return RET_UAPKI_INVALID_PARAMETER;
        m_Data = m_Bytes.buf();
        m_Size = m_Bytes.size();
    }
    else if (json_object_has_value_of_type(joData, "file", JSONString)) {
        ret = m_File.open(json_object_get_string(joData, "file"));
        m_Data = m_File.getData();
        m_Size = m_File.getSize();
    }
    else if (json_object_has_value(joData, "ptr")) {
        ret = memory_from_json(joData, &m_Data, m_Size);
    }
    else {
        m_IsPresent = false;
    }
    return ret;
}

void DataInput::close (void)
{
    m_File.close();
    m_IsPresent = false;
    m_Data = nullptr;
    m_Size = 0;
}


DataOutput::DataOutput (void)
    : m_File(nullptr)
    , m_Memory(nullptr)
    , m_MemorySize(0)
    , m_Size(0)
{
}

DataOutput::~DataOutput (void)
{
    if (m_File) {
        fclose(m_File);
    }
    if (!m_TempName.empty()) {
        (void)delete_file(m_TempName.c_str());
    }
}

int DataOutput::open (
        const JSON_Object* joOutput,
        const size_t maxSize,
        const DataInput& input
)
{
    int ret = RET_OK;

    if (!joOutput) {
        m_Bytes.reserve(maxSize);
    }
    else if (json_object_has_value_of_type(joOutput, "file", JSONString)) {
        m_FileName = string(json_object_get_string(joOutput, "file"));
        ret = openFile();
    }
    else {
        const uint8_t* ptr = nullptr;
        ret = memory_from_json(joOutput, &ptr, m_MemorySize);
        if (ret != RET_OK) return ret;
        const uintptr_t in = (uintptr_t)input.getData(), out = (uintptr_t)ptr;
        if ((in < out + m_MemorySize) && (out < in + input.getSize())) return RET_UAPKI_INVALID_PARAMETER;
        m_Memory = (uint8_t*)ptr;
    }
    return ret;
}

int DataOutput::openFile (void)
{
    int ret = RET_OK;
    SmartBA sba_random;

    CHECK_NOT_NULL(*sba_random = ba_alloc_by_len(8));
    DO(drbg_random(sba_random.get()));
    m_TempName = m_FileName + "." + Util::baToHex(sba_random.get()) + ".tmp";
    m_File = fopen_utf8(m_TempName.c_str(), 1);
    if (!m_File) {
        m_TempName.clear();
        SET_ERROR(RET_UAPKI_FILE_OPEN_ERROR);
    }

#if !defined(_WIN32)
    {   //  The access rights of the file that is replaced are kept (a new file gets the default ones)
        struct stat file_stat;
        if (stat(m_FileName.c_str(), &file_stat) == 0) {
            (void)fchmod(fileno(m_File), file_stat.st_mode & 0777);
        }
    }
#endif

cleanup:
    return ret;
}

int DataOutput::write (
        const uint8_t* data,
        const size_t size
)
{
    if (size == 0) return RET_OK;

    if (m_File) {
        if (fwrite(data, 1, size, m_File) != size) return RET_UAPKI_FILE_WRITE_ERROR;
    }
    else if (m_Memory) {
        //  What does not fit is only counted
        if ((m_Size <= m_MemorySize) && (size <= m_MemorySize - m_Size)) {
            memcpy(m_Memory + m_Size, data, size);
        }
    }
    else {
        m_Bytes.insert(m_Bytes.end(), data, data + size);
    }
    m_Size += size;
    return RET_OK;
}

int DataOutput::finish (
        JSON_Object* joResult
)
{
    int ret = RET_OK;

    if (m_File) {
        //  The data may be written only when the file is closed (a full disk, a network drive)
        const bool is_written = (fclose(m_File) == 0);
        m_File = nullptr;
        if (!is_written) {
            SET_ERROR(RET_UAPKI_FILE_WRITE_ERROR);
        }
        DO(rename_file(m_TempName.c_str(), m_FileName.c_str()));
        m_TempName.clear();
    }

    if (m_FileName.empty() && !m_Memory) {
        const CM_BYTEARRAY bytes = { m_Bytes.data(), m_Bytes.size() };
        DO(json_object_set_base64(joResult, "bytes", (const ByteArray*)&bytes));
    }
    else {
        DO_JSON(json_object_set_number(joResult, "size", (double)m_Size));
        if (m_Memory && (m_Size > m_MemorySize)) {
            SET_ERROR(RET_UAPKI_BUFFER_TOO_SMALL);
        }
    }

cleanup:
    return ret;
}


}   //  end namespace UapkiNS
