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

#define FILE_MARKER "uapki/file-mapping.cpp"

#include "file-mapping.h"
#include "ba-utils.h"
#include "uapkic-errors.h"
#include "uapki-errors.h"

#if defined(_WIN32)
#include <io.h>
#include <windows.h>
#else
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#endif


namespace UapkiNS {


static const uint8_t EMPTY_DATA[1] = { 0 };


FileMapping::FileMapping (void)
    : m_File(nullptr)
    , m_Data(EMPTY_DATA)
    , m_Size(0)
{
}

FileMapping::~FileMapping (void)
{
    close();
}

int FileMapping::open (
        const char* fileName
)
{
    close();

    //  On Windows a file opened so is shared for reading only
    m_File = fopen_utf8(fileName, 0);
    if (!m_File) return RET_UAPKI_FILE_OPEN_ERROR;

    const int ret = map();
    if (ret != RET_OK) {
        close();
    }
    return ret;
}

void FileMapping::close (void)
{
    if (m_Size > 0) {
#if defined(_WIN32)
        (void)UnmapViewOfFile(m_Data);
#elif defined(__EMSCRIPTEN__)
        free((void*)m_Data);
#else
        (void)munmap((void*)m_Data, m_Size);
#endif
    }
    if (m_File) {
        fclose(m_File);
    }
    m_File = nullptr;
    m_Data = EMPTY_DATA;
    m_Size = 0;
}

int FileMapping::map (void)
{
    void* data = nullptr;
    size_t size = 0;

#if defined(_WIN32)
    const HANDLE h_file = (HANDLE)_get_osfhandle(_fileno(m_File));
    LARGE_INTEGER file_size;
    if (!GetFileSizeEx(h_file, &file_size)) return RET_UAPKI_FILE_GET_SIZE_ERROR;
    size = (size_t)file_size.QuadPart;
    if ((uint64_t)size != (uint64_t)file_size.QuadPart) return RET_UAPKI_FILE_GET_SIZE_ERROR;
    if (size == 0) return RET_OK;

    const HANDLE h_mapping = CreateFileMappingW(h_file, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!h_mapping) return RET_UAPKI_FILE_READ_ERROR;
    data = MapViewOfFile(h_mapping, FILE_MAP_READ, 0, 0, 0);
    (void)CloseHandle(h_mapping);
    if (!data) return RET_UAPKI_FILE_READ_ERROR;
#else
    struct stat file_stat;
    if (fstat(fileno(m_File), &file_stat) != 0) return RET_UAPKI_FILE_GET_SIZE_ERROR;
    if (!S_ISREG(file_stat.st_mode)) return RET_UAPKI_FILE_READ_ERROR;
    size = (size_t)file_stat.st_size;
    if ((uint64_t)size != (uint64_t)file_stat.st_size) return RET_UAPKI_FILE_GET_SIZE_ERROR;
    if (size == 0) return RET_OK;

#if defined(__EMSCRIPTEN__)
    data = malloc(size);
    if (!data) return RET_MEMORY_ALLOC_ERROR;
    if (fread(data, 1, size, m_File) != size) {
        free(data);
        return RET_UAPKI_FILE_READ_ERROR;
    }
#else
    data = mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fileno(m_File), 0);
    if (data == MAP_FAILED) return RET_UAPKI_FILE_READ_ERROR;
#endif
#endif

    m_Data = (const uint8_t*)data;
    m_Size = size;
    return RET_OK;
}


}   //  end namespace UapkiNS
