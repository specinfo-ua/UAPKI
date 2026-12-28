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

#ifndef UAPKI_DATA_IO_H
#define UAPKI_DATA_IO_H


#include "file-mapping.h"
#include "parson.h"
#include "uapki-ns.h"
#include <stdio.h>
#include <string>
#include <vector>


namespace UapkiNS {


//  The data of a request as an address and a length: "bytes" are decoded, "file" is mapped into memory, the
//  memory of the user ("ptr", "size") is read in place
class DataInput {
    bool        m_IsPresent;
    SmartBA     m_Bytes;
    FileMapping m_File;
    const uint8_t*
                m_Data;
    size_t      m_Size;

public:
    DataInput (void);

    //  A request without the data is a success: isPresent() is false then. The data may be empty
    int open (
        const JSON_Object* joData
    );
    //  The file is not held any more
    void close (void);

    bool isPresent (void) const {
        return m_IsPresent;
    }
    const uint8_t* getData (void) const {
        return m_Data;
    }
    size_t getSize (void) const {
        return m_Size;
    }

};  //  end class DataInput


//  A result written in portions. Its place is "output" of a request: "file" or the memory of the user ("ptr",
//  "size"); without it the result goes to the answer in base64. A file is written under a temporary name next to
//  its place and gets its name in finish(): before that, and after any error, there is what was there before
class DataOutput {
    std::string m_FileName;
    std::string m_TempName;
    FILE*       m_File;
    uint8_t*    m_Memory;
    size_t      m_MemorySize;
    std::vector<uint8_t>
                m_Bytes;
    size_t      m_Size;     //  Of all that was given to write()

public:
    DataOutput (void);
    ~DataOutput (void);
    DataOutput (const DataOutput&) = delete;
    DataOutput& operator= (const DataOutput&) = delete;

    //  joOutput may be nullptr; maxSize - the result is not longer; the memory for it must not overlap input
    int open (
        const JSON_Object* joOutput,
        const size_t maxSize,
        const DataInput& input
    );
    int write (
        const uint8_t* data,
        const size_t size
    );
    //  Sets "bytes", or "size" of the result written to its place. The memory of the user that is too small:
    //  RET_UAPKI_BUFFER_TOO_SMALL and "size" that is needed
    int finish (
        JSON_Object* joResult
    );

private:
    int openFile (void);

};  //  end class DataOutput


}   //  end namespace UapkiNS


#endif
