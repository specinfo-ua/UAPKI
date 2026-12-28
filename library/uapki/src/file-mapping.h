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

#ifndef UAPKI_FILE_MAPPING_H
#define UAPKI_FILE_MAPPING_H


#include <stddef.h>
#include <stdint.h>
#include <stdio.h>


namespace UapkiNS {


//  The content of a file as an address and a length: the file is mapped into memory for reading, not copied.
//  While it is mapped it must not be changed. Windows does not let others open it for writing; on the other
//  systems a change goes into what is read, and reading beyond the end of a file that was cut stops the process
//  (SIGBUS). In a browser there is no mapping: the file is read into memory
class FileMapping {
    FILE*       m_File;     //  Open while it is mapped
    const uint8_t*
                m_Data;
    size_t      m_Size;

public:
    FileMapping (void);
    ~FileMapping (void);
    FileMapping (const FileMapping&) = delete;
    FileMapping& operator= (const FileMapping&) = delete;

    //  fileName is in UTF-8. An empty file is a success: the address is not null, the length is 0
    int open (
        const char* fileName
    );
    void close (void);

    const uint8_t* getData (void) const {
        return m_Data;
    }
    size_t getSize (void) const {
        return m_Size;
    }

private:
    int map (void);

};  //  end class FileMapping


}   //  end namespace UapkiNS


#endif
