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

#ifndef UAPKI_NS_DER_HELPER_H
#define UAPKI_NS_DER_HELPER_H


#include <stddef.h>
#include <stdint.h>
#include <functional>
#include <vector>


namespace UapkiNS {

namespace Der {

    //  The header and body lengths of the TLV at p (DER, definite lengths only)
    bool read (
        const uint8_t* p,
        const size_t len,
        size_t& lenHeader,
        size_t& lenBody
    );
    //  The TLV with tag around body
    std::vector<uint8_t> wrap (
        const uint8_t tag,
        const std::vector<uint8_t>& body
    );
    //  The children (whole TLVs) of a constructed TLV
    bool children (
        const uint8_t* p,
        const size_t len,
        std::vector<std::vector<uint8_t>>& children
    );
    //  The same for BER: the TLV at p and its children may have the indefinite length; each child is its
    //  octets as they are, the end-of-contents octets of an indefinite length included
    bool childrenBer (
        const uint8_t* p,
        const size_t len,
        std::vector<std::vector<uint8_t>>& children
    );

    //  A TLV where it lies: its octets are not copied. The body of an indefinite length (BER) is without the
    //  end-of-contents octets, lenTotal is with them
    struct Element {
        const uint8_t*  ptr;
        size_t          lenHeader;
        size_t          lenBody;
        size_t          lenTotal;

        Element (void)
            : ptr(nullptr), lenHeader(0), lenBody(0), lenTotal(0) {}
    };  //  end struct Element

    //  The children of the TLV at p, BER, where they lie
    bool childrenBer (
        const uint8_t* p,
        const size_t len,
        std::vector<Element>& children
    );
    //  The octets of a string, primitive or constructed of segments (BER; X.690, 8.7): each portion is given to
    //  the function where it lies, an error of the function ends the work and is returned
    int portionsBer (
        const Element& octetString,
        const std::function<int(const uint8_t*, const size_t)>& portion
    );
    //  The tag and the length of a TLV with the body of lenBody bytes
    std::vector<uint8_t> header (
        const uint8_t tag,
        const size_t lenBody
    );

}   //  end namespace Der

}   //  end namespace UapkiNS


#endif
