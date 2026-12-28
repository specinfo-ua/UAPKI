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

#include "der-helper.h"
#include "uapki-errors.h"
#include "uapkic-errors.h"


using namespace std;


namespace UapkiNS {

namespace Der {


bool read (
        const uint8_t* p,
        const size_t len,
        size_t& lenHeader,
        size_t& lenBody
)
{
    if (len < 2) return false;
    size_t pos = 1, n = p[pos++];
    if (n & 0x80) {
        const size_t cnt = n & 0x7F;
        if ((cnt == 0) || (cnt > sizeof(size_t)) || (pos + cnt > len)) return false;
        n = 0;
        for (size_t i = 0; i < cnt; i++) n = (n << 8) | p[pos++];
    }
    if (n > len - pos) return false;
    lenHeader = pos;
    lenBody = n;
    return true;
}

vector<uint8_t> wrap (
        const uint8_t tag,
        const vector<uint8_t>& body
)
{
    vector<uint8_t> rv = header(tag, body.size());
    rv.insert(rv.end(), body.begin(), body.end());
    return rv;
}

vector<uint8_t> header (
        const uint8_t tag,
        const size_t lenBody
)
{
    vector<uint8_t> rv = { tag };
    if (lenBody < 0x80) {
        rv.push_back((uint8_t)lenBody);
    }
    else {
        vector<uint8_t> n;
        for (size_t l = lenBody; l > 0; l >>= 8) n.insert(n.begin(), (uint8_t)(l & 0xFF));
        rv.push_back((uint8_t)(0x80 | n.size()));
        rv.insert(rv.end(), n.begin(), n.end());
    }
    return rv;
}

bool children (
        const uint8_t* p,
        const size_t len,
        vector<vector<uint8_t>>& children
)
{
    size_t lh = 0, lb = 0;
    if (!read(p, len, lh, lb)) return false;
    size_t pos = lh;
    while (pos < lh + lb) {
        size_t clh = 0, clb = 0;
        if (!read(p + pos, lh + lb - pos, clh, clb)) return false;
        children.push_back(vector<uint8_t>(p + pos, p + pos + clh + clb));
        pos += clh + clb;
    }
    return (pos == lh + lb);
}

//  The TLV at p, BER: the header length, the length of the contents (without the end-of-contents octets)
//  and the whole length
static bool read_ber (
        const uint8_t* p,
        const size_t len,
        const size_t depth,
        size_t& lenHeader,
        size_t& lenBody,
        size_t& lenTotal
)
{
    if ((len < 2) || (depth > 32)) return false;
    if (p[1] != 0x80) {
        if (!read(p, len, lenHeader, lenBody)) return false;
        lenTotal = lenHeader + lenBody;
        return true;
    }

    //  The indefinite length is of a constructed encoding only
    if (!(p[0] & 0x20)) return false;
    size_t pos = 2;
    while (true) {
        if (pos + 2 > len) return false;
        if ((p[pos] == 0x00) && (p[pos + 1] == 0x00)) break;
        size_t clh = 0, clb = 0, clt = 0;
        if (!read_ber(p + pos, len - pos, depth + 1, clh, clb, clt)) return false;
        pos += clt;
    }
    lenHeader = 2;
    lenBody = pos - 2;
    lenTotal = pos + 2;
    return true;
}

bool childrenBer (
        const uint8_t* p,
        const size_t len,
        vector<vector<uint8_t>>& children
)
{
    vector<Element> elements;
    if (!childrenBer(p, len, elements)) return false;
    for (const auto& it : elements) {
        children.push_back(vector<uint8_t>(it.ptr, it.ptr + it.lenTotal));
    }
    return true;
}

bool childrenBer (
        const uint8_t* p,
        const size_t len,
        vector<Element>& children
)
{
    size_t lh = 0, lb = 0, lt = 0;
    if (!read_ber(p, len, 0, lh, lb, lt)) return false;
    size_t pos = lh;
    while (pos < lh + lb) {
        Element child;
        child.ptr = p + pos;
        if (!read_ber(child.ptr, lh + lb - pos, 1, child.lenHeader, child.lenBody, child.lenTotal)) return false;
        children.push_back(child);
        pos += child.lenTotal;
    }
    return true;
}

static int portions_ber (
        const uint8_t* p,
        const size_t len,
        const size_t depth,
        const function<int(const uint8_t*, const size_t)>& portion
)
{
    size_t lh = 0, lb = 0, lt = 0;
    if (!read_ber(p, len, depth, lh, lb, lt)) return RET_UAPKI_INVALID_STRUCT;
    if (!(p[0] & 0x20)) return portion(p + lh, lb);

    //  The segments are OCTET STRING, each of them is primitive or constructed too
    size_t pos = lh;
    while (pos < lh + lb) {
        size_t slh = 0, slb = 0, slt = 0;
        if (
            !read_ber(p + pos, lh + lb - pos, depth + 1, slh, slb, slt) ||
            ((p[pos] & ~0x20) != 0x04)
        ) return RET_UAPKI_INVALID_STRUCT;
        const int ret = portions_ber(p + pos, slt, depth + 1, portion);
        if (ret != RET_OK) return ret;
        pos += slt;
    }
    return RET_OK;
}

int portionsBer (
        const Element& octetString,
        const function<int(const uint8_t*, const size_t)>& portion
)
{
    return portions_ber(octetString.ptr, octetString.lenTotal, 0, portion);
}


}   //  end namespace Der

}   //  end namespace UapkiNS
