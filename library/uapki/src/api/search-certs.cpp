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

#define FILE_MARKER "uapki/api/search-certs.cpp"

#include "api-json-internal.h"
#include "cert-validator.h"
#include "parson-ba-utils.h"
#include "parson-helper.h"
#include "signeddata-helper.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include <algorithm>
#include <memory>


using namespace std;
using namespace UapkiNS;


//  The CMP servers of the Ukrainian CAs have a protocol of their own: ContentInfo (data) with numbers of 4 octets, the
//  least significant one is the first
//  Request: type, status (0), number of the key identifiers, 4 places of 32 octets for them, then three flags (not used):
//  return the chain, return the certificates of the services of the CA, sign the answer
//  Answer: type, status, PKCS#7 with the certificates
static const uint32_t CMP_TYPE_SEARCH       = 13;
static const uint32_t CMP_STATUS_NOT_FOUND  = 9;
static const size_t CMP_MAX_KEYIDS          = 4;
static const size_t CMP_PLACE_SIZE          = 32;
static const size_t CMP_REQUEST_SIZE        = 3 * 4 + CMP_MAX_KEYIDS * CMP_PLACE_SIZE + 3 * 4;


static int parse_key_ids (
        JSON_Object* joParams,
        VectorBA& vbaKeyIds
)
{
    const JSON_Array* ja_keyids = json_object_get_array(joParams, "keyIds");
    const size_t cnt_keyids = json_array_get_count(ja_keyids);
    if ((cnt_keyids == 0) || (cnt_keyids > CMP_MAX_KEYIDS)) return RET_UAPKI_INVALID_PARAMETER;

    for (size_t i = 0; i < cnt_keyids; i++) {
        vbaKeyIds.push_back(json_array_get_hex(ja_keyids, i));
        const size_t len = ba_get_len(vbaKeyIds.back());
        if ((len != 20) && (len != CMP_PLACE_SIZE)) return RET_UAPKI_INVALID_PARAMETER;
    }
    return RET_OK;
}   //  parse_key_ids

static int encode_request (
        const VectorBA& vbaKeyIds,
        ByteArray** baEncoded
)
{
    int ret = RET_OK;
    ContentInfo_t* content_info = nullptr;
    OCTET_STRING_t* content = nullptr;
    uint8_t buf[CMP_REQUEST_SIZE] = { 0 };

    buf[0] = (uint8_t)CMP_TYPE_SEARCH;
    buf[8] = (uint8_t)vbaKeyIds.size();
    for (size_t i = 0; i < vbaKeyIds.size(); i++) {
        memcpy(buf + 12 + i * CMP_PLACE_SIZE, ba_get_buf_const(vbaKeyIds[i]), ba_get_len(vbaKeyIds[i]));
    }

    ASN_ALLOC_TYPE(content, OCTET_STRING_t);
    DO(asn_bytes2OCTSTRING(content, buf, sizeof(buf)));
    ASN_ALLOC_TYPE(content_info, ContentInfo_t);
    DO(asn_set_oid_from_text(OID_PKCS7_DATA, &content_info->contentType));
    DO(asn_set_any(get_OCTET_STRING_desc(), (void*)content, &content_info->content));
    DO(asn_encode_ba(get_ContentInfo_desc(), content_info, baEncoded));

cleanup:
    asn_free(get_OCTET_STRING_desc(), content);
    asn_free(get_ContentInfo_desc(), content_info);
    return ret;
}   //  encode_request

static uint32_t get_number (
        const uint8_t* buf
)
{
    return (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
}   //  get_number

//  The PKCS#7 of the answer; empty - the server has no certificate of the key
static int decode_answer (
        const ByteArray* baAnswer,
        ByteArray** baBundle
)
{
    int ret = RET_OK;
    ContentInfo_t* content_info = nullptr;
    SmartBA sba_content, sba_data;
    size_t len = 0;

    CHECK_NOT_NULL(content_info = (ContentInfo_t*)asn_decode_ba_with_alloc(get_ContentInfo_desc(), baAnswer));
    CHECK_NOT_NULL(content_info->content.buf);
    CHECK_NOT_NULL(sba_content.set(ba_alloc_from_uint8(content_info->content.buf, content_info->content.size)) ? sba_content.get() : nullptr);
    DO(Util::decodeOctetString(sba_content.get(), &sba_data));

    len = sba_data.size();
    if ((len < 8) || (get_number(sba_data.buf()) != CMP_TYPE_SEARCH)) {
        SET_ERROR(RET_UAPKI_INVALID_STRUCT);
    }
    if (get_number(sba_data.buf() + 4) != CMP_STATUS_NOT_FOUND) {
        if (len == 8) {
            SET_ERROR(RET_UAPKI_INVALID_STRUCT);
        }
        CHECK_NOT_NULL(*baBundle = ba_alloc_from_uint8(sba_data.buf() + 8, len - 8));
    }

cleanup:
    asn_free(get_ContentInfo_desc(), content_info);
    return ret;
}   //  decode_answer

//  A key identifier is the subjectKeyIdentifier of the certificate or a hash of its public key, that is not always the
//  one the CA has put into the extension
static bool is_cert_of_key (
        const ByteArray* baEncodedCert,
        const VectorBA& vbaKeyIds
)
{
    Cert::CerItem* cer_parsed = nullptr;
    if (Cert::parseCert(baEncodedCert, &cer_parsed) != RET_OK) return false;

    const unique_ptr<Cert::CerItem> cer_item(cer_parsed);
    SmartBA sba_publickey;
    if (CertValidator::CertValidator::publicKeyFromSpki(cer_item->getSpki(), &sba_publickey) != RET_OK) return false;

    for (const auto& it : vbaKeyIds) {
        if (cer_item->equalKeyId(it)) return true;
        for (const HashAlg hash_alg : { HASH_ALG_GOST34311, HASH_ALG_DSTU7564_256, HASH_ALG_SHA1, HASH_ALG_SHA256 }) {
            SmartBA sba_hash;
            if ((::hash(hash_alg, sba_publickey.get(), &sba_hash) == RET_OK) && (ba_cmp(sba_hash.get(), it) == 0)) return true;
        }
    }
    return false;
}   //  is_cert_of_key

//  The certificates of the answer, if there is one of the key among them
static int parse_answer (
        const ByteArray* baAnswer,
        const VectorBA& vbaKeyIds,
        VectorBA& vbaCerts
)
{
    SmartBA sba_bundle;
    int ret = decode_answer(baAnswer, &sba_bundle);
    if ((ret != RET_OK) || sba_bundle.empty()) return ret;

    Pkcs7::SignedDataParser sdata_parser;
    ret = sdata_parser.parse(sba_bundle.get());
    if (ret != RET_OK) return ret;

    for (const auto& it : sdata_parser.getCerts()) {
        if (is_cert_of_key(it, vbaKeyIds)) {
            vbaCerts.swap(sdata_parser.getCerts());
            return RET_OK;
        }
    }
    return RET_UAPKI_CERT_NOT_FOUND;
}   //  parse_answer


int uapki_search_certs (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    int ret = RET_OK;
    LibraryConfig* lib_config = context.config();
    Cert::CerStore* cer_store = context.sessionCerStore();
    const bool permanent = ParsonHelper::jsonObjectGetBoolean(joParams, "permanent", false);
    JSON_Array* ja_urls = json_object_get_array(joParams, "urls");
    JSON_Array* ja_items = nullptr;
    vector<string> urls;
    vector<bool> answered;
    SmartBA sba_request;
    VectorBA vba_certs, vba_keyids;
    size_t idx_found = 0;

    if (!lib_config || !cer_store) return RET_UAPKI_GENERAL_ERROR;
    if (!lib_config->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    for (size_t i = 0; i < json_array_get_count(ja_urls); i++) {
        urls.push_back(ParsonHelper::jsonArrayGetString(ja_urls, i));
    }
    //  All the servers are asked at once, so their number is limited
    if (urls.empty() || (urls.size() > HttpHelper::MAX_SERVERS_AT_ONCE)) return RET_UAPKI_INVALID_PARAMETER;
    DO(parse_key_ids(joParams, vba_keyids));
    DO(encode_request(vba_keyids, &sba_request));

    answered.resize(urls.size(), false);
    DO(HttpHelper::postToAll(
        lib_config->getHttp(),
        urls,
        HttpHelper::CONTENT_TYPE_CMP_REQUEST,
        sba_request.get(),
        [&](const size_t index, const ByteArray* baAnswer) {
            answered[index] = (parse_answer(baAnswer, vba_keyids, vba_certs) == RET_OK);
            idx_found = index;
            return !vba_certs.empty();
        }
    ));

    if (vba_certs.empty() && (count(answered.begin(), answered.end(), true) == 0)) {
        SET_ERROR(RET_UAPKI_CONNECTION_ERROR);
    }

    DO_JSON(json_object_set_value(joResult, "added", json_value_init_array()));
    if (!vba_certs.empty()) {
        DO_JSON(json_object_set_string(joResult, "url", urls[idx_found].c_str()));
        DO(uapki_add_certs_to_store(*cer_store, Cert::NOT_TRUSTED, permanent, vba_certs, json_object_get_array(joResult, "added")));
    }
    else {
        DO_JSON(json_object_set_value(joResult, "notAnswered", json_value_init_array()));
        ja_items = json_object_get_array(joResult, "notAnswered");
        for (size_t i = 0; i < urls.size(); i++) {
            if (!answered[i]) {
                DO_JSON(json_array_append_string(ja_items, urls[i].c_str()));
            }
        }
    }

cleanup:
    return ret;
}
