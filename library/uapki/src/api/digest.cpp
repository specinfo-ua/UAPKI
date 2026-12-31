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

#define FILE_MARKER "uapki/api/digest.cpp"

#include "api-json-internal.h"
#include "content-hasher.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "cer-store.h"
#include "uapki-ns-verify.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;
using namespace UapkiNS;


//  The octets of the public key of the signer by "signerPubkey": "certificate", "certId" or "spki", as in VERIFY
static int get_signer_pubkey (Context& context, JSON_Object* joSignerPubkey, ByteArray** baPubkey)
{
    int ret = RET_OK;
    SmartBA sba_pubdata, sba_rsae;
    Cert::CerItem* cer_parsed = nullptr;
    Cert::CerItem* cer_item = nullptr;
    SignAlg key_algo = SIGN_UNDEFINED;
    EcParamsId ec_paramsid = EC_PARAMS_ID_UNDEFINED;

    if (sba_pubdata.set(json_object_get_base64(joSignerPubkey, "certificate"))) {
        DO(Cert::parseCert(sba_pubdata.get(), &cer_parsed));
        cer_item = cer_parsed;
    }
    else if (sba_pubdata.set(json_object_get_base64(joSignerPubkey, "certId"))) {
        Cert::CerStore* cer_store = context.cerStore();
        if (!cer_store) {
            SET_ERROR(RET_UAPKI_GENERAL_ERROR);
        }
        DO(cer_store->getCertByCertId(sba_pubdata.get(), &cer_item));
    }
    else if (!sba_pubdata.set(json_object_get_base64(joSignerPubkey, "spki"))) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    DO(Verify::parseSpki((cer_item) ? cer_item->getSpki() : sba_pubdata.get(), &key_algo, &ec_paramsid, baPubkey, &sba_rsae));

cleanup:
    delete cer_parsed;
    return ret;
}

int uapki_digest (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    int ret = RET_OK;
    //  For a signature algorithm that signs the message itself (ML-DSA, DSTU 9212): the message representative
    std::vector<uint8_t> mu_prefix;
    bool is_mu = false;
    const char* s_hashalgo = nullptr;
    const char* s_signalgo = nullptr;
    HashAlg hash_algo = HashAlg::HASH_ALG_UNDEFINED;
    ContentHasher content_hasher;

    s_hashalgo = json_object_get_string(joParams, "hashAlgo");
    if (!s_hashalgo) {
        s_signalgo = json_object_get_string(joParams, "signAlgo");
    }
    if (!s_hashalgo && !s_signalgo) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    if (s_signalgo && signature_signs_message(s_signalgo)) {
        //  ML-DSA: what the key signs in place of the hash is the message representative (FIPS 204, external mu).
        //  It depends on the public key of the signer, which is given by "signerPubkey"
        SmartBA sba_pubkey;
        DO(get_signer_pubkey(context, json_object_get_object(joParams, "signerPubkey"), &sba_pubkey));
        DO(Verify::messageRepresentativePrefix(s_signalgo, sba_pubkey.get(), mu_prefix, hash_algo));
        is_mu = true;
        DO_JSON(json_object_set_string(joResult, "signAlgo", s_signalgo));
        DO_JSON(json_object_set_boolean(joResult, "messageRepresentative", 1));
    }
    else {
        hash_algo = (s_hashalgo) ? Verify::digestAlgoOfRequest(s_hashalgo) : hash_from_oid(s_signalgo);
    }
    if (hash_algo == HashAlg::HASH_ALG_UNDEFINED) {
        SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
    }
    //  id-shake256-len is named as id-shake256, as in SIGN and VERIFY
    DO_JSON(json_object_set_string(joResult, "hashAlgo", (s_hashalgo && !oid_is_equal(OID_SHA3_SHAKE256_LEN, s_hashalgo)) ? s_hashalgo : hash_to_oid(hash_algo)));

    if (ParsonHelper::jsonObjectHasValue(joParams, "bytes", JSONString)) {
        DO(content_hasher.setContent(json_object_get_base64(joParams, "bytes"), true));
    }
    else if (ParsonHelper::jsonObjectHasValue(joParams, "file", JSONString)) {
        DO(content_hasher.setContent(json_object_get_string(joParams, "file")));
    }
    else if (
        ParsonHelper::jsonObjectHasValue(joParams, "ptr", JSONString) &&
        ParsonHelper::jsonObjectHasValue(joParams, "size", JSONNumber)
    ) {
        SmartBA sba_ptr;
        (void)sba_ptr.set(json_object_get_hex(joParams, "ptr"));
        const uint8_t* ptr = ContentHasher::baToPtr(sba_ptr.get());
        size_t size = 0;
        if (!ptr || !ContentHasher::numberToSize(json_object_get_number(joParams, "size"), size)) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        DO(content_hasher.setContent(ptr, size));
    }
    else {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    if (is_mu) {
        SmartBA sba_hash, sba_mu;
        DO(content_hasher.digestWithAffixes(hash_algo, mu_prefix, std::vector<uint8_t>(), &sba_hash));
        DO(Verify::messageRepresentativeFinish(s_signalgo, sba_hash.get(), &sba_mu));
        DO_JSON(json_object_set_base64(joResult, "bytes", sba_mu.get()));
    }
    else {
        DO(content_hasher.digest(hash_algo));
        DO_JSON(json_object_set_base64(joResult, "bytes", content_hasher.getHashValue()));
    }

cleanup:
    return ret;
}
