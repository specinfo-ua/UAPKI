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

#define FILE_MARKER "uapki/api/key-get-csr.cpp"

#include "api-json-internal.h"
#include "certreq-builder.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "uapkif.h"
#include "uapki-ns.h"
#include "uapki-ns-verify.h"


using namespace std;
using namespace UapkiNS;


static int build_csr (
        CmStorageProxy& storage,
        const UapkiNS::AlgorithmIdentifier& aidSignAlgo,
        const ByteArray* baSubject,
        const ByteArray* baExtensions,
        ByteArray** baCsr
)
{
    int ret = RET_OK;
    CertReqBuilder certreq_builder;
    SmartBA sba_keyalgo, sba_pubkey;
    VectorBA vba_signatures;

    DO(certreq_builder.init(1));
    if (baSubject) {
        DO(certreq_builder.setSubject(baSubject));
    }

    DO(storage.keyGetPublicKey(&sba_keyalgo, &sba_pubkey));
    DO(certreq_builder.setSubjectPublicKeyInfo(sba_keyalgo.get(), sba_pubkey.get()));
    if (baExtensions) {
        DO(certreq_builder.addExtensions(baExtensions));
    }

    DO(certreq_builder.encodeTbs());
    DO(storage.keySign(
        aidSignAlgo.algorithm,
        aidSignAlgo.baParameters,
        SIGN_TYPE_DATA,
        { certreq_builder.getTbsEncoded() },
        vba_signatures
    ));

    DO(certreq_builder.encodeCertRequest(aidSignAlgo, vba_signatures[0]));
    *baCsr = certreq_builder.getCsrEncoded(true);

cleanup:
    return ret;
}

static int get_default_signalgo (
        CmStorageProxy& storage,
        string& signAlgo
)
{
    string s_keyinfo;
    int ret = storage.keyGetInfo(s_keyinfo);
    if (ret != RET_OK) return ret;

    ParsonHelper json;
    if (!json.parse(s_keyinfo.c_str())) return RET_UAPKI_INVALID_JSON_FORMAT;

    JSON_Array* ja_signalgo = json.getArray("signAlgo");
    if (json_array_get_count(ja_signalgo) > 0) {
        signAlgo = ParsonHelper::jsonArrayGetString(ja_signalgo, 0);
    }

    //  A key that does not sign (ML-KEM, DSTU 8961, X25519, X448) has no request
    return (!signAlgo.empty()) ? RET_OK : RET_UAPKI_UNSUPPORTED_ALG;
}

int uapki_key_get_csr (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    UapkiNS::AlgorithmIdentifier aid_signalgo;
    SmartBA sba_attrs, sba_csr, sba_subject;
    CertReqBuilder certreq_builder;

    CmStorageProxy* storage = context.openedStorage();
    if (!storage) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!storage->keyIsSelected()) return RET_UAPKI_KEY_NOT_SELECTED;

    if (joParams) {
        aid_signalgo.algorithm = ParsonHelper::jsonObjectGetString(joParams, "signAlgo");
        aid_signalgo.baParameters = json_object_get_base64(joParams, "signAlgoParams");
        sba_subject.set(json_object_get_base64(joParams, "subject"));
        sba_attrs.set(json_object_get_base64(joParams, "attributes"));
    }

    int ret = RET_OK;
    if (!aid_signalgo.isPresent()) {
        DO(get_default_signalgo(*storage, aid_signalgo.algorithm));
    }
    if (oid_is_equal(OID_RSA_PSS, aid_signalgo.algorithm.c_str())) {
        //  RSASSA-PSS: the parameters are present with a signature value (RFC 4055, 3.1). Without "signAlgoParams" they
        //  are those of SIGN: SHA-256, MGF1 with it, the salt of its length. The key signs with such a salt only
        HashAlg hash_algo = HashAlg::HASH_ALG_UNDEFINED;
        size_t salt_len = 0;
        if (!aid_signalgo.baParameters) {
            DO(Verify::rsaPssParamsEncode(HashAlg::HASH_ALG_SHA256, &aid_signalgo.baParameters));
        }
        else if (
            (Verify::rsaPssParamsDecode(aid_signalgo.baParameters, hash_algo, salt_len) != RET_OK) ||
            (salt_len != hash_get_size(hash_algo))
        ) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
    }

    ret = !ParsonHelper::jsonObjectGetBoolean(joParams, "ignoreProviderGetCsr", false)
        ? storage->keyGetCsr(
            aid_signalgo.algorithm,
            aid_signalgo.baParameters,
            sba_subject.get(),
            sba_attrs.get(),
            &sba_csr
        )
        : RET_UAPKI_NOT_SUPPORTED;
    switch (ret) {
    case RET_OK:
        break;
    case RET_UAPKI_NOT_SUPPORTED:
        DO(build_csr(
            *storage,
            aid_signalgo,
            sba_subject.get(),
            sba_attrs.get(),
            &sba_csr
        ));
        break;
    default:
        SET_ERROR(ret);
    }

    DO_JSON(json_object_set_base64(joResult, "bytes", sba_csr.get()));

cleanup:
    return ret;
}
