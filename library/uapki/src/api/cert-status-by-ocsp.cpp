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

#define FILE_MARKER "uapki/api/cert-status-by-ocsp.cpp"

#include "api-json-internal.h"
#include "cert-validator.h"
#include "oid-utils.h"
#include "parson-ba-utils.h"
#include "parson-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"


using namespace std;
using namespace UapkiNS;


//  A service method: it asks a responder and tells what it answered, with the certificates of the response, and how the
//  response is judged - the signature, the right of the responder (RFC 6960, 4.2.2.2), the nonce. No path to a trust
//  anchor is built here: a certificate is validated by VERIFY_CERT

//  A request by the hashes of the issuer: its certificate is looked for by them among the certificates the library
//  knows and the ones of the response
static Cert::CerItem* issuer_by_hashes (
        Cert::CerStore& cerStore,
        const HashAlg hashAlg,
        const ByteArray* baNameHash,
        const ByteArray* baKeyHash
)
{
    vector<Cert::CerItem*> candidates;
    if (hashAlg == HASH_ALG_UNDEFINED) return nullptr;

    cerStore.getCertsIf([hashAlg, baNameHash, baKeyHash](const Cert::CerItem& it) -> bool {
        SmartBA sba_publickey, sba_keyhash, sba_namehash;
        return (CertValidator::CertValidator::publicKeyFromSpki(it.getSpki(), &sba_publickey) == RET_OK) &&
            (::hash(hashAlg, sba_publickey.get(), &sba_keyhash) == RET_OK) && (ba_cmp(sba_keyhash.get(), baKeyHash) == 0) &&
            (::hash(hashAlg, it.getSubject(), &sba_namehash) == RET_OK) && (ba_cmp(sba_namehash.get(), baNameHash) == 0);
    }, candidates);

    return candidates.empty() ? nullptr : candidates[0];
}   //  issuer_by_hashes

//  The entry of the response about the certificate: of the issuer, if it is known, else by the serial number
static bool find_single_response (
        Ocsp::OcspHelper& ocspHelper,
        Cert::CerItem* cerIssuer,
        const ByteArray* baSerialNumber,
        size_t& index
)
{
    if (cerIssuer) {
        SmartBA sba_publickey;
        (void)CertValidator::CertValidator::publicKeyFromSpki(cerIssuer->getSpki(), &sba_publickey);
        return (ocspHelper.findSingleResponse(
            cerIssuer->getSubject(), cerIssuer->getKeyId(), sba_publickey.get(), baSerialNumber, false, index
        ) == RET_OK);
    }

    for (index = 0; index < ocspHelper.countSingleResponses(); index++) {
        SmartBA sba_serialnumber;
        if (
            (ocspHelper.getSerialNumberFromCertId(index, &sba_serialnumber) == RET_OK) &&
            (ba_cmp(sba_serialnumber.get(), baSerialNumber) == 0)
        ) return true;
    }
    return false;
}   //  find_single_response

//  The response is parsed and its status is successful: everything it tells goes to the result, whatever the judgement is
static int response_to_json (
        Context& context,
        CertValidator::CertValidator& certValidator,
        Ocsp::OcspHelper& ocspHelper,
        const ByteArray* baResponse,
        const ByteArray* baSerialNumber,
        Cert::CerItem* cerIssuer,
        const HashAlg hashIssuer,
        const ByteArray* baIssuerNameHash,
        const ByteArray* baIssuerKeyHash,
        const ByteArray* baIssuerName,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    Cert::CerStore& cer_store = *certValidator.getCerStore();
    CertValidator::ResultValidationByOcsp result_validation;
    Ocsp::OcspHelper::SingleResponseInfo& single = result_validation.singleResponseInfo;
    SignatureVerifyStatus status_sign = SignatureVerifyStatus::INDETERMINATE;
    VectorBA vba_encodedcerts;
    vector<Cert::CerStore::AddedCerItem> added_ceritems;
    JSON_Array* ja_certs = nullptr;
    JSON_Array* ja_certids = nullptr;
    size_t idx_single = 0;
    bool is_found = false, is_checked = false, is_authorized = false, by_trustlist = false, by_itself = false, nonce_matches = true;
    Cert::CerItem* cer_subject = nullptr;

    //  The certificates of the response: in the store of this call, not in the cache of certificates. They are told as they
    //  are: one the library cannot read is not an error of the method
    (void)ocspHelper.getCerts(vba_encodedcerts);
    if (!vba_encodedcerts.empty()) {
        (void)cer_store.addCerts(Cert::NOT_TRUSTED, Cert::NOT_PERMANENT, vba_encodedcerts, added_ceritems);
    }
    DO_JSON(json_object_set_value(joResult, "certificates", json_value_init_array()));
    ja_certs = json_object_get_array(joResult, "certificates");
    for (const auto& it : vba_encodedcerts) {
        DO(json_array_append_base64(ja_certs, it));
    }
    DO_JSON(json_object_set_value(joResult, "certIds", json_value_init_array()));
    ja_certids = json_object_get_array(joResult, "certIds");
    for (const auto& it : added_ceritems) {
        if (!it.cerItem) continue;
        DO(json_array_append_base64(ja_certids, it.cerItem->getCertId()));
        if (it.cerItem->equalSerialNumber(baSerialNumber)) {
            DO_JSON(json_object_set_base64(joResult, "certId", it.cerItem->getCertId()));
        }
    }
    DO_JSON(json_object_set_string(joResult, "producedAt", TimeUtil::mtimeToFtime(ocspHelper.getProducedAt()).c_str()));

    if (!cerIssuer) {
        cerIssuer = issuer_by_hashes(cer_store, hashIssuer, baIssuerNameHash, baIssuerKeyHash);
    }

    DO(ocspHelper.scanSingleResponses());
    is_found = find_single_response(ocspHelper, cerIssuer, baSerialNumber, idx_single);
    if (is_found) {
        single = ocspHelper.getSingleResponseInfo(idx_single);
    }
    result_validation.msProducedAt = ocspHelper.getProducedAt();
    DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(single.certStatus)));
    if (is_found) {
        DO_JSON(json_object_set_string(joResult, "thisUpdate", TimeUtil::mtimeToFtime(single.msThisUpdate).c_str()));
        if (single.msNextUpdate > 0) {
            DO_JSON(json_object_set_string(joResult, "nextUpdate", TimeUtil::mtimeToFtime(single.msNextUpdate).c_str()));
        }
        if (single.certStatus == UapkiNS::CertStatus::REVOKED) {
            DO_JSON(json_object_set_string(joResult, "revocationReason", Crl::crlReasonToStr(single.revocationReason)));
            DO_JSON(json_object_set_string(joResult, "revocationTime", TimeUtil::mtimeToFtime(single.msRevocationTime).c_str()));
        }
    }

    if (ocspHelper.getNonce()) {
        nonce_matches = (ocspHelper.checkNonce() == RET_OK);
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "nonceMatches", nonce_matches));
    }

    //  The signature: the certificate of the responder is found by responderID. Not found - the signature is not verified
    (void)certValidator.verifyResponseData(ocspHelper, cerIssuer, result_validation, joResult);
    if (result_validation.cerResponder) {
        (void)ocspHelper.verifyTbsResponseData(result_validation.cerResponder->getSpki(), status_sign);
    }
    DO_JSON(json_object_set_string(joResult, "statusSignature", verifyStatusToStr(status_sign)));

    //  The right of the responder (RFC 6960, 4.2.2.2): not checked if the issuer or the certificate of the responder is not known
    is_checked = (result_validation.cerResponder && cerIssuer);
    if (is_checked) {
        is_authorized = (certValidator.authorizeOcspResponder(
            result_validation.cerResponder, cerIssuer, result_validation.msProducedAt, by_trustlist
        ) == RET_OK);
    }
    DO_JSON(json_object_set_string(joResult, "responderAuthorization", !is_checked ? "NOT_CHECKED" : is_authorized ? "AUTHORIZED" : "NOT_AUTHORIZED"));
    if (by_trustlist) {
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "responderByTrustList", true));
    }

    if (cerIssuer) {
        (void)cer_store.getCertByIssuerAndSN(cerIssuer->getSubject(), baSerialNumber, &cer_subject);
    }
    else if (baIssuerName) {
        (void)cer_store.getCertByIssuerAndSN(baIssuerName, baSerialNumber, &cer_subject);
    }
    //  What the certificate says about itself is not the word of the CA: it is told as it is, with this mark, and is not cached
    by_itself = CertValidator::isSignedBySubject(result_validation, cer_subject, cerIssuer);
    if (by_itself) {
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "signedBySubject", true));
    }

    //  The status gets to the cache only by a response with a right signature of an authorized responder and the nonce of
    //  the request, only while it may be used from the cache, and not instead of a response issued later
    if (is_found && cer_subject && !by_itself && (status_sign == SignatureVerifyStatus::VALID) && is_authorized && nonce_matches) {
        const uint64_t valid_time = context.config()->getOcsp().cacheValidTime(single.msThisUpdate, single.msNextUpdate);
        lock_guard<mutex> lock(cer_subject->getStatusMutex());
        Cert::CertStatusInfo& cached = cer_subject->getCertStatusByOcsp();
        if ((valid_time > TimeUtil::mtimeNow()) && (single.msThisUpdate >= cached.thisUpdate)) {
            DO(cached.set(single.certStatus, valid_time, baResponse, single.msThisUpdate, single.msNextUpdate));
        }
    }

cleanup:
    return ret;
}   //  response_to_json

int uapki_cert_status_by_ocsp (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    CertValidator::CertValidator cert_validator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;
    if (!cert_validator.getLibConfig()->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    int ret = RET_OK;
    Ocsp::OcspHelper ocsp_helper;
    Cert::CerStore& cer_store = *cert_validator.getCerStore();
    Cert::CerItem* cer_issuer = nullptr;
    SmartBA sba_issuercertid, sba_serialnumber, sba_issuerbytes, sba_issuerpublickey, sba_resp;
    SmartBA sba_issuernamehash, sba_issuerkeyhash;
    HashAlg hash_issuer = HASH_ALG_UNDEFINED;

    const string s_url = ParsonHelper::jsonObjectGetString(joParams, "url");
    const uint32_t nonce_len = ParsonHelper::jsonObjectGetUint32(joParams, "nonceLen", 0);
    sba_issuercertid.set(json_object_get_base64(joParams, "issuerCertId"));
    sba_serialnumber.set(json_object_get_hex(joParams, "serialNumber"));

    if (sba_serialnumber.empty()) return RET_UAPKI_INVALID_PARAMETER;

    DO(ocsp_helper.init());
    if (!sba_issuercertid.empty()) {
        //  Note: if cert not found the just return RET_UAPKI_CERT_NOT_FOUND without 'expectedCerts'
        DO(cer_store.getCertByCertId(sba_issuercertid.get(), &cer_issuer));
        //  The certificate itself is not given: the hash is chosen by the signature of the issuer certificate
        DO(CertValidator::CertValidator::publicKeyFromSpki(cer_issuer->getSpki(), &sba_issuerpublickey));
        DO(ocsp_helper.addIssuerAndSN(
            cer_issuer->getOcspHashAlgo(),
            cer_issuer->getSubject(),
            sba_issuerpublickey.get(),
            sba_serialnumber.get()
        ));
    }
    else {
        UapkiNS::AlgorithmIdentifier aid_hashalgo;

        aid_hashalgo.algorithm = ParsonHelper::jsonObjectGetString(joParams, "hashAlgo");
        hash_issuer = hash_from_oid(aid_hashalgo.algorithm.c_str());
        sba_issuerbytes.set(json_object_get_base64(joParams, "issuerBytes"));
        sba_issuernamehash.set(json_object_get_hex(joParams, "issuerNameHash"));
        sba_issuerkeyhash.set(json_object_get_hex(joParams, "issuerKeyHash"));

        if (
            !aid_hashalgo.isPresent() ||
            sba_issuerkeyhash.empty()
        ) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        else if (sba_issuernamehash.empty()) {
            if (hash_issuer == HASH_ALG_UNDEFINED) {
                SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
            }
            DO(::hash(hash_issuer, sba_issuerbytes.get(), &sba_issuernamehash));
        }

        DO(ocsp_helper.addCertId(
            aid_hashalgo,
            sba_issuernamehash.get(),
            sba_issuerkeyhash.get(),
            sba_serialnumber.get())
        );
    }

    if ((nonce_len >= Ocsp::NONCE_MINLEN) && (nonce_len <= Ocsp::NONCE_MAXLEN)) {
        DO(ocsp_helper.genNonce(nonce_len));
    }

    DO(ocsp_helper.encodeRequest());

    DO(json_object_set_base64(joResult, "requestBytes", ocsp_helper.getRequestEncoded()));

    if (!s_url.empty()) {
        if (context.config()->getOffline()) {
            SET_ERROR(RET_UAPKI_OFFLINE_MODE);
        }

        DO(HttpHelper::post(
            context.config()->getHttp(),
            s_url,
            HttpHelper::CONTENT_TYPE_OCSP_REQUEST,
            ocsp_helper.getRequestEncoded(),
            &sba_resp
        ));

        if (sba_resp.empty()) {
            SET_ERROR(RET_UAPKI_OCSP_RESPONSE_INVALID);
        }
        DO(json_object_set_base64(joResult, "bytes", sba_resp.get()));

        ret = ocsp_helper.parseResponse(sba_resp.get());
        DO_JSON(json_object_set_string(joResult, "responseStatus", Ocsp::responseStatusToStr(ocsp_helper.getResponseStatus())));
        DO(ret);
        if (ocsp_helper.getResponseStatus() != Ocsp::ResponseStatus::SUCCESSFUL) {
            SET_ERROR(RET_UAPKI_OCSP_RESPONSE_NOT_SUCCESSFUL);
        }

        DO(response_to_json(
            context,
            cert_validator,
            ocsp_helper,
            sba_resp.get(),
            sba_serialnumber.get(),
            cer_issuer,
            hash_issuer,
            sba_issuernamehash.get(),
            sba_issuerkeyhash.get(),
            sba_issuerbytes.get(),
            joResult
        ));
    }

cleanup:
    return ret;
}
