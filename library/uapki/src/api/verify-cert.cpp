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

#define FILE_MARKER "uapki/api/verify-cert.cpp"

#include "api-json-internal.h"
#include "cert-validator.h"
#include "parson-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include "verify-status.h"
#include "uapki-debug.h"


#define DEBUG_OUTPUT_OUTSTREAM(msg,baData)
#ifndef DEBUG_OUTPUT_OUTSTREAM
DEBUG_OUTPUT_OUTSTREAM_FUNC
#define DEBUG_OUTPUT_OUTSTREAM(msg,baData) debug_output_stream(DEBUG_OUTSTREAM_FOPEN,"VERIFY_CERT",msg,baData)
#endif


using namespace std;
using namespace UapkiNS;


//  The chain built as for signing and VERIFY ends in a trusted root, every link verified
static int check_trusted_root (
        CertValidator::CertValidator& certValidator,
        Cert::CerItem* cerSubject,
        const uint64_t validateTime
)
{
    //  The trust is decided at the validation time (a certificate of a trusted list is trusted while its service
    //  is provided)
    vector<CertValidator::CertChainItem*> chain;
    int ret = certValidator.buildCertChain(CertValidator::CertEntity::UNDEFINED, cerSubject, chain, nullptr, validateTime);
    if (ret == RET_OK) {
        for (const auto it : chain) {
            ret = it->getSubject()->verify(it->getIssuer());
            if (ret != RET_OK) break;
        }
    }
    if (ret == RET_OK) {
        //  The same constraints of the chain as for signing and VERIFY
        for (const auto it : chain) {
            if (CertValidator::checkChainConstraints(*it, chain, false) != CertValidator::ChainConstraint::NONE) {
                ret = RET_UAPKI_INVALID_KEY_USAGE;
                break;
            }
        }
    }
    if (ret == RET_OK) {
        const CertValidator::CertChainItem* root = chain.back();
        if ((root->getCertEntity() != CertValidator::CertEntity::ROOT) || !root->isTrusted()) {
            ret = RET_UAPKI_CERT_NOT_TRUSTED;
        }
    }
    for (auto it : chain) {
        delete it;
    }
    return ret;
}   //  check_trusted_root

static bool check_validity_time (
        const Cert::CerItem* cerIssuer,
        const Cert::CerItem* cerSubject,
        const uint64_t validateTime
)
{
    const bool issuer_is_expired = (cerIssuer->checkValidity(validateTime) != RET_OK);
    const bool subject_is_expired = (cerSubject->checkValidity(validateTime) != RET_OK);
    return (issuer_is_expired || subject_is_expired);
}   //  check_validity_time


//  A CRL already known may tell of a revocation the response does not know: the same rule as for VERIFY and for the check before signing.
//  "validateByCRL" is added then, and the status is the one of the CRL
static int revocation_by_known_crl (
        CertValidator::CertValidator& certValidator,
        Cert::CerItem* cerSubject,
        const uint64_t validateTime,
        const CertValidator::ResultValidationByOcsp& byOcsp,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    if (byOcsp.singleResponseInfo.certStatus != UapkiNS::CertStatus::GOOD) return RET_OK;

    CertValidator::ResultValidationByCrl by_crl;
    DO_JSON(json_object_set_value(joResult, "validateByCRL", json_value_init_object()));
    if (
        (certValidator.validateByCrl(cerSubject, validateTime, false, by_crl, json_object_get_object(joResult, "validateByCRL"), true) == RET_OK) &&
        (by_crl.certStatus == UapkiNS::CertStatus::REVOKED) &&
        (by_crl.revokedCertItem.isFinal() || (by_crl.crlItem->getThisUpdate() > byOcsp.singleResponseInfo.msThisUpdate))
    ) {
        JSON_Object* jo_byocsp = json_object_get_object(joResult, "validateByOCSP");
        DO_JSON(json_object_set_string(jo_byocsp, "status", Crl::certStatusToStr(by_crl.certStatus)));
        DO_JSON(json_object_set_string(jo_byocsp, "revocationReason", Crl::crlReasonToStr(by_crl.revokedCertItem.crlReason)));
        DO_JSON(json_object_set_string(jo_byocsp, "revocationTime", TimeUtil::mtimeToFtime(by_crl.revokedCertItem.revocationDate).c_str()));
    }
    else {
        DO_JSON(json_object_remove(joResult, "validateByCRL"));
    }

cleanup:
    return ret;
}

int uapki_verify_cert (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    CertValidator::CertValidator cert_validator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;
    if (!cert_validator.getLibConfig()->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    int ret = RET_OK;
    Cert::CerItem* cer_issuer = nullptr;
    Cert::CerItem* cer_parsed = nullptr;
    Cert::CerItem* cer_subject = nullptr;
    SmartBA sba_encoded;
    string s_validatetime;
    const Cert::ValidationType validation_type = Cert::validationTypeFromStr(
        ParsonHelper::jsonObjectGetString(joParams, "validationType")
    );
    Cert::VerifyStatus verify_status = Cert::VerifyStatus::UNDEFINED;
    bool is_expired = false, is_selfsigned = false, need_updatecert = false;
    //  Off by default: the result of VERIFY_CERT stays as before for the callers that do not ask
    const bool check_trustedroot = ParsonHelper::jsonObjectGetBoolean(joParams, "checkTrustedRoot", false);
    uint64_t validate_time = 0;

    if (
        (validation_type == Cert::ValidationType::UNDEFINED) ||
        (validation_type == Cert::ValidationType::CHAIN)
    ) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    if (sba_encoded.set(json_object_get_base64(joParams, "bytes"))) {
        DO(Cert::parseCert(sba_encoded.get(), &cer_parsed));
        cer_subject = cer_parsed;
    }
    else {
        SmartBA sba_certid;
        if (sba_certid.set(json_object_get_base64(joParams, "certId"))) {
            //  Note: if cert not found the just return RET_UAPKI_CERT_NOT_FOUND without 'expectedCerts'
            DO(cert_validator.getCerStore()->getCertByCertId(sba_certid.get(), &cer_subject));
        }
        else {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
    }

    s_validatetime = ParsonHelper::jsonObjectGetString(joParams, "validateTime");
    need_updatecert = s_validatetime.empty();
    if (need_updatecert || (validation_type == Cert::ValidationType::OCSP)) {
        validate_time = TimeUtil::mtimeNow();
    }
    else {
        DO(TimeUtil::ftimeToMtime(s_validatetime, validate_time));
    }
    s_validatetime = TimeUtil::mtimeToFtime(validate_time);
    DO_JSON(json_object_set_string(joResult, "validateTime", s_validatetime.c_str()));

    DO(json_object_set_base64(joResult, "subjectCertId", cer_subject->getCertId()));
    DO(Cert::validityToJson(joResult, cer_subject));

    DO(cert_validator.getIssuerCert(cer_subject, &cer_issuer, is_selfsigned));
    is_expired = check_validity_time(cer_issuer, cer_subject, validate_time);
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "expired", is_expired));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "selfSigned", is_selfsigned));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "trusted", cer_subject->isTrusted()));
    (void)cer_subject->verify(cer_issuer, &verify_status);
    DO_JSON(json_object_set_string(joResult, "statusSignature", Cert::verifyStatusToStr(verify_status)));

    if (!is_selfsigned) {
        DO(json_object_set_base64(joResult, "issuerCertId", cer_issuer->getCertId()));
    }

    if (check_trustedroot) {
        DO(check_trusted_root(cert_validator, cer_subject, validate_time));
    }
 
    if (validation_type == Cert::ValidationType::CRL) {
        CertValidator::ResultValidationByCrl result_valbycrl;
        DO_JSON(json_object_set_value(joResult, "validateByCRL", json_value_init_object()));
        DO(cert_validator.validateByCrl(
            cer_subject,
            validate_time,
            need_updatecert,
            result_valbycrl,
            json_object_get_object(joResult, "validateByCRL")
        ));
    }
    else if (validation_type == Cert::ValidationType::OCSP) {
        JSON_Object* jo_resvalbyocsp = nullptr;
        DO_JSON(json_object_set_value(joResult, "validateByOCSP", json_value_init_object()));
        jo_resvalbyocsp = json_object_get_object(joResult, "validateByOCSP");
        if (!CertValidator::isStatusNotChecked(CertValidator::CertEntity::UNDEFINED, cer_subject)) {
            CertValidator::ResultValidationByOcsp result_valbyocsp;
            DO(cert_validator.validateByOcsp(
                cer_subject,
                cer_issuer,
                result_valbyocsp,
                jo_resvalbyocsp
            ));
            DO(revocation_by_known_crl(cert_validator, cer_subject, validate_time, result_valbyocsp, joResult));
        }
        else {
            const bool no_status = cer_subject->isNoRevocationCheck();
            if (!no_status) {
                DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_resvalbyocsp, "ocspNoCheck", true));
            }
            DO_JSON(json_object_set_string(jo_resvalbyocsp, "revocationNotChecked", no_status ? "noRevocationAvailable" : "ocspNoCheck"));
            DO_JSON(json_object_set_string(jo_resvalbyocsp, "status", Crl::certStatusToStr(UapkiNS::CertStatus::UNDEFINED)));
        }
    }

cleanup:
    if (ret != RET_OK) {
        (void)cert_validator.expectedCertsToJson(joResult, "expectedCerts");
        (void)cert_validator.expectedCrlsToJson(joResult, "expectedCrls");
    }
    delete cer_parsed;
    DEBUG_OUTPUT_OUTSTREAM("OCSP-request=", cert_validator.getOcspRequest());
    DEBUG_OUTPUT_OUTSTREAM("OCSP-response=", cert_validator.getOcspResponse());
    return ret;
}
