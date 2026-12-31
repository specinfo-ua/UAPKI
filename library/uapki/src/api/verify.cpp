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

#define FILE_MARKER "uapki/api/verify.cpp"

#include "api-json-internal.h"
#include "doc-json.h"
#include "archive-timestamp-helper.h"
#include "attribute-helper.h"
#include "content-hasher.h"
#include "doc-verify.h"
#include "http-helper.h"
#include "parson-helper.h"
#include "ocsp-helper.h"
#include "signature-format.h"
#include "signeddata-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "tsp-helper.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include "uapki-ns-verify.h"
#include <algorithm>
#include <set>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif

#define DEBUG_OUTPUT_OUTSTREAM(msg,baData)
#ifndef DEBUG_OUTPUT_OUTSTREAM
DEBUG_OUTPUT_OUTSTREAM_FUNC
#define DEBUG_OUTPUT_OUTSTREAM(msg,baData) debug_output_stream(DEBUG_OUTSTREAM_FOPEN,"VERIFY",msg,baData)
#endif


using namespace std;
using namespace UapkiNS;

extern "C" const char* error_code_to_str (int errorCode);


//  A record of =cryptographicAlgorithms=: {"algorithm", "keySizeBelow" (a key), "reliableUntil": "YYYY-MM-DD", or "" - no end date}
static int crypto_rule_from_json (
        const JSON_Object* joRule,
        Doc::Verify::CryptoRule& rule
)
{
    static const set<string> HASHES = {
        "SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "SHA512-224", "SHA512-256", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
        "GOST34311", "DSTU7564-256", "DSTU7564-384", "DSTU7564-512"
    };
    static const set<string> KEYS = { "RSA", "EC" };

    string s_date;
    bool has_date = false;
    rule = Doc::Verify::CryptoRule{ string(), 0, 0, false };
    for (size_t i = 0; i < json_object_get_count(joRule); i++) {
        const string s_key = json_object_get_name(joRule, i);
        const JSON_Value* jv = json_object_get_value_at(joRule, i);
        const char* s_value = json_value_get_string(jv);
        if ((s_key == "algorithm") && s_value) {
            rule.algorithm = s_value;
        }
        else if ((s_key == "reliableUntil") && s_value) {
            s_date = s_value;
            has_date = true;
        }
        else if ((s_key == "keySizeBelow") && (json_value_get_type(jv) == JSONNumber)) {
            const double size = json_value_get_number(jv);
            if ((size < 1) || (size > 65536) || (size != (double)(uint32_t)size)) return RET_UAPKI_INVALID_PARAMETER;
            rule.keySizeBelow = (uint32_t)size;
        }
        else {
            return RET_UAPKI_INVALID_PARAMETER;
        }
    }

    if (KEYS.count(rule.algorithm) > 0) {
        if (rule.keySizeBelow == 0) rule.keySizeBelow = Doc::Verify::CryptoRule::ANY_KEY_SIZE;
    }
    else if ((HASHES.count(rule.algorithm) == 0) || (rule.keySizeBelow > 0)) {
        return RET_UAPKI_INVALID_PARAMETER;
    }
    if (!has_date) return RET_UAPKI_INVALID_PARAMETER;
    if (s_date.empty()) return RET_OK;
    const bool is_date = (TimeUtil::ftimeToMtime(s_date + " 00:00:00", rule.msEnd) == RET_OK) && (rule.msEnd > 0);
    return is_date ? RET_OK : RET_UAPKI_INVALID_PARAMETER;
}

//  =validationPolicy= (FULL-ETSI): the name of a policy, or an object with the values that differ from the
//  policy "basedOn". A name or a field the library does not know is an error: a policy is not applied in part
int UapkiNS::validationPolicyFromJson (
        JSON_Object* joParams,
        Doc::Verify::ValidationPolicy& policy
)
{
    if (!ParsonHelper::jsonObjectHasValue(joParams, "validationPolicy")) return RET_OK;

    if (ParsonHelper::jsonObjectHasValue(joParams, "validationPolicy", JSONString)) {
        const string s_name = ParsonHelper::jsonObjectGetString(joParams, "validationPolicy");
        return policy.setNamed(s_name) ? RET_OK : RET_UAPKI_INVALID_PARAMETER;
    }

    JSON_Object* jo_policy = json_object_get_object(joParams, "validationPolicy");
    if (!jo_policy) return RET_UAPKI_INVALID_PARAMETER;

    //  The named policy first: the other fields change its values, whatever their order in the object
    policy.basedOn = ParsonHelper::jsonObjectHasValue(jo_policy, "basedOn", JSONString)
        ? ParsonHelper::jsonObjectGetString(jo_policy, "basedOn") : string(Doc::Verify::ValidationPolicy::NAME_UKRAINE_DEFAULT);
    {
        const string s_basedon = policy.basedOn;
        if (!policy.setNamed(s_basedon)) return RET_UAPKI_INVALID_PARAMETER;
        policy.basedOn = s_basedon;
    }
    for (size_t i = 0; i < json_object_get_count(jo_policy); i++) {
        const string s_key = json_object_get_name(jo_policy, i);
        const JSON_Value* jv = json_object_get_value_at(jo_policy, i);
        const JSON_Value_Type type = json_value_get_type(jv);
        const string s_value = (type == JSONString) ? string(json_value_get_string(jv)) : string();
        if (s_key == "basedOn") {
            if (type != JSONString) return RET_UAPKI_INVALID_PARAMETER;
            continue;
        }
        policy.name = Doc::Verify::ValidationPolicy::NAME_CUSTOM;
        if (s_key == "revocationFreshness") {
            const double value = (type == JSONNumber) ? json_value_get_number(jv) : -1;
            if ((value < 0) || (value > Doc::Verify::ValidationPolicy::REVOCATION_FRESHNESS_MAX) || (value != (double)(uint32_t)value)) return RET_UAPKI_INVALID_PARAMETER;
            policy.hasRevocationFreshness = true;
            policy.revocationFreshness = (uint32_t)value;
        }
        else if (s_key == "tsaExtendedKeyUsage") {
            if (s_value == "allowAdditional") policy.tsaAdditionalKeyPurposes = true;
            else if (s_value == "strict") policy.tsaAdditionalKeyPurposes = false;
            else return RET_UAPKI_INVALID_PARAMETER;
        }
        else if (s_key == "cryptographicConstraints") {
            if (s_value == "off") policy.cryptoLevel = Doc::Verify::CryptoLevel::OFF;
            else if (s_value == "warning") policy.cryptoLevel = Doc::Verify::CryptoLevel::WARNING;
            else if (s_value == "fail") policy.cryptoLevel = Doc::Verify::CryptoLevel::FAIL;
            else return RET_UAPKI_INVALID_PARAMETER;
        }
        else if (s_key == "cryptographicAlgorithms") {
            //  A record replaces the constraint of the same algorithm and key size, or adds one; for keys of any size - all the ones of
            //  the family
            if (type != JSONArray) return RET_UAPKI_INVALID_PARAMETER;
            const JSON_Array* ja_rules = json_value_get_array(jv);
            for (size_t j = 0; j < json_array_get_count(ja_rules); j++) {
                const JSON_Object* jo_rule = json_array_get_object(ja_rules, j);
                Doc::Verify::CryptoRule rule;
                if (!jo_rule || (crypto_rule_from_json(jo_rule, rule) != RET_OK)) return RET_UAPKI_INVALID_PARAMETER;
                if (rule.keySizeBelow == Doc::Verify::CryptoRule::ANY_KEY_SIZE) {
                    policy.cryptoRules.erase(std::remove_if(policy.cryptoRules.begin(), policy.cryptoRules.end(), [&rule](const Doc::Verify::CryptoRule& it) {
                        return (it.algorithm == rule.algorithm);
                    }), policy.cryptoRules.end());
                }
                bool replaced = false;
                for (auto& it : policy.cryptoRules) {
                    if ((it.algorithm == rule.algorithm) && (it.keySizeBelow == rule.keySizeBelow)) {
                        it = rule;
                        replaced = true;
                    }
                }
                if (!replaced) policy.cryptoRules.push_back(rule);
            }
        }
        else if (s_key == "timeStampDelay") {
            const double value = (type == JSONNumber) ? json_value_get_number(jv) : -1;
            if ((value < 0) || (value > 525600) || (value != (double)(uint32_t)value)) return RET_UAPKI_INVALID_PARAMETER;
            policy.timeStampDelay = (uint32_t)value;
        }
        else if (s_key == "certificatePathModel") {
            if (s_value == "shell") policy.chainModel = false;
            else if (s_value == "chain") policy.chainModel = true;
            else return RET_UAPKI_INVALID_PARAMETER;
        }
        else if (s_key == "pastValidation") {
            if (s_value == "bestSignatureTime") policy.pastValidationByPoe = false;
            else if (s_value == "proofOfExistence") policy.pastValidationByPoe = true;
            else return RET_UAPKI_INVALID_PARAMETER;
        }
        else if (s_key == "tsaTrust") {
            if (s_value == "timeStampTime") policy.tsaTrustByProofOfExistence = false;
            else if (s_value == "proofOfExistence") policy.tsaTrustByProofOfExistence = true;
            else return RET_UAPKI_INVALID_PARAMETER;
        }
        else if (s_key == "signerKeyUsage") {
            if (s_value == "digitalSignatureOrNonRepudiation") policy.signerNonRepudiation = false;
            else if (s_value == "nonRepudiation") policy.signerNonRepudiation = true;
            else return RET_UAPKI_INVALID_PARAMETER;
        }
        else if ((s_key == "caRemovesExpiredCerts") || (s_key == "checkCriticalExtensions")) {
            if (type != JSONBoolean) return RET_UAPKI_INVALID_PARAMETER;
            const bool value = (json_value_get_boolean(jv) != 0);
            if (s_key == "caRemovesExpiredCerts") policy.caRemovesExpiredCerts = value;
            else policy.checkCriticalExtensions = value;
        }
        else {
            return RET_UAPKI_INVALID_PARAMETER;
        }
    }

    return RET_OK;
}   //  validationPolicyFromJson

static int parse_verify_options (
        const LibraryConfig& config,
        JSON_Object* joParams,
        Doc::Verify::VerifyOptions& verifyOptions
)
{
    if (joParams) {
        verifyOptions.validationType = Doc::Verify::validationTypeFromStr(
            ParsonHelper::jsonObjectGetString(joParams, "validationType")
        );
        if (verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::UNDEFINED) return RET_UAPKI_INVALID_PARAMETER;
        //  By default as in the library config (INIT: validationByCrl)
        verifyOptions.onlyCrl = ParsonHelper::jsonObjectGetBoolean(joParams, "onlyCrl", config.getValidationByCrl());
        //  FULL-ETSI: the time the caller attests the signature existed at
        if (ParsonHelper::jsonObjectHasValue(joParams, "proofOfExistenceTime")) {
            const string s_time = ParsonHelper::jsonObjectGetString(joParams, "proofOfExistenceTime");
            if (s_time.empty() || (TimeUtil::ftimeToMtime(s_time, verifyOptions.msProvidedPoe) != RET_OK) || (verifyOptions.msProvidedPoe == 0)) {
                return RET_UAPKI_INVALID_PARAMETER;
            }
        }
        verifyOptions.verifySignerInfoIndex = ParsonHelper::jsonObjectGetInt32(joParams, "verifySignerInfoIndex", -1);
        //  FULL-ETSI: an unknown critical extension makes a certificate unusable (RFC 5280, 4.2), unless switched off
        verifyOptions.checkCriticalExtensions = ParsonHelper::jsonObjectGetBoolean(joParams, "checkCriticalExtensions",
            verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::FULL_ETSI);
        verifyOptions.caRemovesExpiredCerts = ParsonHelper::jsonObjectGetBoolean(joParams, "caRemovesExpiredCerts", false);
        if (verifyOptions.verifySignerInfoIndex < -1) return RET_UAPKI_INVALID_PARAMETER;
        if (verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::FULL_ETSI) {
            //  The constraints are the ones of the validation policy. onlyCrl stays an option of the request: the
            //  revocation data of the signature is used as it is (CRL, OCSP); when it is absent or does not meet the
            //  requirements, the request to an OCSP responder is skipped and the status is looked for by CRL
            //  The policy of a request that does not name one is of the library config (INIT: validationPolicy)
            if (config.getValidationPolicy()) {
                verifyOptions.policy = *config.getValidationPolicy();
            }
            const int ret = validationPolicyFromJson(joParams, verifyOptions.policy);
            if (ret != RET_OK) return ret;
            verifyOptions.checkCriticalExtensions = verifyOptions.policy.checkCriticalExtensions;
            verifyOptions.caRemovesExpiredCerts = verifyOptions.policy.caRemovesExpiredCerts;
        }
    }

    return RET_OK;
}   //  parse_verify_options

static int result_attr_timestamp_to_json (
        JSON_Object* joResult,
        const char* attrName,
        const Doc::Verify::AttrTimeStamp& attrTS
)
{
    int ret = RET_OK;

    if (attrTS.isPresent()) {
        JSON_Object* jo_attr = joResult;
        if (attrName) {
            json_object_set_value(joResult, attrName, json_value_init_object());
            jo_attr = json_object_get_object(joResult, attrName);
        }
        DO_JSON(json_object_set_string(jo_attr, "genTime", TimeUtil::mtimeToFtime(attrTS.msGenTime).c_str()));
        DO_JSON(json_object_set_string(jo_attr, "policyId", attrTS.policy.c_str()));
        DO_JSON(json_object_set_string(jo_attr, "hashAlgo", attrTS.hashAlgo.c_str()));
        DO(json_object_set_base64(jo_attr, "hashedMessage", attrTS.hashedMessage.get()));
        DO_JSON(json_object_set_string(jo_attr, "statusDigest", verifyStatusToStr(attrTS.statusDigest)));
        DO_JSON(json_object_set_string(jo_attr, "statusSignature", verifyStatusToStr(attrTS.statusSignature)));
        if (attrTS.statusCertificate != DataVerifyStatus::UNDEFINED) {
            DO_JSON(json_object_set_string(jo_attr, "statusCertificate", verifyStatusToStr(attrTS.statusCertificate)));
        }
        if (attrTS.cerSigner) {
            DO(json_object_set_base64(jo_attr, "signerCertId", attrTS.cerSigner->getCertId()));
        }
    }

cleanup:
    return ret;
}   //  result_attr_timestamp_to_json

//  Several time-stamps of a kind: all of them, besides the one that counts
static int result_timestamps_to_json (
        JSON_Object* joResult,
        const char* key,
        const vector<shared_ptr<Doc::Verify::AttrTimeStamp>>& timeStamps
)
{
    if (timeStamps.size() < 2) return RET_OK;

    int ret = RET_OK;
    JSON_Array* ja_timestamps = nullptr;
    DO_JSON(json_object_set_value(joResult, key, json_value_init_array()));
    ja_timestamps = json_object_get_array(joResult, key);
    for (const auto& it : timeStamps) {
        if (!it->isPresent()) continue;
        DO_JSON(json_array_append_value(ja_timestamps, json_value_init_object()));
        DO(result_attr_timestamp_to_json(json_array_get_object(ja_timestamps, json_array_get_count(ja_timestamps) - 1), nullptr, *it));
    }

cleanup:
    return ret;
}   //  result_timestamps_to_json

static int result_attributes_to_json (
        JSON_Object* joResult,
        const char* key,
        const vector<UapkiNS::Attribute>& attrs
)
{
    if (attrs.empty()) return RET_OK;

    int ret = RET_OK;
    json_object_set_value(joResult, key, json_value_init_array());
    JSON_Array* ja_attrs = json_object_get_array(joResult, key);
    for (size_t i = 0; i < attrs.size(); i++) {
        const UapkiNS::Attribute& attr = attrs[i];
        json_array_append_value(ja_attrs, json_value_init_object());
        JSON_Object* jo_attr = json_array_get_object(ja_attrs, i);
        DO_JSON(json_object_set_string(jo_attr, "type", attr.type.c_str()));
        DO(json_object_set_base64(jo_attr, "bytes", attr.baValues));
    }

cleanup:
    return ret;
}   //  result_attributes_to_json

static int result_certchainitem_valbycrl_to_json (
        JSON_Object* joResult,
        const Doc::Verify::ResultValidationByCrl& resultValByCrl,
        string& statusValidation
)
{
    int ret = RET_OK;
    const Crl::CrlItem* crl_item = resultValByCrl.crlItem;
    const Crl::RevokedCertItem& revcert_item = resultValByCrl.revokedCertItem;

    if (crl_item) {
        string s_commonname;
        DO(rdnameFromName(crl_item->getTbsCrl()->issuer, OID_X520_CommonName, s_commonname));
        DO(json_object_set_base64(joResult, "crlId", crl_item->getCrlId()));
        DO_JSON(json_object_set_string(joResult, "CN", s_commonname.c_str()));
        DO_JSON(json_object_set_string(joResult, "thisUpdate", TimeUtil::mtimeToFtime(crl_item->getThisUpdate()).c_str()));
        DO_JSON(json_object_set_string(joResult, "nextUpdate", TimeUtil::mtimeToFtime(crl_item->getNextUpdate()).c_str()));
        DO(json_object_set_hex(joResult, "crlNumber", crl_item->getCrlNumber()));
        if (crl_item->getDeltaCrl()) {
            DO(json_object_set_hex(joResult, "deltaCrlIndicator", crl_item->getDeltaCrl()));
        }
        if (resultValByCrl.cerIssuer) {
            DO(json_object_set_base64(joResult, "issuerCertId", resultValByCrl.cerIssuer->getCertId()));
        }
        DO_JSON(json_object_set_string(joResult, "statusSignature", Cert::verifyStatusToStr(crl_item->getStatusSign())));
    }

    DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(resultValByCrl.certStatus)));

    if (revcert_item.crlReason != UapkiNS::CrlReason::UNDEFINED) {
        DO_JSON(json_object_set_string(joResult, "revocationReason", Crl::crlReasonToStr(revcert_item.crlReason)));
        const string s_revoktime = TimeUtil::mtimeToFtime(revcert_item.revocationDate);
        DO_JSON(json_object_set_string(joResult, "revocationTime", s_revoktime.c_str()));
    }

    statusValidation = verifyStatusToStr((
        crl_item &&
        (crl_item->getStatusSign() == Cert::VerifyStatus::VALID) &&
        (resultValByCrl.certStatus == UapkiNS::CertStatus::GOOD)
    ) ? SignatureVerifyStatus::VALID : SignatureVerifyStatus::INVALID);

cleanup:
    return ret;
}   //  result_certchainitem_valbycrl_to_json

static int result_certchainitem_valbyocsp_to_json (
        JSON_Object* joResult,
        const Doc::Verify::ResultValidationByOcsp& resultValByOcsp,
        const uint64_t bestSignatureTime,
        string& statusValidation
)
{
    int ret = RET_OK;
    const Ocsp::OcspHelper::SingleResponseInfo& singleresp_info = resultValByOcsp.singleResponseInfo;

    DO_JSON(json_object_set_string(joResult, "source", CertValidator::dataSourceToStr(resultValByOcsp.dataSource)));
    DO_JSON(json_object_set_string(joResult, "responseStatus", Ocsp::responseStatusToStr(resultValByOcsp.responseStatus)));
    DO_JSON(json_object_set_string(joResult, "producedAt", TimeUtil::mtimeToFtime(resultValByOcsp.msProducedAt).c_str()));
    DO_JSON(json_object_set_string(joResult, "statusSignature", verifyStatusToStr(resultValByOcsp.statusSignature)));
    if (resultValByOcsp.cerResponder) {
        DO(json_object_set_base64(joResult, "signerCertId", resultValByOcsp.cerResponder->getCertId()));
    }
    if (resultValByOcsp.responderByTrustList) {
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "responderByTrustList", true));
    }
    if (resultValByOcsp.responderNotAuthorized) {
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "responderNotAuthorized", true));
    }

    DO_JSON(json_object_set_string(joResult, "status", Crl::certStatusToStr(singleresp_info.certStatus)));

    DO_JSON(json_object_set_string(joResult, "thisUpdate", TimeUtil::mtimeToFtime(singleresp_info.msThisUpdate).c_str()));
    if (singleresp_info.msNextUpdate > 0) {
        DO_JSON(json_object_set_string(joResult, "nextUpdate", TimeUtil::mtimeToFtime(singleresp_info.msNextUpdate).c_str()));
    }
    if (singleresp_info.revocationReason != UapkiNS::CrlReason::UNDEFINED) {
        DO_JSON(json_object_set_string(joResult, "revocationReason", Crl::crlReasonToStr(singleresp_info.revocationReason)));
        DO_JSON(json_object_set_string(joResult, "revocationTime", TimeUtil::mtimeToFtime(singleresp_info.msRevocationTime).c_str()));
    }

    //  Revoked after the best signature time: valid when signed (as by a CRL at that time)
    statusValidation = verifyStatusToStr((
        (resultValByOcsp.statusSignature == SignatureVerifyStatus::VALID) && (
            (singleresp_info.certStatus == UapkiNS::CertStatus::GOOD) || (
                (singleresp_info.certStatus == UapkiNS::CertStatus::REVOKED) &&
                (bestSignatureTime > 0) &&
                (singleresp_info.msRevocationTime > bestSignatureTime)
            )
        )
    ) ? SignatureVerifyStatus::VALID : SignatureVerifyStatus::INVALID);

cleanup:
    return ret;
}   //  result_certchainitem_valbyocsp_to_json

static int result_certchainitem_to_json (
        JSON_Object* joResult,
        const Doc::Verify::CertChainItem& certChainItem,
        const Doc::Verify::VerifyOptions& verifyOptions,
        const uint64_t bestSignatureTime
)
{
    (void)verifyOptions;
    int ret = RET_OK;
    string s_statusvalidation;

    DO(json_object_set_base64(joResult, "subjectCertId", certChainItem.getSubjectCertId()));
    DO_JSON(json_object_set_string(joResult, "CN", certChainItem.getCommonName().c_str()));
    DO_JSON(json_object_set_string(joResult, "entity", CertValidator::certEntityToStr(certChainItem.getCertEntity())));
    DO_JSON(json_object_set_string(joResult, "source", CertValidator::dataSourceToStr(certChainItem.getDataSource())));
    DO(Cert::validityToJson(joResult, certChainItem.getSubject()));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "expired", certChainItem.isExpired()));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "selfSigned", certChainItem.isSelfSigned()));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joResult, "trusted", certChainItem.isTrusted()));
    if (certChainItem.getIssuerCertId()) {
        DO(json_object_set_base64(joResult, "issuerCertId", certChainItem.getIssuerCertId()));
        DO_JSON(json_object_set_string(joResult, "statusSignature", Cert::verifyStatusToStr(certChainItem.getVerifyStatus())));
    }

    if (!certChainItem.isExpired() || (certChainItem.getCertStatus() == UapkiNS::CertStatus::REVOKED)) {
        switch (certChainItem.getValidationType()) {
        case Cert::ValidationType::UNDEFINED:
            s_statusvalidation = string("UNDEFINED");
            break;
        case Cert::ValidationType::NONE:
            s_statusvalidation = string("NONE");
            break;
        case Cert::ValidationType::CRL:
            DO_JSON(json_object_set_value(joResult, "validateByCRL", json_value_init_object()));
            DO(result_certchainitem_valbycrl_to_json(
                json_object_get_object(joResult, "validateByCRL"),
                certChainItem.getResultValidationByCrl(),
                s_statusvalidation
            ));
            break;
        case Cert::ValidationType::OCSP:
            DO_JSON(json_object_set_value(joResult, "validateByOCSP", json_value_init_object()));
            DO(result_certchainitem_valbyocsp_to_json(
                json_object_get_object(joResult, "validateByOCSP"),
                certChainItem.getResultValidationByOcsp(),
                bestSignatureTime,
                s_statusvalidation
            ));
            break;
        default:
            break;
        }
    }
    else {
        s_statusvalidation = string("EXPIRED");
    }
    DO_JSON(json_object_set_string(joResult, "statusValidation", s_statusvalidation.c_str()));

cleanup:
    return ret;
}

static int result_otherhash_to_json (
        JSON_Object* joOtherHash,
        const UapkiNS::OtherHash& otherHash
)
{
    int ret = RET_OK;

    DO_JSON(json_object_set_string(joOtherHash, "hashAlgo", otherHash.hashAlgorithm.algorithm.c_str()));
    if (otherHash.hashAlgorithm.baParameters) {
        DO(json_object_set_base64(joOtherHash, "hashAlgoParams", otherHash.hashAlgorithm.baParameters));
    }
    DO(json_object_set_base64(joOtherHash, "hashValue", otherHash.baHashValue));

cleanup:
    return ret;
}   //  result_otherhash_to_json

static int result_certificaterefs_to_json (
        JSON_Object* joResult,
        const Doc::Verify::CadesXlInfo& cadesXlInfo
)
{
    int ret = RET_OK;

    if (!cadesXlInfo.certRefs.empty()) {
        json_object_set_value(joResult, "certificateRefs", json_value_init_array());
        JSON_Array* ja_certrefs = json_object_get_array(joResult, "certificateRefs");
        for (size_t i = 0; i < cadesXlInfo.certRefs.size(); i++) {
            const UapkiNS::OtherCertId& cert_ref = cadesXlInfo.certRefs[i];
            SmartBA sba_issuer;

            DO_JSON(json_array_append_value(ja_certrefs, json_value_init_object()));
            JSON_Object* jo_certref = json_array_get_object(ja_certrefs, i);
            DO_JSON(json_object_set_value(jo_certref, "certHash", json_value_init_object()));
            DO(result_otherhash_to_json(json_object_get_object(jo_certref, "certHash"), cert_ref));
            //  issuerSerial of OtherCertID is optional (ETSI TS 101 733, 6.2.1)
            if (cert_ref.issuerSerial.baIssuer && cert_ref.issuerSerial.baSerialNumber) {
                if (Cert::issuerFromGeneralNames(cert_ref.issuerSerial.baIssuer, &sba_issuer) == RET_OK) {
                    DO_JSON(json_object_set_value(jo_certref, "issuer", json_value_init_object()));
                    DO(nameToJson(json_object_get_object(jo_certref, "issuer"), sba_issuer.get()));
                }
                DO(json_object_set_hex(jo_certref, "serialNumber", cert_ref.issuerSerial.baSerialNumber));
            }
            DO_JSON(json_object_set_string(jo_certref, "status",
                verifyStatusToStr((i < cadesXlInfo.statusesCertRefs.size()) ? cadesXlInfo.statusesCertRefs[i] : VerifyStatus::UNDEFINED)));
        }
    }

cleanup:
    return ret;
}   //  result_certificaterefs_to_json

static int result_crlocspref_to_json (
        JSON_Object* joCrlOcspRef,
        const AttributeHelper::RevocationRefsParser::CrlOcspRef& crlOcspRef
)
{
    int ret = RET_OK;

    //  =crlIds= (optional)
    if (!crlOcspRef.getCrlIds().empty()) {
        size_t idx = 0;
        json_object_set_value(joCrlOcspRef, "crlIds", json_value_init_array());
        JSON_Array* ja_crlids = json_object_get_array(joCrlOcspRef, "crlIds");
        for (const auto& it : crlOcspRef.getCrlIds()) {
            json_array_append_value(ja_crlids, json_value_init_object());
            JSON_Object* jo_crlid = json_array_get_object(ja_crlids, idx++);
            //  =crlHash=
            UapkiNS::OtherHash crl_hash;
            DO(AttributeHelper::decodeOtherHash(it.baHash, crl_hash));
            DO_JSON(json_object_set_value(jo_crlid, "crlHash", json_value_init_object()));
            DO(result_otherhash_to_json(json_object_get_object(jo_crlid, "crlHash"), crl_hash));
            //  =crlIdentifier= (optional)
            if (it.baId) {
                DO_JSON(json_object_set_value(jo_crlid, "crlIdentifier", json_value_init_object()));
                DO(Crl::crlIdentifierToJson(json_object_get_object(jo_crlid, "crlIdentifier"), it.baId));
            }
        }
    }

    //  =ocspIds= (optional)
    if (!crlOcspRef.getOcspIds().empty()) {
        size_t idx = 0;
        json_object_set_value(joCrlOcspRef, "ocspIds", json_value_init_array());
        JSON_Array* ja_ocspids = json_object_get_array(joCrlOcspRef, "ocspIds");
        for (const auto& it : crlOcspRef.getOcspIds()) {
            json_array_append_value(ja_ocspids, json_value_init_object());
            JSON_Object* jo_ocspid = json_array_get_object(ja_ocspids, idx++);
            //  =ocspIdentifier=
            DO_JSON(json_object_set_value(jo_ocspid, "ocspIdentifier", json_value_init_object()));
            DO(Cert::ocspIdentifierToJson(json_object_get_object(jo_ocspid, "ocspIdentifier"), it.baId));
            //  =ocspHash= (optional)
            if (it.baHash) {
                UapkiNS::OtherHash ocsp_hash;
                DO(AttributeHelper::decodeOtherHash(it.baHash, ocsp_hash));
                DO_JSON(json_object_set_value(jo_ocspid, "ocspHash", json_value_init_object()));
                DO(result_otherhash_to_json(json_object_get_object(jo_ocspid, "ocspHash"), ocsp_hash));
            }
        }
    }

    //  =otherRev= (optional)
    if (crlOcspRef.getOtherRevRefs().isPresent()) {
        const UapkiNS::Attribute& other_revrefs = crlOcspRef.getOtherRevRefs();
        json_object_set_value(joCrlOcspRef, "otherRev", json_value_init_object());
        JSON_Object* jo_otherrev = json_object_get_object(joCrlOcspRef, "otherRev");
        DO_JSON(json_object_set_string(jo_otherrev, "type", other_revrefs.type.c_str()));
        DO(json_object_set_base64(jo_otherrev, "bytes", other_revrefs.baValues));
    }

cleanup:
    return ret;
}   //  result_crlocspref_to_json

static int result_revocationrefs_to_json (
        JSON_Object* joResult,
        AttributeHelper::RevocationRefsParser& revocationRefs
)
{
    int ret = RET_OK;
    const size_t cnt_refs = revocationRefs.getCountCrlOcspRefs();
    if (cnt_refs == 0) return RET_OK;

    json_object_set_value(joResult, "revocationRefs", json_value_init_array());
    JSON_Array* ja_revocationrefs = json_object_get_array(joResult, "revocationRefs");
    for (size_t idx = 0; idx < cnt_refs; idx++) {
        AttributeHelper::RevocationRefsParser::CrlOcspRef crlocsp_ref;
        DO(revocationRefs.parseCrlOcspRef(idx, crlocsp_ref));
        DO_JSON(json_array_append_value(ja_revocationrefs, json_value_init_object()));
        DO(result_crlocspref_to_json(json_array_get_object(ja_revocationrefs, idx), crlocsp_ref));
    }

cleanup:
    return ret;
}   //  result_revocationrefs_to_json

static int result_verifyinfo_to_json (
        JSON_Object* joSignInfo,
        Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::VerifyOptions& verifyOptions
)
{
    int ret = RET_OK;
    vector<string> warns = verifyInfo.getWarningMessages();
    //  The status of the validation types that do not check everything says what was not checked
    if (verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::STRUCT) {
        warns.push_back("THE CERTIFICATE CHAIN AND THE REVOCATION STATUS ARE NOT CHECKED (VALIDATION TYPE STRUCT)");
    }
    else if (verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::CHAIN) {
        warns.push_back("THE REVOCATION STATUS OF THE CERTIFICATES IS NOT CHECKED (VALIDATION TYPE CHAIN)");
    }

    if (verifyInfo.getSignerCertId()) {
        DO(json_object_set_base64(joSignInfo, "signerCertId", verifyInfo.getSignerCertId()));
    }

    DO_JSON(json_object_set_string(joSignInfo, "signatureFormat", verifyInfo.getSignatureFormatName()));
    DO_JSON(json_object_set_string(joSignInfo, "status", verifyInfo.getValidationStatus()));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joSignInfo, "validSignatures", verifyInfo.isValidSignatures()));
    DO_JSON(ParsonHelper::jsonObjectSetBoolean(joSignInfo, "validDigests", verifyInfo.isValidDigests()));
    DO_JSON(json_object_set_string(joSignInfo, "bestSignatureTime", TimeUtil::mtimeToFtime(verifyInfo.getBestSignatureTime()).c_str()));
    DO_JSON(json_object_set_string(joSignInfo, "signAlgo", verifyInfo.getSignerInfo().getSignatureAlgorithm().algorithm.c_str()));
    DO_JSON(json_object_set_string(joSignInfo, "statusSignature", verifyStatusToStr(verifyInfo.getStatusSignature())));
    {
        //  id-shake256-len (Ed448: RFC 8419, 3.1) is named as id-shake256: both are SHAKE256 with the output of 512 bits
        const string& s_digestalgo = verifyInfo.getSignerInfo().getDigestAlgorithm().algorithm;
        DO_JSON(json_object_set_string(joSignInfo, "digestAlgo", oid_is_equal(OID_SHA3_SHAKE256_LEN, s_digestalgo.c_str()) ? OID_SHA3_SHAKE256 : s_digestalgo.c_str()));
    }
    DO_JSON(json_object_set_string(joSignInfo, "statusMessageDigest", verifyStatusToStr(verifyInfo.getStatusMessageDigest())));
    if (verifyInfo.getSigningTime() > 0) {
        DO_JSON(json_object_set_string(joSignInfo, "signingTime", TimeUtil::mtimeToFtime(verifyInfo.getSigningTime()).c_str()));
    }
    if (!verifyInfo.getSigPolicyId().empty()) {
        DO_JSON(json_object_dotset_string(joSignInfo, "signaturePolicy.sigPolicyId", verifyInfo.getSigPolicyId().c_str()));
    }
    DO_JSON(json_object_set_string(joSignInfo, "statusEssCert", verifyStatusToStr(verifyInfo.getStatusEssCert())));
    DO(result_attr_timestamp_to_json(joSignInfo, "contentTS", verifyInfo.getContentTS()));
    DO(result_timestamps_to_json(joSignInfo, "contentTimeStamps", verifyInfo.getContentTSs()));
    DO(result_attr_timestamp_to_json(joSignInfo, "signatureTS", verifyInfo.getSignatureTS()));
    DO(result_timestamps_to_json(joSignInfo, "signatureTimeStamps", verifyInfo.getSignatureTSs()));
    DO_JSON(json_object_set_string(joSignInfo, "statusCertificateRefs", verifyStatusToStr(verifyInfo.getCadesXlInfo().statusCertRefs)));
    DO(result_certificaterefs_to_json(joSignInfo, verifyInfo.getCadesXlInfo()));
    if (!verifyInfo.getListAddedCerts().certValues.empty()) {
        DO_JSON(json_object_set_value(joSignInfo, "certValues", json_value_init_array()));
        JSON_Array* ja_certids = json_object_get_array(joSignInfo, "certValues");
        for (const auto& it : verifyInfo.getListAddedCerts().certValues) {
            DO(json_array_append_base64(ja_certids, it->getCertId()));
        }
    }
    DO(result_revocationrefs_to_json(joSignInfo, verifyInfo.getRevocationRefs()));
    DO(result_attr_timestamp_to_json(joSignInfo, "archiveTS", verifyInfo.getArchiveTS()));
    //  All the archive time-stamps (re-archiving), archiveTS is the first one
    DO(result_timestamps_to_json(joSignInfo, "archiveTimeStamps", verifyInfo.getArchiveTSs()));

    DO(result_attributes_to_json(joSignInfo, "signedAttributes", verifyInfo.getSignerInfo().getSignedAttrs()));
    DO(result_attributes_to_json(joSignInfo, "unsignedAttributes", verifyInfo.getSignerInfo().getUnsignedAttrs()));

    if ((verifyOptions.validationType >= Doc::Verify::VerifyOptions::ValidationType::CHAIN)) {
        DO_JSON(json_object_set_value(joSignInfo, "certificateChain", json_value_init_array()));
        JSON_Array* ja_certchainitems = json_object_get_array(joSignInfo, "certificateChain");
        size_t idx = 0;
        for (const auto& it : verifyInfo.getUniqueChainItems()) {
            DO_JSON(json_array_append_value(ja_certchainitems, json_value_init_object()));
            DO(result_certchainitem_to_json(json_array_get_object(ja_certchainitems, idx++), *it, verifyOptions, verifyInfo.getTimeOfChainItem(it)));
        }
    }

    if (!verifyInfo.getAllExpectedCerts().empty()) {
        DO_JSON(json_object_set_value(joSignInfo, "expectedCerts", json_value_init_array()));
        JSON_Array* ja_expcertitems = json_object_get_array(joSignInfo, "expectedCerts");
        size_t idx = 0;
        for (const auto& it : verifyInfo.getAllExpectedCerts()) {
            DO_JSON(json_array_append_value(ja_expcertitems, json_value_init_object()));
            DO(CertValidator::expectedCertItemToJson(json_array_get_object(ja_expcertitems, idx++), *it));
        }
    }

    if (!verifyInfo.getAllExpectedCrls().empty()) {
        DO_JSON(json_object_set_value(joSignInfo, "expectedCrls", json_value_init_array()));
        JSON_Array* ja_expcrlitems = json_object_get_array(joSignInfo, "expectedCrls");
        size_t idx = 0;
        for (const auto& it : verifyInfo.getAllExpectedCrls()) {
            DO_JSON(json_array_append_value(ja_expcrlitems, json_value_init_object()));
            DO(CertValidator::expectedCrlItemToJson(json_array_get_object(ja_expcrlitems, idx++), *it));
        }
    }

    if (!warns.empty()) {
        DO_JSON(json_object_set_value(joSignInfo, "warnings", json_value_init_array()));
        JSON_Array* ja_warns = json_object_get_array(joSignInfo, "warnings");
        for (const auto& it : warns) {
            DO_JSON(json_array_append_string(ja_warns, it.c_str()));
        }
    }

cleanup:
    return ret;
}   //  result_verifyinfo_to_json

//  =references= of a signature of an XML document: what is signed. The whole document or an element of it (scope), or
//  external data by the URI; the octets are the ones hashed, after the transforms, once for equal references
int UapkiNS::Doc::Verify::xmlReferencesToJson (
        JSON_Object* joResult,
        const Xades::Signature& signature,
        const bool returnContent
)
{
    int ret = RET_OK;
    JSON_Array* ja_references = nullptr;
    vector<const Xades::Reference*> all_references;
    map<string, size_t> returned;       //  by the key of a reference and by the hash of its octets: the item of "references"

    for (const auto& it : signature.references) all_references.push_back(it.get());
    for (const auto& it : signature.manifestReferences) all_references.push_back(it.get());

    DO_JSON(json_object_set_value(joResult, "references", json_value_init_array()));
    ja_references = json_object_get_array(joResult, "references");
    for (size_t i = 0; i < all_references.size(); i++) {
        const Xades::Reference* it = all_references[i];
        if (it->isSignedProperties) continue;

        DO_JSON(json_array_append_value(ja_references, json_value_init_object()));
        JSON_Object* jo_reference = json_array_get_object(ja_references, json_array_get_count(ja_references) - 1);
        if (it->hasUri) {
            DO_JSON(json_object_set_string(jo_reference, "uri", it->uri.c_str()));
        }
        if (it->isExternal()) {
            DO_JSON(json_object_set_string(jo_reference, "scope", "EXTERNAL"));
        }
        else {
            const bool is_document = signature.isDocument(*it);
            DO_JSON(json_object_set_string(jo_reference, "scope", it->isEmpty ? "NONE" : (is_document ? "DOCUMENT" : "ELEMENT")));
            if (it->target && !is_document) {
                DO_JSON(json_object_set_string(jo_reference, "element", it->target->local.c_str()));
            }
        }
        if (i >= signature.references.size()) {
            DO_JSON(json_object_set_boolean(jo_reference, "inManifest", true));
        }
        if (!it->type.empty()) {
            DO_JSON(json_object_set_string(jo_reference, "type", it->type.c_str()));
        }
        if (!it->mimeType.empty()) {
            DO_JSON(json_object_set_string(jo_reference, "mimeType", it->mimeType.c_str()));
        }
        if (!it->description.empty()) {
            DO_JSON(json_object_set_string(jo_reference, "description", it->description.c_str()));
        }
        DO_JSON(json_object_set_string(jo_reference, "digestAlgo", hash_to_oid(it->hashAlgo)));
        DO(json_object_set_base64(jo_reference, "digestValue", it->digestValue.get()));
        DO_JSON(json_object_set_string(jo_reference, "status", verifyStatusToStr(it->status)));
        if (returnContent && !it->isExternal()) {
            shared_ptr<const string> octets;
            SmartBA sba_octets, sba_hash;
            auto same = returned.find(it->key);
            if ((same == returned.end()) && (signature.referencedOctets(*it, octets) == RET_OK)) {
                //  Other transforms may give the same octets
                if (!sba_octets.set(ba_alloc_from_uint8((const uint8_t*)octets->data(), octets->size()))) {
                    SET_ERROR(RET_UAPKI_GENERAL_ERROR);
                }
                DO(::hash(HASH_ALG_SHA256, sba_octets.get(), &sba_hash));
                same = returned.find(Util::baToHex(sba_hash.get()));
            }
            if (same != returned.end()) {
                DO_JSON(json_object_set_number(jo_reference, "sameDataAs", (double)same->second));
                returned[it->key] = same->second;
            }
            else if (octets && signature.takeReturned(octets->size())) {
                DO(json_object_set_base64(jo_reference, "bytes", sba_octets.get()));
                returned[it->key] = returned[Util::baToHex(sba_hash.get())] = json_array_get_count(ja_references) - 1;
            }
        }
    }

cleanup:
    return ret;
}

//  What of a signature cannot be written in its report does not stop the reports of the other signatures
int Doc::Verify::setReportError (
        JSON_Object* joReport,
        const int errorCode
)
{
    if ((errorCode == RET_OK) || (errorCode == RET_MEMORY_ALLOC_ERROR) || (errorCode == RET_UAPKI_GENERAL_ERROR)) return errorCode;
    return (json_object_set_string(joReport, "reportError", error_code_to_str(errorCode)) == JSONSuccess) ? RET_OK : RET_UAPKI_JSON_FAILURE;
}

static int result_to_json (
        JSON_Object* joResult,
        Doc::Verify::VerifySignedDoc& verifySignedDoc,
        const bool returnContent
)
{
    int ret = RET_OK;

    if (!verifySignedDoc.xades) {   //  =content=
        const Pkcs7::EncapsulatedContentInfo& encap_cinfo = verifySignedDoc.sdataParser.getEncapContentInfo();
        json_object_set_value(joResult, "content", json_value_init_object());
        JSON_Object* jo_content = json_object_get_object(joResult, "content");
        DO_JSON(json_object_set_string(jo_content, "type", encap_cinfo.contentType.c_str()));
        if (returnContent && encap_cinfo.baEncapContent) {
            DO(json_object_set_base64(jo_content, "bytes", encap_cinfo.baEncapContent));
        }
    }

    {   //  =certIds=
        json_object_set_value(joResult, "certIds", json_value_init_array());
        JSON_Array* ja_certids = json_object_get_array(joResult, "certIds");
        for (const auto& it : verifySignedDoc.addedCerts) {
            DO(json_array_append_base64(ja_certids, it->getCertId()));
        }
    }

    {   //  =signatureInfos=
        DO_JSON(json_object_set_value(joResult, "signatureInfos", json_value_init_array()));
        JSON_Array* ja_signinfos = json_object_get_array(joResult, "signatureInfos");
        for (size_t i = 0; i < verifySignedDoc.verifiedSignerInfos.size(); i++) {
            DO_JSON(json_array_append_value(ja_signinfos, json_value_init_object()));
            JSON_Object* jo_signinfo = json_array_get_object(ja_signinfos, i);
            ret = result_verifyinfo_to_json(jo_signinfo, verifySignedDoc.verifiedSignerInfos[i], verifySignedDoc.verifyOptions);
            if ((ret == RET_OK) && verifySignedDoc.xades) {
                ret = Doc::Verify::xmlReferencesToJson(jo_signinfo, *verifySignedDoc.xades->signatures[i], returnContent);
            }
            DO(Doc::Verify::setReportError(jo_signinfo, ret));
        }
    }

cleanup:
    return ret;
}   //  result_to_json

static int validate_by_crl (
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        Doc::Verify::CertChainItem& certChainItem
)
{
    //  The signer of revocation data - at the time it issued the data
    const uint64_t status_time = verifiedSignerInfo.getTimeOfStatusData(certChainItem.getCertEntity(), certChainItem.getSubject());
    Doc::Verify::ResultValidationByCrl result_valbycrl;
    const int ret = verifiedSignerInfo.validateByCrl(
        certChainItem.getSubject(),
        (status_time > 0) ? status_time : verifiedSignerInfo.getBestSignatureTime(),
        false,
        result_valbycrl,
        nullptr,
        false,
        certChainItem.getCertEntity() == CertValidator::CertEntity::OCSP
    );
    if (ret == RET_OK) {
        certChainItem.setResultValidationByCrl(result_valbycrl);
        certChainItem.setValidationType(Cert::ValidationType::CRL);
        verifiedSignerInfo.setStatusByStaleHold(certChainItem);
    }
    return ret;
}   //  validate_by_crl

static int validate_by_ocsp (
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        Doc::Verify::CertChainItem& certChainItem
)
{
    //  The response is checked by validateByOcsp(): CertID of this certificate, signature, responder authority
    const std::shared_ptr<CertValidator::ResultValidationByOcsp> result_valbyocsp = std::make_shared<CertValidator::ResultValidationByOcsp>();
    const int ret = verifiedSignerInfo.validateByOcsp(
        certChainItem.getSubject(),
        certChainItem.getIssuer(),
        *result_valbyocsp
    );
    if (ret == RET_OK) {
        result_valbyocsp->dataSource = CertValidator::DataSource::STORE;
        result_valbyocsp->responseStatus = Ocsp::ResponseStatus::SUCCESSFUL;
        certChainItem.setResultValidationByOcsp(result_valbyocsp);
        certChainItem.setValidationType(Cert::ValidationType::OCSP);
        const uint64_t status_time = verifiedSignerInfo.getTimeOfStatusData(certChainItem.getCertEntity(), certChainItem.getSubject());
        verifiedSignerInfo.setStatusByNewerCrl(certChainItem, (status_time > 0) ? status_time : verifiedSignerInfo.getBestSignatureTime());
    }
    return ret;
}   //  validate_by_ocsp

//  The status of a certificate from the revocation data obtained: by OCSP and by CRL (isCrlFirst - the other way), the
//  second one is asked when the first one does not tell the status. What an OCSP response has said ("unknown", a
//  response of the signature that is not valid) stays when nothing else tells more
static void validate_cert_status (
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        Doc::Verify::CertChainItem& certChainItem,
        const bool onlyCrl,
        const bool isCrlFirst
)
{
    if (
        (certChainItem.getValidationType() == Cert::ValidationType::NONE) ||
        certChainItem.isStatusDetermined()
    ) return;
    if (certChainItem.isExpired()) {
        //  Nothing is requested for it: only a revocation already known is told
        Doc::Verify::ResultValidationByCrl result_valbycrl;
        if (
            (certChainItem.getCertEntity() == CertValidator::CertEntity::SIGNER) &&
            (verifiedSignerInfo.validateByCrl(
                certChainItem.getSubject(), verifiedSignerInfo.getBestSignatureTime(), false, result_valbycrl, nullptr, true
            ) == RET_OK) &&
            (result_valbycrl.certStatus == UapkiNS::CertStatus::REVOKED)
        ) {
            certChainItem.setResultValidationByCrl(result_valbycrl);
            certChainItem.setValidationType(Cert::ValidationType::CRL);
        }
        return;
    }

    const size_t cnt_expectedcrls = verifiedSignerInfo.getExpectedCrls().size();
    for (size_t step = 0; step < 2; step++) {
        const bool is_crl = (isCrlFirst == (step == 0));
        if (!is_crl && onlyCrl) continue;

        const Cert::ValidationType previous = certChainItem.getValidationType();
        const int ret = is_crl ? validate_by_crl(verifiedSignerInfo, certChainItem) : validate_by_ocsp(verifiedSignerInfo, certChainItem);
        if ((ret == RET_OK) && certChainItem.isStatusDetermined()) {
            //  The CRL that was not obtained is not needed
            verifiedSignerInfo.truncateExpectedCrls(cnt_expectedcrls);
            //  A CRL of another key of the CA: only if the OCSP responder does not tell the status
            if (!(is_crl && (step == 0) && certChainItem.getResultValidationByCrl().isOtherKey)) return;
            continue;
        }
        if (previous != Cert::ValidationType::UNDEFINED) {
            certChainItem.setValidationType(previous);
        }
    }
}   //  validate_cert_status

static uint64_t issued_time (
        const Doc::Verify::CertChainItem& certChainItem
)
{
    if (certChainItem.getValidationType() == Cert::ValidationType::OCSP) return certChainItem.getResultValidationByOcsp().singleResponseInfo.msThisUpdate;
    return certChainItem.getResultValidationByCrl().crlItem ? certChainItem.getResultValidationByCrl().crlItem->getThisUpdate() : 0;
}   //  issued_time

static const char* WARN_NEWER_DATA_NOT_OBTAINED = "NEWER REVOCATION DATA THAN THE SIGNATURE HAS IS NOT OBTAINED";

//  The revocation data of a signature is chosen by the one who makes it: a response that is still in force does not know of a later revocation. Newer
//  data is asked for when what the signature has was issued before the signature time; for a TSA - when it is not of today: who has its key
//  can make a time-stamp of any time (RFC 3161, 4, step 2). Nothing newer - what the signature has stays, with a remark. Without the
//  network, and for a path without a trust anchor (setOnlyKnownData), nothing is asked for: the remark is about a TSA whose
//  data is not in force any more
static void refresh_cert_status (
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        Doc::Verify::CertChainItem& certChainItem,
        const Doc::Verify::VerifyOptions& verifyOptions
)
{
    const uint64_t ms_now = TimeUtil::mtimeNow();
    const bool is_tsa = (certChainItem.getCertEntity() == CertValidator::CertEntity::TSP);
    const uint32_t max_freshness = verifiedSignerInfo.getLibConfig()->getOcsp().maxFreshness;
    const uint64_t ms_required = is_tsa
        ? (ms_now - (uint64_t)CertValidator::freshnessAtCurrentTime(verifiedSignerInfo.getFreshness(), max_freshness).seconds * 1000)
        : verifiedSignerInfo.getBestSignatureTime();
    if (
        !certChainItem.isStatusDetermined() || !verifiedSignerInfo.isStatusDataOfSignature(certChainItem) || certChainItem.isExpired() || (certChainItem.getSubject()->getNotAfter() < ms_now) ||
        certChainItem.isRevokedFinally()
    ) return;
    if (verifiedSignerInfo.getLibConfig()->getOffline() || verifiedSignerInfo.isOnlyKnownData()) {
        if (is_tsa && (certChainItem.getStatusDataEnd(verifiedSignerInfo.getLibConfig()->getOcsp().maxFreshness) < ms_now)) {
            verifiedSignerInfo.setNewerDataNotObtained();
        }
        return;
    }
    //  5.6.2.4.4, step 1: the signer of the data has expired and nothing proves that the data is older - the past validation needs other data
    const Cert::CerItem* cer_responder = (certChainItem.getValidationType() == Cert::ValidationType::OCSP)
        ? certChainItem.getResultValidationByOcsp().cerResponder : nullptr;
    const bool is_unproven = verifyOptions.policy.pastValidationByPoe && cer_responder && (cer_responder->getNotAfter() < ms_now) &&
        !verifiedSignerInfo.isStatusDataProvenBefore(CertValidator::CertEntity::OCSP, cer_responder, cer_responder->getNotAfter());
    if ((issued_time(certChainItem) >= ms_required) && !is_unproven) return;

    const Doc::Verify::CertChainItem::Status previous = certChainItem.getStatus();
    const uint64_t ms_previous = issued_time(certChainItem);
    const uint64_t ms_min_thisupdate = verifiedSignerInfo.getRevocationMinThisUpdate();
    const size_t cnt_expectedcerts = verifiedSignerInfo.getExpectedCerts().size();
    const size_t cnt_expectedcrls = verifiedSignerInfo.getExpectedCrls().size();
    verifiedSignerInfo.setRevocationMinThisUpdate(std::max(ms_required, ms_previous + 1));
    verifiedSignerInfo.setStatusKnown(true);
    certChainItem.setValidationType(Cert::ValidationType::UNDEFINED);
    validate_cert_status(verifiedSignerInfo, certChainItem, verifyOptions.onlyCrl, false);
    verifiedSignerInfo.setStatusKnown(false);
    verifiedSignerInfo.setRevocationMinThisUpdate(ms_min_thisupdate);
    if (certChainItem.isStatusDetermined() && (certChainItem.isRevokedFinally() || (issued_time(certChainItem) >= ms_previous))) {
        certChainItem.setStatusInSignature();
        return;
    }

    certChainItem.setStatus(previous);
    verifiedSignerInfo.truncateExpectedCerts(cnt_expectedcerts);
    verifiedSignerInfo.truncateExpectedCrls(cnt_expectedcrls);
    verifiedSignerInfo.setNewerDataNotObtained();
    verifiedSignerInfo.addWarning(WARN_NEWER_DATA_NOT_OBTAINED);
}   //  refresh_cert_status

//  The status of a certificate is told, directly or through other responders, by a response of its own key: it proves nothing
static bool is_told_by_itself (
        const Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        const Doc::Verify::CertChainItem& certChainItem
)
{
    const Doc::Verify::CertChainItem* item = &certChainItem;
    for (size_t guard = 0; item && (guard <= verifiedSignerInfo.getCertChainItems().size()); guard++) {
        if (item->getValidationType() != Cert::ValidationType::OCSP) return false;
        const Cert::CerItem* cer_responder = item->getResultValidationByOcsp().cerResponder;
        if (!cer_responder) return false;
        if (ba_cmp(cer_responder->getSpki(), certChainItem.getSubject()->getSpki()) == 0) return true;
        item = nullptr;
        for (const auto& it : verifiedSignerInfo.getCertChainItems()) {
            if (it->getSubject() == cer_responder) item = it;
        }
    }
    return false;
}   //  is_told_by_itself

//  The status of the signers of the OCSP responses and CRLs without id-pkix-ocsp-nocheck (and of the CA certificates
//  of their chains), after the status of the other certificates (RFC 6960, 4.2.2.2.1; as EU DSS): by the OCSP responses of
//  the signature, by OCSP if the certificate has its OCSP responder - not when the certificate vouches for itself - else by CRL - of any size (the CRL cache keeps it up to nextUpdate). A responder (a CRL signer)
//  that is a service of a trusted list provided at the time needs no status of its own, as with
//  id-pkix-ocsp-nocheck: nothing is requested for it. Not determined - the result is INDETERMINATE
//  (validateStatusCerts()), the CRL that would determine it is among the expected ones
static void validate_status_signers (
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        const bool onlyCrl,
        const bool noRequestsWithoutAnchor
)
{
    for (auto& it : verifiedSignerInfo.getCertChainItems()) {
        if (
            it->isExpired() ||
            (it->getCertEntity() == CertValidator::CertEntity::ROOT) ||
            (it->getValidationType() != Cert::ValidationType::UNDEFINED)
        ) continue;

        uint64_t status_time = verifiedSignerInfo.getTimeOfStatusData(it->getCertEntity(), it->getSubject());
        if (status_time == 0) {
            status_time = (verifiedSignerInfo.getBestSignatureTime() > 0) ? verifiedSignerInfo.getBestSignatureTime() : TimeUtil::mtimeNow();
        }
        if (
            ((it->getCertEntity() == CertValidator::CertEntity::OCSP) && it->getSubject()->hasActiveTrustService("OCSP", status_time)) ||
            ((it->getCertEntity() == CertValidator::CertEntity::CRL) && it->getSubject()->hasActiveTrustService("CRL", status_time))
        ) {
            it->setValidationType(Cert::ValidationType::NONE);
            continue;
        }

        verifiedSignerInfo.setStatusBySignatureData(*it, status_time);
        if (it->isStatusDetermined() && !is_told_by_itself(verifiedSignerInfo, *it)) continue;
        it->setValidationType(Cert::ValidationType::UNDEFINED);

        //  VERIFY: a signer of revocation data has a path of its own - without a trust anchor its addresses are not asked
        const bool only_known = verifiedSignerInfo.isOnlyKnownData();
        verifiedSignerInfo.setOnlyKnownData(only_known ||
            (noRequestsWithoutAnchor && !CertValidator::hasTrustAnchor(*verifiedSignerInfo.getCerStore(), it->getSubject())));
        bool is_told = false;
        if (!onlyCrl && !it->getSubject()->getUris().ocsp.empty() && it->getIssuer()) {
            is_told = (validate_by_ocsp(verifiedSignerInfo, *it) == RET_OK) && it->isStatusDetermined() &&
                !is_told_by_itself(verifiedSignerInfo, *it);
            if (!is_told) {
                it->setValidationType(Cert::ValidationType::UNDEFINED);
            }
        }
        if (!is_told) {
            (void)validate_by_crl(verifiedSignerInfo, *it);
        }
        verifiedSignerInfo.setOnlyKnownData(only_known);
    }
}

//  The signers of the revocation data used, then the signers of the data that tells their status, and so on. The last round
//  only adds the signers: the status of those that are still new is not determined
static int validate_status_data (
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        const uint64_t validateTime,
        const bool onlyCrl,
        const bool noRequestsWithoutAnchor
)
{
    static const size_t MAX_ROUNDS = 5;
    int ret = RET_OK;
    size_t cnt_items = 0;
    for (size_t round = 1; (round <= MAX_ROUNDS) && (cnt_items != verifiedSignerInfo.getCertChainItems().size()); round++) {
        cnt_items = verifiedSignerInfo.getCertChainItems().size();
        DO(verifiedSignerInfo.addOcspCertsToChain(validateTime));
        DO(verifiedSignerInfo.addCrlCertsToChain(validateTime));
        if (round < MAX_ROUNDS) {
            validate_status_signers(verifiedSignerInfo, onlyCrl, noRequestsWithoutAnchor);
        }
    }

cleanup:
    return ret;
}   //  validate_status_data

//  What a signer of revocation data that is revoked, or whose key may be compromised, says proves nothing: the status it tells is
//  looked for in other data (ETSI EN 319 102-1, 5.2.6.4, step 4). No other data - what was found stays and is reported
static int replace_untrusted_data (
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo,
        const uint64_t validateTime,
        const bool onlyCrl,
        const bool noRequestsWithoutAnchor
)
{
    static const size_t MAX_ROUNDS = 5;
    int ret = RET_OK;
    for (size_t round = 0; round < MAX_ROUNDS; round++) {
        const vector<Doc::Verify::CertChainItem*> items = verifiedSignerInfo.excludeUntrustedSigners();
        if (items.empty()) break;

        vector<Doc::Verify::CertChainItem::Status> statuses;
        for (const auto& it : items) {
            statuses.push_back(it->getStatus());
            it->setValidationType(Cert::ValidationType::UNDEFINED);
        }
        for (const auto& it : items) {
            //  The status of a signer of revocation data - by validate_status_data()
            if ((it->getCertEntity() == CertValidator::CertEntity::OCSP) || (it->getCertEntity() == CertValidator::CertEntity::CRL)) continue;
            verifiedSignerInfo.setStatusBySignatureData(*it, validateTime);
            validate_cert_status(verifiedSignerInfo, *it, onlyCrl, false);
        }
        DO(validate_status_data(verifiedSignerInfo, validateTime, onlyCrl, noRequestsWithoutAnchor));
        for (size_t i = 0; i < items.size(); i++) {
            if (!items[i]->isStatusDetermined()) {
                items[i]->setStatus(statuses[i]);
            }
        }
        verifiedSignerInfo.removeUnusedSigners();
    }

cleanup:
    return ret;
}   //  replace_untrusted_data

static int validate_certs (
        Doc::Verify::VerifySignedDoc& verifySignedDoc,
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo
)
{
    int ret = RET_OK;
    const Doc::Verify::VerifyOptions& verify_options = verifySignedDoc.verifyOptions;
    const uint64_t bestsign_time = verifiedSignerInfo.getBestSignatureTime();
    //  The freshness of the status data is counted for the best signature time
    verifiedSignerInfo.setFreshnessTime(bestsign_time);

    if (verify_options.validationType == Doc::Verify::VerifyOptions::ValidationType::CHAIN) {
        verifiedSignerInfo.validateValidityTimeCerts(bestsign_time);
        for (auto& it : verifiedSignerInfo.getCertChainItems()) {
            it->setValidationType(Cert::ValidationType::NONE);
        }
    }
    else if (verify_options.validationType >= Doc::Verify::VerifyOptions::ValidationType::FULL) {
        //  By the revocation data the signature has: values (XL, baseline LT/LTA), references (C)
        const Doc::Verify::VerifiedSignerInfo& data_owner = verifiedSignerInfo.dataOwner();
        SignatureFormat sign_format = data_owner.getSignatureFormat();
        if (data_owner.hasRevocationData()) {
            sign_format = SignatureFormat::CADES_XL;
        }
        else if (data_owner.isPresentCadesC()) {
            sign_format = SignatureFormat::CADES_C;
        }
        else if (sign_format > SignatureFormat::CADES_T) {
            sign_format = SignatureFormat::CADES_T;
        }
        switch (sign_format) {
        case SignatureFormat::CMS_SID_KEYID:
        case SignatureFormat::CADES_BES:
        case SignatureFormat::CADES_T:
        case SignatureFormat::CADES_C:
            verifiedSignerInfo.validateValidityTimeCerts(bestsign_time);
            for (auto& it : verifiedSignerInfo.getCertChainItems()) {
                validate_cert_status(verifiedSignerInfo, *it, verify_options.onlyCrl, false);
            }
            DO(validate_status_data(verifiedSignerInfo, bestsign_time, verify_options.onlyCrl, verify_options.noRequestsWithoutAnchor));
            break;
        case SignatureFormat::CADES_XL:
        case SignatureFormat::CADES_A:
            DO(verifiedSignerInfo.setRevocationValuesForChain(bestsign_time));
            //  The status no OCSP response of the signature tells
            for (auto& it : verifiedSignerInfo.getCertChainItems()) {
                validate_cert_status(verifiedSignerInfo, *it, verify_options.onlyCrl, true);
                //  By a CRL the signature does not have: its data is not about this certificate, the status is looked for as without the data
                if (it->isStatusDetermined() && !it->isRevokedFinally() && !verifiedSignerInfo.isStatusDataOfSignature(*it)) {
                    it->setValidationType(Cert::ValidationType::UNDEFINED);
                    validate_cert_status(verifiedSignerInfo, *it, verify_options.onlyCrl, false);
                }
                refresh_cert_status(verifiedSignerInfo, *it, verify_options);
            }
            DO(validate_status_data(verifiedSignerInfo, bestsign_time, verify_options.onlyCrl, verify_options.noRequestsWithoutAnchor));
            break;
        default:
            break;
        }
        DO(replace_untrusted_data(verifiedSignerInfo, bestsign_time, verify_options.onlyCrl, verify_options.noRequestsWithoutAnchor));
        if (verify_options.validationType == Doc::Verify::VerifyOptions::ValidationType::FULL_ETSI) {
            verifiedSignerInfo.collectRevocationInstances();
        }
    }

cleanup:
    return ret;
}   //  validate_certs

//  The path of the certificate and the statuses. A CA certificate turned out to be revoked: another path, when there is one
//  (ETSI EN 319 102-1, 5.2.6.4, step 4 d)
static int validate_path (
        Doc::Verify::VerifySignedDoc& verifySignedDoc,
        Doc::Verify::VerifiedSignerInfo& verifiedSignerInfo
)
{
    const size_t cnt_expectedcerts = verifiedSignerInfo.getExpectedCerts().size();
    const size_t cnt_expectedcrls = verifiedSignerInfo.getExpectedCrls().size();
    int ret = RET_OK;
    do {
        DO(verifiedSignerInfo.buildCertChain());
        //  VERIFY: a path without a trust anchor is of a document nobody vouches for - the addresses its certificates name
        //  are not asked, the status is told by the data of the document and of the caches
        verifiedSignerInfo.setOnlyKnownData(verifySignedDoc.verifyOptions.noRequestsWithoutAnchor && !verifiedSignerInfo.pathHasTrustAnchor());
        DO(validate_certs(verifySignedDoc, verifiedSignerInfo));
    } while (verifiedSignerInfo.dropRevokedPath(cnt_expectedcerts, cnt_expectedcrls));

cleanup:
    return ret;
}   //  validate_path

//  The certificate of the TSA of a time-stamp: its path and status at the time of the time-stamp, as of a signature of
//  its own (ETSI EN 319 102-1, 5.4). msLater - the time of a valid time-stamp that covers this one, 0 - none
static int validate_time_stamp (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        const Doc::Verify::VerifiedSignerInfo& verified_sinfo,
        Doc::Verify::AttrTimeStamp& attrTS,
        const uint64_t msLater
)
{
    int ret = RET_OK;
    if (!attrTS.isCryptoValid()) return RET_OK;

    const std::shared_ptr<Doc::Verify::VerifiedSignerInfo> tsa_info = std::make_shared<Doc::Verify::VerifiedSignerInfo>();
    DO(tsa_info->initForTimeStamp(verified_sinfo, attrTS, msLater));
    ret = validate_path(verifySdoc, *tsa_info);
    if ((ret != RET_OK) && (ret != RET_UAPKI_GENERAL_ERROR) && (ret != RET_MEMORY_ALLOC_ERROR)) {
        //  Its path cannot be processed (issuers in a circle, a name that is not decoded): this time-stamp is not used, the
        //  signature and its other time-stamps are verified (EN 319 102-1, 5.5.4 3) b))
        attrTS.statusCertificate = DataVerifyStatus::INDETERMINATE;
        attrTS.reasons.push_back("THE PATH OF THE TSA CERTIFICATE IS NOT VERIFIED");
        attrTS.error = ret;
        return RET_OK;
    }
    DO(ret);
    tsa_info->validateStatusCerts(verifySdoc.verifyOptions.checkCriticalExtensions);
    tsa_info->setTimeStampStatus(attrTS);
    attrTS.tsaInfo = tsa_info;
    if (attrTS.isUsable() && (verifySdoc.verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::FULL_ETSI)) {
        Doc::Verify::applyPolicyToTimeStamp(verified_sinfo, verifySdoc.verifyOptions, attrTS, msLater);
    }

cleanup:
    return ret;
}   //  validate_time_stamp

//  The time-stamps from the newest to the oldest: a later one proves that the earlier ones it covers existed
static int validate_time_stamps (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        const Doc::Verify::VerifiedSignerInfo& verified_sinfo
)
{
    int ret = RET_OK;
    vector<shared_ptr<Doc::Verify::AttrTimeStamp>> archives = verified_sinfo.getArchiveTSs();
    uint64_t ms_signature = 0;

    std::stable_sort(archives.begin(), archives.end(), [](const shared_ptr<Doc::Verify::AttrTimeStamp>& a, const shared_ptr<Doc::Verify::AttrTimeStamp>& b) {
        return (a->msGenTime > b->msGenTime);
    });
    for (const auto& it : archives) {
        DO(validate_time_stamp(verifySdoc, verified_sinfo, *it, verified_sinfo.timeOfLaterTimeStamp(*it)));
        if (it->isUsable()) {
            ms_signature = it->msGenTime;
        }
    }
    for (const auto& it : verified_sinfo.getSignatureTSs()) {
        DO(validate_time_stamp(verifySdoc, verified_sinfo, *it, verified_sinfo.timeOfLaterTimeStamp(*it)));
    }
    //  A content time-stamp is a signed attribute: it existed when the signature did
    if (verified_sinfo.getSignatureTS().isUsable()) {
        ms_signature = verified_sinfo.getSignatureTS().msGenTime;
    }
    for (const auto& it : verified_sinfo.getContentTSs()) {
        DO(validate_time_stamp(verifySdoc, verified_sinfo, *it, ms_signature));
    }

cleanup:
    return ret;
}   //  validate_time_stamps

//  What is not known about the TSA of a time-stamp that is used is told with the signature
static void add_warnings_of_time_stamps (
        Doc::Verify::VerifiedSignerInfo& verified_sinfo
)
{
    for (const auto* stamps : { &verified_sinfo.getContentTSs(), &verified_sinfo.getSignatureTSs(), &verified_sinfo.getArchiveTSs() }) {
        for (const auto& it : *stamps) {
            if (it->isUsable() && it->tsaInfo && it->tsaInfo->isNewerDataNotObtained()) {
                verified_sinfo.addWarning(WARN_NEWER_DATA_NOT_OBTAINED);
            }
        }
    }
}   //  add_warnings_of_time_stamps

//  The signature with its time-stamps is verified: the level, the certificates and their status
static int validate_signer (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        Doc::Verify::VerifiedSignerInfo& verified_sinfo
)
{
    int ret = RET_OK;

    //  AUGMENT_CMS: the revocation data obtained for a signature without them is fresh enough
    if ((verifySdoc.verifyOptions.revocationMinThisUpdate > 0) && !verified_sinfo.hasRevocationValues()) {
        verified_sinfo.setRevocationMinThisUpdate(verifySdoc.verifyOptions.revocationMinThisUpdate);
    }
    if (verified_sinfo.isCryptoFailed()) {
        verified_sinfo.dropTimeStamps();
    }
    else if (verifySdoc.verifyOptions.validationType >= Doc::Verify::VerifyOptions::ValidationType::CHAIN) {
        DO(validate_time_stamps(verifySdoc, verified_sinfo));
        add_warnings_of_time_stamps(verified_sinfo);
    }
    verified_sinfo.validateSignFormat(verifySdoc.startTime());
    verified_sinfo.selectSignerByTime();
    //  The cryptographic verification failed: it is not a signature of this content (or the value is wrong),
    //  TOTAL-FAILED whatever the certificates (ETSI EN 319 102-1, 5.3.4 5); the steps may be done in any
    //  order giving the same result, NOTE 1). Their chain and status are not looked for - no requests
    //  to the OCSP responders and the distribution points of CRLs for a signature already failed
    if (!verified_sinfo.isCryptoFailed()) {
        if (verifySdoc.verifyOptions.validationType >= Doc::Verify::VerifyOptions::ValidationType::CHAIN) {
            DO(validate_path(verifySdoc, verified_sinfo));
        }
        DO(verified_sinfo.verifyRevocationRefs());
        verified_sinfo.validateStatusCerts(verifySdoc.verifyOptions.checkCriticalExtensions);
    }
    verified_sinfo.setErrorOfTimeStamps();

cleanup:
    return ret;
}   //  validate_signer

//  A signature of an XML document (XAdES)
static int verify_xml_signature (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        Doc::Verify::VerifiedSignerInfo& verified_sinfo,
        const size_t idx,
        const Xades::ExternalContents& contents
)
{
    int ret = RET_OK;
    VectorBA vba_certs;
    vector<Cert::CerStore::AddedCerItem> added_ceritems;
    vector<Cert::CerItem*> keyinfo_certs;

    DO(verified_sinfo.parseXades(*verifySdoc.xades->signatures[idx]));
    if ((verifySdoc.verifyOptions.verifySignerInfoIndex >= 0) && (verifySdoc.verifyOptions.verifySignerInfoIndex != (int)idx)) return RET_OK;

    for (const auto& it : verifySdoc.xades->signatures[idx]->certValues) {
        if (!it->property) vba_certs.push_back(ba_copy_with_alloc(it->encoded.get(), 0, 0));
    }
    DO(verifySdoc.cerStore->addCerts(Cert::NOT_TRUSTED, Cert::NOT_PERMANENT, vba_certs, added_ceritems));
    for (const auto& it : added_ceritems) {
        if (it.cerItem) {
            keyinfo_certs.push_back(it.cerItem);
            (void)Cert::addCertIfUnique(verifySdoc.addedCerts, it.cerItem);
        }
        else {
            verified_sinfo.addWarning("A CERTIFICATE OF KEYINFO IS NOT DECODED AND IS NOT USED");
        }
    }
    DO(verified_sinfo.certValuesToStore());

    verified_sinfo.verifyXadesReferences(contents);
    DO(verified_sinfo.verifyXadesSignature(keyinfo_certs));
    if (verified_sinfo.getCerSigner()) {
        DO(verified_sinfo.verifySigningCertificateV2());
    }

    verified_sinfo.determineSignFormat();
    DO(verified_sinfo.tspCertToStore());
    DO(verified_sinfo.crlValuesToStore());
    DO(verified_sinfo.verifyXadesTimeStamps(contents));

cleanup:
    return ret;
}   //  verify_xml_signature

//  One SignerInfo: an error stops its verification only, see VerifiedSignerInfo::setNotProcessed()
static int verify_signer_info (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        Doc::Verify::VerifiedSignerInfo& verified_sinfo,
        const size_t idx
)
{
    int ret = RET_OK;

    {
        DO(verifySdoc.sdataParser.parseSignerInfo(idx, verified_sinfo.getSignerInfo()));
        if (!verifySdoc.sdataParser.isContainDigestAlgorithm(verified_sinfo.getSignerInfo().getDigestAlgorithm())) {
            SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
        }

        DO(verified_sinfo.parseAttributes());
        if (
            (verifySdoc.verifyOptions.verifySignerInfoIndex < 0) ||
            (verifySdoc.verifyOptions.verifySignerInfoIndex == (int)idx)
        ) {
            DO(verified_sinfo.verifySignedAttribute(verifySdoc.addedCerts, verifySdoc.sdataParser.getEncapContentInfo().contentType));
            DO(verified_sinfo.verifyMessageDigest(*verifySdoc.refContentHasher, verifySdoc.isOtherData, verifySdoc.isNotCompared));
            DO(verified_sinfo.verifySigningCertificateV2());
            verified_sinfo.setSignedDataRevocation(verifySdoc.sdataRevocation);

            verified_sinfo.determineSignFormat();
            DO(verified_sinfo.tspCertToStore());
            DO(verified_sinfo.certValuesToStore());
            DO(verified_sinfo.crlValuesToStore());
            DO(verified_sinfo.verifyContentTimeStamp(*verifySdoc.refContentHasher));
            DO(verified_sinfo.verifySignatureTimeStamp());
            DO(verified_sinfo.verifyCertificateRefs());
            DO(verified_sinfo.verifyArchiveTimeStamp(verifySdoc.sdataParser, *verifySdoc.refContentHasher));
        }
        else {
            DO(verified_sinfo.certValuesToStore());
            DO(verified_sinfo.crlValuesToStore());
        }
    }

cleanup:
    return ret;
}   //  verify_signer_info

//  xmlContents - the signatures are of an XML document
static int verify_signers (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        const size_t count,
        const bool isDigest,
        const Xades::ExternalContents* xmlContents
)
{
    int ret = RET_OK;

    if (verifySdoc.verifyOptions.verifySignerInfoIndex >= (int)count) return RET_UAPKI_INVALID_PARAMETER;

    //  For each signer_info
    verifySdoc.verifiedSignerInfos.resize(count);
    for (size_t idx = 0; idx < count; idx++) {
        Doc::Verify::VerifiedSignerInfo& verified_sinfo = verifySdoc.verifiedSignerInfos[idx];

        DO(verified_sinfo.init(
            verifySdoc.libConfig,
            verifySdoc.cerStore,
            verifySdoc.crlStore,
            isDigest
        ));
        verified_sinfo.setGivenDigestAlgo(verifySdoc.verifyOptions.digestAlgo);
        //  One set for all the signatures of the document: an address that does not respond is asked once
        if (idx == 0) {
            verified_sinfo.rememberFailedRequests();
        }
        else {
            verified_sinfo.shareFailedRequests(verifySdoc.verifiedSignerInfos[0]);
        }
        verified_sinfo.setDeltaCrlRequired(false);
        verified_sinfo.setCaRemovesExpiredCerts(verifySdoc.verifyOptions.caRemovesExpiredCerts);
        verified_sinfo.setTimeStampOrderTolerance(verifySdoc.libConfig->getTimeStampOrderTolerance());
        if (verifySdoc.verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::FULL_ETSI) {
            verified_sinfo.setFreshness(verifySdoc.verifyOptions.policy.freshness(verifySdoc.libConfig->getOcsp().maxFreshness));
            verified_sinfo.setTsaTrustByProofOfExistence(verifySdoc.verifyOptions.policy.tsaTrustByProofOfExistence);
            verified_sinfo.setTrustedNowFirst(verifySdoc.verifyOptions.policy.pastValidationByPoe);
            verified_sinfo.setKnownTime(verifySdoc.startTime());
        }
        ret = xmlContents
            ? verify_xml_signature(verifySdoc, verified_sinfo, idx, *xmlContents)
            : verify_signer_info(verifySdoc, verified_sinfo, idx);
        if ((ret == RET_MEMORY_ALLOC_ERROR) || (ret == RET_UAPKI_GENERAL_ERROR)) {
            goto cleanup;
        }
        if (ret != RET_OK) {
            //  A report for every signature: this one is not verified completely, the others are
            verified_sinfo.setNotProcessed(verifySdoc.startTime(), ret);
            ret = RET_OK;
        }
    }

    //  The certificates and the revocation data of all the signatures are known now: the order of the signatures in the document does not matter
    for (size_t idx = 0; idx < count; idx++) {
        Doc::Verify::VerifiedSignerInfo& verified_sinfo = verifySdoc.verifiedSignerInfos[idx];
        const bool is_asked = (verifySdoc.verifyOptions.verifySignerInfoIndex < 0) || (verifySdoc.verifyOptions.verifySignerInfoIndex == (int)idx);
        if (!is_asked || verified_sinfo.isNotProcessed()) continue;

        ret = validate_signer(verifySdoc, verified_sinfo);
        if ((ret == RET_MEMORY_ALLOC_ERROR) || (ret == RET_UAPKI_GENERAL_ERROR)) {
            goto cleanup;
        }
        if (ret != RET_OK) {
            verified_sinfo.setNotProcessed(verifySdoc.startTime(), ret);
            ret = RET_OK;
        }
    }

    verifySdoc.detectCertSources();
    if (verifySdoc.verifyOptions.validationType >= Doc::Verify::VerifyOptions::ValidationType::FULL) {
        for (size_t idx = 0; idx < verifySdoc.verifiedSignerInfos.size(); idx++) {
            if (
                (verifySdoc.verifyOptions.verifySignerInfoIndex < 0) ||
                (verifySdoc.verifyOptions.verifySignerInfoIndex == (int)idx)
            ) {
                verifySdoc.verifiedSignerInfos[idx].lowerSignFormatByValidationData();
            }
        }
    }

cleanup:
    return ret;
}   //  verify_signers

int Doc::Verify::verifySignedDocument (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        const ByteArray* baSignature,
        ContentHasher& contentHasher,
        const bool isDigest
)
{
    int ret = RET_OK;

    if (!verifySdoc.isInitialized()) return RET_UAPKI_GENERAL_ERROR;

    DO(verifySdoc.parse(baSignature));
    DO(verifySdoc.getContent(contentHasher, isDigest));
    DO(verifySdoc.addCertsToStore());

    //  isDigest is about the given content: the content of the signature itself is always hashed
    DO(verify_signers(verifySdoc, verifySdoc.sdataParser.getCountSignerInfos(), isDigest && !verifySdoc.sdataParser.getEncapContentInfo().baEncapContent, nullptr));

cleanup:
    return ret;
}   //  verifySignedDocument

int Doc::Verify::verifyXmlDocument (
        Doc::Verify::VerifySignedDoc& verifySdoc,
        const ByteArray* baDocument,
        const Xades::ExternalContents& contents
)
{
    if (!verifySdoc.isInitialized()) return RET_UAPKI_GENERAL_ERROR;

    verifySdoc.xades.reset(new Xades::SignedDocument());
    int ret = verifySdoc.xades->parse(ba_get_buf_const(baDocument), ba_get_len(baDocument));
    if (ret == RET_OK) ret = verify_signers(verifySdoc, verifySdoc.xades->signatures.size(), false, &contents);

    //  The data for a signature that is not verified are not looked at
    const auto& infos = verifySdoc.verifiedSignerInfos;
    const bool is_unused = (verifySdoc.verifyOptions.verifySignerInfoIndex < 0) &&
        std::none_of(infos.begin(), infos.end(), [](const Doc::Verify::VerifiedSignerInfo& it) { return it.isNotProcessed(); }) &&
        std::any_of(contents.items().begin(), contents.items().end(), [](const unique_ptr<Xades::ExternalContent>& it) { return !it->isUsed; });
    for (auto& it : verifySdoc.verifiedSignerInfos) {
        if (is_unused) it.addWarning("THE GIVEN DATA ARE NOT NAMED BY A SIGNATURE AND ARE NOT USED");
    }
    return ret;
}   //  verifyXmlDocument

int UapkiNS::Doc::Verify::verifiedSignerInfoToJson (
        JSON_Object* joSignInfo,
        Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::VerifyOptions& verifyOptions
)
{
    return result_verifyinfo_to_json(joSignInfo, verifyInfo, verifyOptions);
}

int UapkiNS::Doc::Verify::attrTimeStampToJson (
        JSON_Object* joResult,
        const char* attrName,
        const Doc::Verify::AttrTimeStamp& attrTS
)
{
    return result_attr_timestamp_to_json(joResult, attrName, attrTS);
}

int UapkiNS::Doc::Verify::attributesToJson (
        JSON_Object* joResult,
        const char* key,
        const vector<UapkiNS::Attribute>& attrs
)
{
    return result_attributes_to_json(joResult, key, attrs);
}

int UapkiNS::Doc::Verify::certChainItemToJson (
        JSON_Object* joResult,
        const Doc::Verify::CertChainItem& certChainItem,
        const Doc::Verify::VerifyOptions& verifyOptions,
        const uint64_t bestSignatureTime
)
{
    return result_certchainitem_to_json(joResult, certChainItem, verifyOptions, bestSignatureTime);
}

//  xmlContents - the signature is an XML document (XAdES), else CMS/CAdES
static int verify_document (
        Context& context,
        const ByteArray* baSignature,
        ContentHasher& contentHasher,
        const bool isDigest,
        const Xades::ExternalContents* xmlContents,
        const Doc::Verify::VerifyOptions& verifyOptions,
        const bool returnContent,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    Doc::Verify::VerifySignedDoc verify_sdoc(
        context.config(),
        context.cerStore(),
        context.crlStore(),
        verifyOptions
    );

    if (xmlContents) {
        DO(Doc::Verify::verifyXmlDocument(verify_sdoc, baSignature, *xmlContents));
    }
    else {
        DO(Doc::Verify::verifySignedDocument(verify_sdoc, baSignature, contentHasher, isDigest));
    }

    if (verifyOptions.validationType == Doc::Verify::VerifyOptions::ValidationType::FULL_ETSI) {
        //  What was met for a signature is in its report; the error of the method is what stops the whole verification
        DO(Doc::Verify::etsiReportToJson(joResult, verify_sdoc, returnContent));
    }
    else {
        DO(result_to_json(joResult, verify_sdoc, returnContent));
        ret = verify_sdoc.getLastError();
    }

cleanup:
    return ret;
}   //  verify_document

static int verify_raw (
        Context& context,
        const ByteArray* baSignature,
        ContentHasher& contentHasher,
        const bool isDigest,
        JSON_Object* joSignParams,
        JSON_Object* joSignerPubkey,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    Cert::CerItem* cer_item = nullptr;
    Cert::CerItem* cer_parsed = nullptr;
    SmartBA sba_pubdata, sba_signparams;
    HashAlg hash_signalgo = HashAlg::HASH_ALG_UNDEFINED;
    SignatureVerifyStatus status_sign = SignatureVerifyStatus::UNDEFINED;
    SmartBA sba_mu;
    const ByteArray* content = contentHasher.getContentBytes();
    bool is_hash = isDigest;

    const string s_signalgo = ParsonHelper::jsonObjectGetString(joSignParams, "signAlgo");
    if (s_signalgo.empty()) return RET_UAPKI_INVALID_PARAMETER;

    if (sba_pubdata.set(json_object_get_base64(joSignerPubkey, "certificate"))) {
        DO(Cert::parseCert(sba_pubdata.get(), &cer_parsed));
        sba_pubdata.clear();
        cer_item = cer_parsed;
    }
    else {
        if (sba_pubdata.set(json_object_get_base64(joSignerPubkey, "certId"))) {
            Cert::CerStore* cer_store = context.cerStore();
            if (!cer_store) {
                SET_ERROR(RET_UAPKI_GENERAL_ERROR);
            }
            DO(cer_store->getCertByCertId(sba_pubdata.get(), &cer_item));
        }
        else {
            if (!sba_pubdata.set(json_object_get_base64(joSignerPubkey, "spki"))) {
                SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
            }
        }
    }

    if (oid_is_equal(OID_RSA_PSS, s_signalgo.c_str())) {
        //  RSASSA-PSS does not name the hash: "digestAlgo" (SHA-256 by default), as in the SIGN method
        const string s_digestalgo = ParsonHelper::jsonObjectGetString(joSignParams, "digestAlgo");
        hash_signalgo = s_digestalgo.empty() ? HashAlg::HASH_ALG_SHA256 : hash_from_oid(s_digestalgo.c_str());
        if (hash_signalgo == HashAlg::HASH_ALG_UNDEFINED) {
            SET_ERROR(RET_UAPKI_UNSUPPORTED_ALG);
        }
        DO(Verify::rsaPssParamsEncode(hash_signalgo, &sba_signparams));
    }
    else {
        hash_signalgo = hash_from_oid(s_signalgo.c_str());
    }

    if (signature_signs_message(s_signalgo.c_str())) {
        //  ML-DSA: the data itself is signed. For data that are not in memory (a file) and for "isDigest" the
        //  signature is verified by the message representative (the method DIGEST with "signAlgo")
        if (!content && !isDigest) {
            SmartBA sba_pubkey, sba_rsae;
            std::vector<uint8_t> mu_prefix;
            SignAlg key_algo = SIGN_UNDEFINED;
            EcParamsId ec_paramsid = EC_PARAMS_ID_UNDEFINED;
            ByteArray* ba_mu = nullptr;
            DO(Verify::parseSpki((cer_item) ? cer_item->getSpki() : sba_pubdata.get(), &key_algo, &ec_paramsid, &sba_pubkey, &sba_rsae));
            HashAlg mu_hash = HashAlg::HASH_ALG_UNDEFINED;
            SmartBA sba_muhash;
            DO(Verify::messageRepresentativePrefix(s_signalgo.c_str(), sba_pubkey.get(), mu_prefix, mu_hash));
            DO(contentHasher.digestWithAffixes(mu_hash, mu_prefix, std::vector<uint8_t>(), &sba_muhash));
            DO(Verify::messageRepresentativeFinish(s_signalgo.c_str(), sba_muhash.get(), &ba_mu));
            (void)sba_mu.set(ba_mu);
            content = sba_mu.get();
            is_hash = true;
        }
    }
    else if (!content && !isDigest) {
        DO(contentHasher.digest(hash_signalgo));
        content = contentHasher.getHashValue();
        is_hash = true;
    }

    ret = Verify::verifySignature(
        s_signalgo.c_str(),
        content,
        is_hash,
        (cer_item) ? cer_item->getSpki() : sba_pubdata.get(),
        baSignature,
        nullptr,
        sba_signparams.get()
    );
    switch (ret) {
    case RET_OK:
        status_sign = SignatureVerifyStatus::VALID;
        break;
    case RET_VERIFY_FAILED:
        status_sign = SignatureVerifyStatus::INVALID;
        break;
    default:
        status_sign = SignatureVerifyStatus::FAILED;
    }
    DO_JSON(json_object_set_string(joResult, "statusSignature", verifyStatusToStr(status_sign)));

    ret = RET_OK;

cleanup:
    delete cer_parsed;
    return ret;
}   //  verify_raw


//  The data: Base64 (the key of the bytes is of the object), a file or a memory area; none of them - no data
int UapkiNS::contentFromJson (
        JSON_Object* joContent,
        const char* keyBytes,
        ContentHasher& contentHasher
)
{
    if (ParsonHelper::jsonObjectHasValue(joContent, keyBytes, JSONString)) {
        return contentHasher.setContent(json_object_get_base64(joContent, keyBytes), true);
    }
    if (ParsonHelper::jsonObjectHasValue(joContent, "file", JSONString)) {
        return contentHasher.setContent(json_object_get_string(joContent, "file"));
    }
    if (
        ParsonHelper::jsonObjectHasValue(joContent, "ptr", JSONString) &&
        ParsonHelper::jsonObjectHasValue(joContent, "size", JSONNumber)
    ) {
        SmartBA sba_ptr;
        (void)sba_ptr.set(json_object_get_hex(joContent, "ptr"));
        const uint8_t* ptr = ContentHasher::baToPtr(sba_ptr.get());
        size_t size = 0;
        if (!ptr || !ContentHasher::numberToSize(json_object_get_number(joContent, "size"), size)) return RET_UAPKI_INVALID_PARAMETER;
        return contentHasher.setContent(ptr, size);
    }
    return RET_OK;
}   //  contentFromJson

static int add_xades_content (
        JSON_Object* joContent,
        const char* keyBytes,
        Xades::ExternalContents& contents
)
{
    Xades::ExternalContent& content = contents.add();
    content.uri = ParsonHelper::jsonObjectGetString(joContent, "uri");
    content.mimeType = ParsonHelper::jsonObjectGetString(joContent, "mimeType");
    content.isDigest = ParsonHelper::jsonObjectGetBoolean(joContent, "isDigest", false);
    int ret = contentFromJson(joContent, keyBytes, content.hasher);
    if ((ret == RET_OK) && !content.hasher.isPresent()) {
        ret = RET_UAPKI_INVALID_PARAMETER;
    }
    if ((ret == RET_OK) && content.isDigest) {
        //  The digest itself is given, not a file or a memory area with it
        const string s_digestalgo = ParsonHelper::jsonObjectGetString(joContent, "digestAlgo");
        content.digestAlgo = hash_from_oid(s_digestalgo.c_str());
        if (!content.hasher.getContentBytes() || (!s_digestalgo.empty() && (content.digestAlgo == HASH_ALG_UNDEFINED))) {
            ret = RET_UAPKI_INVALID_PARAMETER;
        }
    }
    return ret;
}   //  add_xades_content

int UapkiNS::xadesContentsFromJson (
        JSON_Object* joContents,
        const char* keyBytes,
        Xades::ExternalContents& contents
)
{
    if (
        ParsonHelper::jsonObjectHasValue(joContents, keyBytes, JSONString) ||
        ParsonHelper::jsonObjectHasValue(joContents, "file", JSONString) ||
        ParsonHelper::jsonObjectHasValue(joContents, "ptr", JSONString)
    ) {
        const int ret = add_xades_content(joContents, keyBytes, contents);
        if (ret != RET_OK) return ret;
    }

    JSON_Array* ja_references = json_object_get_array(joContents, "references");
    for (size_t i = 0; i < json_array_get_count(ja_references); i++) {
        const int ret = add_xades_content(json_array_get_object(ja_references, i), "bytes", contents);
        if (ret != RET_OK) return ret;
    }
    return RET_OK;
}   //  xadesContentsFromJson

int uapki_verify_signature (
        Context& context,
        JSON_Object* joParams,
        JSON_Object* joResult
)
{
    int ret = RET_OK;
    SmartBA sba_signature;
    ContentHasher content_hasher;
    JSON_Object* jo_signature = nullptr;
    JSON_Object* jo_signparams = nullptr;
    JSON_Object* jo_signerpubkey = nullptr;

    jo_signature = json_object_get_object(joParams, "signature");
    jo_signparams = json_object_get_object(joParams, "signParams");
    jo_signerpubkey = json_object_get_object(joParams, "signerPubkey");
    const bool is_digest = ParsonHelper::jsonObjectGetBoolean(jo_signature, "isDigest", false);
    if (!sba_signature.set(json_object_get_base64(jo_signature, "bytes"))) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    if (!jo_signparams && !jo_signerpubkey) {
        //  Is CMS/CAdES or an XML document (XAdES)
        const bool is_xml = Xades::isXmlDocument(sba_signature.get());
        Doc::Verify::VerifyOptions verify_options;
        Xades::ExternalContents xml_contents;
        if (is_xml) {
            DO(xadesContentsFromJson(jo_signature, "content", xml_contents));
        }
        else {
            DO(contentFromJson(jo_signature, "content", content_hasher));
        }
        verify_options.onlyCrl = context.config()->getValidationByCrl();
        verify_options.noRequestsWithoutAnchor = true;
        if (is_digest) {
            //  The digest itself is given, not a file or a memory area with it
            const string s_digestalgo = ParsonHelper::jsonObjectGetString(jo_signature, "digestAlgo");
            verify_options.digestAlgo = UapkiNS::Verify::digestAlgoOfRequest(s_digestalgo.c_str());
            if (
                (content_hasher.isPresent() && !content_hasher.getContentBytes()) ||
                (!s_digestalgo.empty() && (verify_options.digestAlgo == HASH_ALG_UNDEFINED))
            ) {
                SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
            }
        }
        DO(parse_verify_options(*context.config(), json_object_get_object(joParams, "options"), verify_options));
        DO(verify_document(
            context,
            sba_signature.get(),
            content_hasher,
            is_digest,
            is_xml ? &xml_contents : nullptr,
            verify_options,
            ParsonHelper::jsonObjectGetBoolean(joParams, "returnContent", true),
            joResult
        ));
    }
    else if (jo_signparams && jo_signerpubkey) {
        //  Is RAW-signature
        DO(contentFromJson(jo_signature, "content", content_hasher));
        if (!content_hasher.isPresent() || (is_digest && !content_hasher.getContentBytes())) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }
        DO(verify_raw(
            context,
            sba_signature.get(),
            content_hasher,
            is_digest,
            jo_signparams,
            jo_signerpubkey,
            joResult
        ));
    }
    else {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

cleanup:
    return ret;
}
