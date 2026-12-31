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

#define FILE_MARKER "uapki/api/verify-etsi.cpp"

#include "api-json-internal.h"
#include "attribute-helper.h"
#include "doc-verify.h"
#include "extension-helper.h"
#include "extension-helper-json.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "qualification.h"
#include "signature-format.h"
#include "signeddata-helper.h"
#include "store-json.h"
#include "time-util.h"
#include "uapki-errors.h"
#include "uapki-ns-util.h"
#include "uapki-ns-verify.h"
#include <algorithm>
#include <functional>
#include <cstring>
#include <set>


using namespace std;
using namespace UapkiNS;

extern "C" const char* error_code_to_str (int errorCode);


namespace {

//  The report of the validation type FULL-ETSI: the status indications of ETSI EN 319 102-1 (5.1.3, tables 5
//  and 6) in the structure of ETSI TS 119 102-2 (clause 4). The facts are the ones collected by the verification
//  (doc-verify); here they are evaluated into the indications of the standard

enum class Indication : uint32_t {
    PASSED          = 0,
    INDETERMINATE   = 1,
    FAILED          = 2
};

const char* SUB_FORMAT_FAILURE                      = "FORMAT_FAILURE";
const char* SUB_HASH_FAILURE                        = "HASH_FAILURE";
const char* SUB_SIG_CRYPTO_FAILURE                  = "SIG_CRYPTO_FAILURE";
const char* SUB_REVOKED                             = "REVOKED";
const char* SUB_EXPIRED                             = "EXPIRED";
const char* SUB_NOT_YET_VALID                       = "NOT_YET_VALID";
const char* SUB_CHAIN_CONSTRAINTS_FAILURE           = "CHAIN_CONSTRAINTS_FAILURE";
const char* SUB_CERTIFICATE_CHAIN_GENERAL_FAILURE   = "CERTIFICATE_CHAIN_GENERAL_FAILURE";
const char* SUB_NO_SIGNING_CERTIFICATE_FOUND        = "NO_SIGNING_CERTIFICATE_FOUND";
const char* SUB_NO_CERTIFICATE_CHAIN_FOUND          = "NO_CERTIFICATE_CHAIN_FOUND";
const char* SUB_NO_CERTIFICATE_CHAIN_FOUND_NO_POE   = "NO_CERTIFICATE_CHAIN_FOUND_NO_POE";
const char* SUB_REVOKED_NO_POE                      = "REVOKED_NO_POE";
const char* SUB_REVOKED_CA_NO_POE                   = "REVOKED_CA_NO_POE";
const char* SUB_OUT_OF_BOUNDS_NO_POE                = "OUT_OF_BOUNDS_NO_POE";
const char* SUB_TRY_LATER                           = "TRY_LATER";
const char* SUB_REVOCATION_OUT_OF_BOUNDS_NO_POE     = "REVOCATION_OUT_OF_BOUNDS_NO_POE";
const char* SUB_TIMESTAMP_ORDER_FAILURE             = "TIMESTAMP_ORDER_FAILURE";
const char* SUB_CRYPTO_CONSTRAINTS_FAILURE          = "CRYPTO_CONSTRAINTS_FAILURE";
const char* SUB_CRYPTO_CONSTRAINTS_FAILURE_NO_POE   = "CRYPTO_CONSTRAINTS_FAILURE_NO_POE";
const char* SUB_SIG_CONSTRAINTS_FAILURE             = "SIG_CONSTRAINTS_FAILURE";
const char* SUB_SIGNED_DATA_NOT_FOUND               = "SIGNED_DATA_NOT_FOUND";
const char* SUB_CUSTOM                              = "CUSTOM";

const char* CONSTRAINT_FORMAT                   = "formatChecking";
const char* CONSTRAINT_SIGNING_CERTIFICATE      = "identificationOfTheSigningCertificate";
const char* CONSTRAINT_X509                     = "x509CertificateValidation";
const char* CONSTRAINT_X509_VALIDATION_DATA     = "x509ValidationOfTimeStampsAndRevocationData";
const char* CONSTRAINT_CRYPTO                   = "cryptographicVerification";
const char* CONSTRAINT_VALIDATION_MATERIAL      = "validationMaterialReferences";
const char* CONSTRAINT_CRITICAL_EXTENSIONS      = "unknownCriticalExtensions";
const char* CONSTRAINT_REVOCATION_SIGNER_STATUS = "statusOfRevocationDataSigners";
const char* CONSTRAINT_REVOCATION_FRESHNESS     = "revocationFreshnessChecker";
const char* CONSTRAINT_TSA_KEY_PURPOSE          = "tsaExtendedKeyUsage";
const char* CONSTRAINT_SIGNER_KEY_USAGE         = "signerKeyUsage";
const char* CONSTRAINT_TSA_TRUST                = "tsaTrust";
const char* CONSTRAINT_EXPIRED_CERTS_ON_CRL     = "caRemovesExpiredCerts";
const char* CONSTRAINT_CRYPTO_CONSTRAINTS       = "cryptographicConstraints";
const char* CONSTRAINT_WITHDRAWN_ALGORITHMS     = "withdrawnAlgorithms";
const char* CONSTRAINT_UNLISTED_ALGORITHMS      = "unlistedAlgorithms";
const char* CONSTRAINT_INVALIDITY_DATE          = "invalidityDate";
const char* CONSTRAINT_PAST_VALIDATION          = "pastValidation";
const char* CONSTRAINT_TIMESTAMP_ORDER          = "timeStampOrderAndDelay";
const char* CONSTRAINT_ARCHIVE_TIMESTAMP_ORDER  = "archiveTimeStampOrder";
const char* CONSTRAINT_SIGNATURE_POLICY         = "signaturePolicy";

const char* PROCESS_BASIC   = "Basic";
const char* PROCESS_LTVM    = "LTVM";
const char* PROCESS_LTA     = "LTA";


const char* indication_to_str (
        const Indication indication,
        const bool ofSignature
)
{
    switch (indication) {
    case Indication::PASSED:    return ofSignature ? "TOTAL-PASSED" : "PASSED";
    case Indication::FAILED:    return ofSignature ? "TOTAL-FAILED" : "FAILED";
    default:                    return "INDETERMINATE";
    }
}


//  A reason of an indication that is not PASSED, with the data table 6 associates with the sub-indication
struct Finding {
    Indication  indication;
    string      subIndication;
    string      info;               //  what exactly (for CUSTOM - the diagnostic required by 5.1.3)
    const Cert::CerItem*
                cerItem;
    uint64_t    msRevocationTime;
    string      revocationReason;
    //  A cryptographic constraint: the algorithm (with the key size) and the date it was reliable until
    string      algorithm;
    string      algorithmUri;
    uint32_t    keySize;
    string      reliableUntil;
    //  TRY_LATER: when the validation may give another result
    string      tryAfter;

    Finding (
        const Indication iIndication,
        const char* iSubIndication,
        const string& iInfo = string(),
        const Cert::CerItem* iCerItem = nullptr
    )
        : indication(iIndication)
        , subIndication(iSubIndication)
        , info(iInfo)
        , cerItem(iCerItem)
        , msRevocationTime(0)
        , keySize(0)
    {}
};

struct ConstraintReport {
    string      id;
    bool        applied;
    string      parameter;          //  the value the validation policy gives to the constraint
    bool        warning;            //  the result of the constraint is reported and does not change the one of the signature
    vector<Finding>
                findings;

    explicit ConstraintReport (
        const char* iId,
        const bool iApplied = true,
        const string& iParameter = string()
    )
        : id(iId)
        , applied(iApplied)
        , parameter(iParameter)
        , warning(false)
    {}

    void add (const Finding& finding) {
        findings.push_back(finding);
    }
    Indication indication (void) const {
        Indication rv = Indication::PASSED;
        for (const auto& it : findings) {
            if ((uint32_t)it.indication > (uint32_t)rv) rv = it.indication;
        }
        return rv;
    }
};


string ba_to_base64_string (
        const ByteArray* baData
)
{
    string rv_s;
    char* s_base64 = nullptr;
    if (ba_to_base64_with_alloc(baData, &s_base64) == RET_OK) {
        rv_s = string(s_base64);
    }
    ::free(s_base64);
    return rv_s;
}

//  A service of a trusted list (ADD_TRUST_LIST) the certificate is the identity of, provided at the time:
//  typeMark - a part of the type of the service ("CA/", "TSA/", "OCSP"). nullptr if there is none
const Cert::TrustService* listed_service (
        const std::shared_ptr<const Cert::TrustServices>& services,
        const char* typeMark,
        const uint64_t msTime
)
{
    if (!services) return nullptr;
    for (const auto& it : *services) {
        if (it.type.find(typeMark) == string::npos) continue;
        const Cert::TrustService::Period* period = it.periodAt(msTime);
        if (period && Cert::TrustService::isActiveStatus(period->status)) return &it;
    }
    return nullptr;
}

//  The certificates from the signing certificate up to its root, in this order
vector<const CertValidator::CertChainItem*> signer_path (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo
)
{
    vector<const CertValidator::CertChainItem*> rv_path;
    const CertValidator::CertChainItem* item = nullptr;
    for (const auto& it : verifyInfo.getCertChainItems()) {
        if (it->getCertEntity() == CertValidator::CertEntity::SIGNER) {
            item = it;
            break;
        }
    }
    while (item && (rv_path.size() < 64)) {
        rv_path.push_back(item);
        const Cert::CerItem* cer_issuer = item->getIssuer();
        if (!cer_issuer || (cer_issuer == item->getSubject())) break;
        const CertValidator::CertChainItem* next = nullptr;
        for (const auto& it : verifyInfo.getCertChainItems()) {
            if (it->getSubject() == cer_issuer) {
                next = it;
                break;
            }
        }
        item = next;
    }
    return rv_path;
}

//  The reason of a revocation as in TS 119 102-2, 4.3.12.6.2 (urn:etsi:019102:revocationReason:...)
const char* revocation_reason_to_str (
        const CrlReason reason
)
{
    switch (reason) {
    case CrlReason::KEY_COMPROMISE:         return "keyCompromise";
    case CrlReason::CA_COMPROMISE:          return "cACompromise";
    case CrlReason::AFFILIATION_CHANGED:    return "affiliationChanged";
    case CrlReason::SUPERSEDED:             return "superseded";
    case CrlReason::CESSATION_OF_OPERATION: return "cessationOfOperation";
    case CrlReason::CERTIFICATE_HOLD:       return "certificateHold";
    case CrlReason::REMOVE_FROM_CRL:        return "removeFromCRL";
    case CrlReason::PRIVILEGE_WITHDRAWN:    return "privilegeWithdrawn";
    case CrlReason::AA_COMPROMISE:          return "aACompromise";
    default:                                return "unspecified";
    }
}

//  The revoked certificate: FAILED/REVOKED only when a content time-stamp proves the signing after the revocation
//  (EN 319 102-1, 5.3.4); otherwise there is no proof that the signature existed before it (5.5.4 4) a))
//  A certificate on hold: the time of the suspension and when the next revocation data is expected (5.2.6.4 4) c), 5.5.4 7))
Finding revoked_finding (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const CertValidator::CertChainItem& chainItem,
        const uint64_t msRevocationTime,
        const CrlReason reason,
        const uint64_t msNextUpdate
)
{
    if (reason == CrlReason::CERTIFICATE_HOLD) {
        Finding rv_onhold(Indication::INDETERMINATE, SUB_TRY_LATER, "CERTIFICATE_ON_HOLD", chainItem.getSubject());
        rv_onhold.msRevocationTime = msRevocationTime;
        rv_onhold.revocationReason = revocation_reason_to_str(reason);
        if (msNextUpdate > 0) {
            rv_onhold.tryAfter = TimeUtil::mtimeToFtime(msNextUpdate);
        }
        return rv_onhold;
    }

    const bool is_signer = (chainItem.getCertEntity() == CertValidator::CertEntity::SIGNER);
    const Doc::Verify::AttrTimeStamp& content_ts = verifyInfo.getContentTS();
    const bool signed_after = is_signer && content_ts.isUsable() &&
        (msRevocationTime > 0) && (content_ts.msGenTime > msRevocationTime);

    Finding rv_finding(
        signed_after ? Indication::FAILED : Indication::INDETERMINATE,
        signed_after ? SUB_REVOKED : (
            (is_signer || (chainItem.getCertEntity() == CertValidator::CertEntity::TSP)) ? SUB_REVOKED_NO_POE : SUB_REVOKED_CA_NO_POE
        ),
        string(),
        chainItem.getSubject()
    );
    rv_finding.msRevocationTime = msRevocationTime;
    if (reason != CrlReason::UNDEFINED) {
        rv_finding.revocationReason = revocation_reason_to_str(reason);
    }
    return rv_finding;
}

void evaluate_revocation (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const CertValidator::CertChainItem& chainItem,
        ConstraintReport& report
)
{
    const Cert::CerItem* cer_subject = chainItem.getSubject();
    switch (chainItem.getValidationType()) {
    case Cert::ValidationType::UNDEFINED:
        report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "REVOCATION_STATUS_NOT_DETERMINED", cer_subject));
        break;
    case Cert::ValidationType::CRL: {
        const CertValidator::ResultValidationByCrl& by_crl = chainItem.getResultValidationByCrl();
        if (by_crl.certStatus == UapkiNS::CertStatus::REVOKED) {
            report.add(revoked_finding(verifyInfo, chainItem, by_crl.revokedCertItem.revocationDate, by_crl.revokedCertItem.crlReason,
                by_crl.crlItem ? by_crl.crlItem->getNextUpdate() : 0));
        }
        else if (by_crl.certStatus != UapkiNS::CertStatus::GOOD) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "REVOCATION_STATUS_NOT_DETERMINED", cer_subject));
        }
        break;
    }
    case Cert::ValidationType::OCSP: {
        const CertValidator::ResultValidationByOcsp& by_ocsp = chainItem.getResultValidationByOcsp();
        const Ocsp::OcspHelper::SingleResponseInfo& single_resp = by_ocsp.singleResponseInfo;
        if (by_ocsp.statusSignature != SignatureVerifyStatus::VALID) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "OCSP_RESPONSE_NOT_VALID", cer_subject));
        }
        else if (single_resp.certStatus == UapkiNS::CertStatus::REVOKED) {
            //  Revoked after the best signature time: valid when signed
            const uint64_t best_time = verifyInfo.getBestSignatureTime();
            if (!((best_time > 0) && (single_resp.msRevocationTime > best_time))) {
                report.add(revoked_finding(verifyInfo, chainItem, single_resp.msRevocationTime, single_resp.revocationReason, single_resp.msNextUpdate));
            }
        }
        else if (single_resp.certStatus != UapkiNS::CertStatus::GOOD) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "CERTIFICATE_UNKNOWN_TO_OCSP_RESPONDER", cer_subject));
        }
        break;
    }
    default:
        break;
    }
}

//  X.509 certificate validation (EN 319 102-1, 5.2.6) of one certificate of a chain, by the facts of doc-verify
//  A chain without a trusted anchor that has a certificate of a trusted list whose service was not provided at the
//  time the chain is built for: the trust anchor is not trusted at that time (ETSI EN 319 102-1, 5.2.6.4, the
//  trust anchor sunset date)
void add_untrusted_anchors (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        ConstraintReport& report
)
{
    for (const auto& it : verifyInfo.getCertChainItems()) {
        const Cert::CerItem* cer_subject = it->getSubject();
        if (!it->isTrusted() && cer_subject->wasTrusted() && cer_subject->getCertExtKeyUsage().isCa()) {
            report.add(Finding(Indication::INDETERMINATE, SUB_NO_CERTIFICATE_CHAIN_FOUND_NO_POE, "TRUST_ANCHOR_NOT_TRUSTED_AT_THE_TIME", cer_subject));
        }
    }
}

void evaluate_chain_item (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const CertValidator::CertChainItem& chainItem,
        const bool checkCriticalExtensions,
        ConstraintReport& report,
        bool& signerStatusNotDetermined
)
{
    const Cert::CerItem* cer_subject = chainItem.getSubject();
    const CertValidator::CertEntity entity = chainItem.getCertEntity();
    const bool is_signer = (entity == CertValidator::CertEntity::SIGNER);

    switch (chainItem.getVerifyStatus()) {
    case Cert::VerifyStatus::VALID: {
        if ((entity == CertValidator::CertEntity::OCSP) || (entity == CertValidator::CertEntity::CRL)) {
            //  A responder (a CRL signer) that is a service of a trusted list provided when it issued the data: its status is
            //  the one the list gives, it is not looked for in revocation data (validate_status_signers)
            using StatusSigner = Doc::Verify::VerifiedSignerInfo::StatusSigner;
            const StatusSigner status_signer = chainItem.isExpired() ? StatusSigner::TRUSTED : verifyInfo.checkStatusSigner(chainItem);
            if (status_signer == StatusSigner::NOT_DETERMINED) {
                signerStatusNotDetermined = true;
            }
            else if (status_signer != StatusSigner::TRUSTED) {
                //  What it says proves nothing: the status of the certificate is to be told by other data
                report.add(Finding(
                    Indication::INDETERMINATE, SUB_TRY_LATER,
                    (status_signer == StatusSigner::REVOKED) ? "REVOCATION_DATA_SIGNER_REVOKED" : "REVOCATION_DATA_SIGNER_KEY_COMPROMISED",
                    cer_subject
                ));
            }
        }
        else if (chainItem.isRevokedFinally() && !verifyInfo.isOfSignerPath(chainItem)) {
            //  A CA of the path of a signer of revocation data, not of the signer: what it signed proves nothing
            report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "REVOCATION_DATA_SIGNER_REVOKED", cer_subject));
        }
        else if (!chainItem.isExpired() || (is_signer && (chainItem.getCertStatus() == UapkiNS::CertStatus::REVOKED))) {
            evaluate_revocation(verifyInfo, chainItem, report);
        }
        if (verifyInfo.isOfSignerPath(chainItem) && !chainItem.isTrusted() && chainItem.isKeyCompromisedAt(verifyInfo.getBestSignatureTime())) {
            report.add(Finding(Indication::INDETERMINATE, SUB_REVOKED_CA_NO_POE, "CA_KEY_COMPROMISED", cer_subject));
        }
        //  The revocation or the expiration after the best signature time, but before a content time-stamp (EN 319 102-1, 5.3.4, step 4)
        if (is_signer && verifyInfo.isSignedAfterRevocation(chainItem) && (chainItem.getRevocationTime() > verifyInfo.getBestSignatureTime())) {
            Finding finding(Indication::FAILED, SUB_REVOKED, string(), cer_subject);
            finding.msRevocationTime = chainItem.getRevocationTime();
            report.add(finding);
        }
        if (is_signer && verifyInfo.isSignedAfterExpiration(chainItem) && !chainItem.isExpired()) {
            report.add(Finding(Indication::FAILED, SUB_EXPIRED, string(), cer_subject));
        }
        //  RFC 3161, 4: the time-stamps of a TSA whose key is compromised, or whose certificate is revoked with no
        //  reason given, are not trusted unless they are proven to exist before the revocation
        if (verifyInfo.isOfTsa(chainItem)) {
            const CertValidator::TsaKeyTrust key_trust = CertValidator::tsaKeyTrust(chainItem);
            if (!verifyInfo.isTsaKeyTrusted(chainItem)) {
                report.add(Finding(
                    Indication::INDETERMINATE, SUB_REVOKED_NO_POE,
                    (key_trust == CertValidator::TsaKeyTrust::COMPROMISED) ? "TSA_KEY_COMPROMISED" : "TSA_REVOCATION_REASON_NOT_GIVEN",
                    cer_subject
                ));
            }
        }
        if ((entity == CertValidator::CertEntity::ROOT) && !chainItem.isTrusted()) {
            report.add(Finding(Indication::INDETERMINATE, SUB_NO_CERTIFICATE_CHAIN_FOUND, "ROOT_NOT_TRUSTED", cer_subject));
            add_untrusted_anchors(verifyInfo, report);
        }
        const CertValidator::ChainConstraint constraint = CertValidator::checkChainConstraints(
            chainItem, verifyInfo.getCertChainItems(), checkCriticalExtensions
        );
        if (constraint != CertValidator::ChainConstraint::NONE) {
            report.add(Finding(
                Indication::INDETERMINATE, SUB_CHAIN_CONSTRAINTS_FAILURE, CertValidator::chainConstraintToStr(constraint), cer_subject
            ));
        }
        break;
    }
    case Cert::VerifyStatus::UNDEFINED:
        report.add(Finding(Indication::INDETERMINATE, SUB_NO_CERTIFICATE_CHAIN_FOUND, "ISSUER_NOT_FOUND", cer_subject));
        add_untrusted_anchors(verifyInfo, report);
        break;
    case Cert::VerifyStatus::INDETERMINATE:
    case Cert::VerifyStatus::VALID_WITHOUT_KEYUSAGE:
        report.add(Finding(Indication::INDETERMINATE, SUB_CERTIFICATE_CHAIN_GENERAL_FAILURE, "CERTIFICATE_SIGNATURE_NOT_VERIFIED", cer_subject));
        break;
    default:
        report.add(Finding(Indication::INDETERMINATE, SUB_CERTIFICATE_CHAIN_GENERAL_FAILURE, "CERTIFICATE_SIGNATURE_INVALID", cer_subject));
        break;
    }

    if (chainItem.isExpired()) {
        //  Outside the validity period at the best signature time (EN 319 102-1, 5.3.4, 5.5.4 4))
        const uint64_t best_time = verifyInfo.getBestSignatureTime();
        const Doc::Verify::AttrTimeStamp& content_ts = verifyInfo.getContentTS();
        if (is_signer && (best_time > 0) && (cer_subject->getNotBefore() > best_time)) {
            report.add(Finding(Indication::FAILED, SUB_NOT_YET_VALID, string(), cer_subject));
        }
        else if (is_signer && content_ts.isUsable() && (content_ts.msGenTime > cer_subject->getNotAfter())) {
            report.add(Finding(Indication::FAILED, SUB_EXPIRED, string(), cer_subject));
        }
        else {
            report.add(Finding(Indication::INDETERMINATE, SUB_OUT_OF_BOUNDS_NO_POE, string(), cer_subject));
        }
    }
}

//  The hash algorithms by the names of the cryptographic constraints
const struct { HashAlg hashAlgo; const char* name; } CRYPTO_HASHES[] = {
    { HASH_ALG_SHA1,            "SHA1" },
    { HASH_ALG_SHA224,          "SHA224" },
    { HASH_ALG_SHA256,          "SHA256" },
    { HASH_ALG_SHA384,          "SHA384" },
    { HASH_ALG_SHA512,          "SHA512" },
    { HASH_ALG_SHA512_224,      "SHA512-224" },
    { HASH_ALG_SHA512_256,      "SHA512-256" },
    { HASH_ALG_SHA3_224,        "SHA3-224" },
    { HASH_ALG_SHA3_256,        "SHA3-256" },
    { HASH_ALG_SHA3_384,        "SHA3-384" },
    { HASH_ALG_SHA3_512,        "SHA3-512" },
    { HASH_ALG_GOST34311,       "GOST34311" },
    { HASH_ALG_DSTU7564_256,    "DSTU7564-256" },
    { HASH_ALG_DSTU7564_384,    "DSTU7564-384" },
    { HASH_ALG_DSTU7564_512,    "DSTU7564-512" }
};

//  Empty - it has no name
string crypto_hash_name (const HashAlg hashAlgo)
{
    for (const auto& it : CRYPTO_HASHES) {
        if (it.hashAlgo == hashAlgo) return it.name;
    }
    return string();
}

//  The URI of a hash algorithm (ETSI TS 119 312, 10.3)
string crypto_hash_uri (const string& name)
{
    for (const auto& it : CRYPTO_HASHES) {
        if (name == it.name) {
            const char* uri = XmlDsig::digestMethodUri(it.hashAlgo);
            return uri ? string(uri) : string("urn:oid:") + hash_to_oid(it.hashAlgo);
        }
    }
    return string();
}

//  The names of ETSI TS 119 102-2 (XML Schema TS119102-2-v141.xsd) are used, with the first letter in lower case

int digest_alg_and_value_to_json (
        JSON_Object* joOwner,
        const string& digestAlgo,
        const ByteArray* baDigest
)
{
    int ret = RET_OK;
    DO_JSON(json_object_set_value(joOwner, "digestAlgAndValue", json_value_init_object()));
    {
        JSON_Object* jo_digest = json_object_get_object(joOwner, "digestAlgAndValue");
        //  id-shake256-len (Ed448: RFC 8419, 3.1) is named as id-shake256, as in the other answers
        DO_JSON(json_object_set_string(jo_digest, "digestMethod", oid_is_equal(OID_SHA3_SHAKE256_LEN, digestAlgo.c_str()) ? OID_SHA3_SHAKE256 : digestAlgo.c_str()));
        if (baDigest) {
            DO(json_object_set_base64(jo_digest, "digestValue", baDigest));
        }
    }

cleanup:
    return ret;
}

//  ValidationStatusType: mainIndication, subIndications, associatedValidationReportData
int validation_status_to_json (
        JSON_Object* joStatus,
        const Indication indication,
        const bool ofSignature,
        const vector<Finding>& findings,
        const vector<const CertValidator::CertChainItem*>* certificateChain = nullptr
)
{
    int ret = RET_OK;
    JSON_Array* ja_data = nullptr;

    DO_JSON(json_object_set_string(joStatus, "mainIndication", indication_to_str(indication, ofSignature)));

    if (!findings.empty()) {
        //  subIndications - every distinct one: of the strongest indication first, then in the order the validation
        //  process meets them (EN 319 102-1, 5.3.4: a chain is built before the validity and the revocation are
        //  checked)
        static const char* const ORDER[] = {
            SUB_FORMAT_FAILURE, SUB_NO_SIGNING_CERTIFICATE_FOUND, SUB_NO_CERTIFICATE_CHAIN_FOUND,
            SUB_NO_CERTIFICATE_CHAIN_FOUND_NO_POE, SUB_CERTIFICATE_CHAIN_GENERAL_FAILURE, SUB_CHAIN_CONSTRAINTS_FAILURE, SUB_REVOKED, SUB_REVOKED_NO_POE,
            SUB_REVOKED_CA_NO_POE, SUB_NOT_YET_VALID, SUB_EXPIRED, SUB_OUT_OF_BOUNDS_NO_POE, SUB_REVOCATION_OUT_OF_BOUNDS_NO_POE, SUB_TRY_LATER,
            SUB_TIMESTAMP_ORDER_FAILURE, SUB_SIG_CONSTRAINTS_FAILURE, SUB_CRYPTO_CONSTRAINTS_FAILURE,
            SUB_CRYPTO_CONSTRAINTS_FAILURE_NO_POE, SUB_HASH_FAILURE, SUB_SIGNED_DATA_NOT_FOUND, SUB_SIG_CRYPTO_FAILURE, SUB_CUSTOM
        };
        vector<string> subs;
        for (int pass = 0; pass < 2; pass++) {
            for (const auto& it_order : ORDER) {
                for (const auto& it : findings) {
                    if ((it.indication == Indication::FAILED) != (pass == 0)) continue;
                    if (it.subIndication != it_order) continue;
                    if (std::find(subs.begin(), subs.end(), it.subIndication) == subs.end()) subs.push_back(it.subIndication);
                }
            }
        }
        DO_JSON(json_object_set_value(joStatus, "subIndications", json_value_init_array()));
        JSON_Array* ja_subs = json_object_get_array(joStatus, "subIndications");
        for (const auto& it : subs) {
            DO_JSON(json_array_append_string(ja_subs, it.c_str()));
        }
    }

    if (findings.empty() && (!certificateChain || certificateChain->empty())) return RET_OK;
    DO_JSON(json_object_set_value(joStatus, "associatedValidationReportData", json_value_init_array()));
    ja_data = json_object_get_array(joStatus, "associatedValidationReportData");

    //  certificateChain (4.3.12.4): the signing certificate first, the trust anchor last
    if (certificateChain && !certificateChain->empty()) {
        DO_JSON(json_array_append_value(ja_data, json_value_init_object()));
        JSON_Object* jo_data = json_array_get_object(ja_data, json_array_get_count(ja_data) - 1);
        const CertValidator::CertChainItem* last = certificateChain->back();
        const bool has_anchor = (last->getCertEntity() == CertValidator::CertEntity::ROOT) && last->isTrusted();
        if (has_anchor) {
            DO(json_object_set_base64(jo_data, "trustAnchor", last->getSubjectCertId()));
        }
        DO_JSON(json_object_set_value(jo_data, "certificateChain", json_value_init_object()));
        JSON_Object* jo_chain = json_object_get_object(jo_data, "certificateChain");
        DO(json_object_set_base64(jo_chain, "signingCertificate", certificateChain->front()->getSubjectCertId()));
        DO_JSON(json_object_set_value(jo_chain, "intermediateCertificates", json_value_init_array()));
        JSON_Array* ja_intermediate = json_object_get_array(jo_chain, "intermediateCertificates");
        for (size_t i = 1; i < certificateChain->size(); i++) {
            if (has_anchor && (i + 1 == certificateChain->size())) break;
            DO(json_array_append_base64(ja_intermediate, (*certificateChain)[i]->getSubjectCertId()));
        }
        if (has_anchor && (certificateChain->size() > 1)) {
            DO(json_object_set_base64(jo_chain, "trustAnchor", last->getSubjectCertId()));
        }
    }

    //  One element per reason: the object it is about, the data of the sub-indication (table 6)
    for (const auto& it : findings) {
        DO_JSON(json_array_append_value(ja_data, json_value_init_object()));
        JSON_Object* jo_data = json_array_get_object(ja_data, json_array_get_count(ja_data) - 1);
        if (it.cerItem) {
            DO(json_object_set_base64(jo_data, "relatedValidationObject", it.cerItem->getCertId()));
        }
        if (it.cerItem && (it.msRevocationTime > 0)) {
            DO_JSON(json_object_set_value(jo_data, "revocationStatusInformation", json_value_init_object()));
            JSON_Object* jo_revocation = json_object_get_object(jo_data, "revocationStatusInformation");
            DO(json_object_set_base64(jo_revocation, "validationObjectId", it.cerItem->getCertId()));
            DO_JSON(json_object_set_string(jo_revocation, "revocationTime", TimeUtil::mtimeToFtime(it.msRevocationTime).c_str()));
            if (!it.revocationReason.empty()) {
                DO_JSON(json_object_set_string(jo_revocation, "revocationReason", it.revocationReason.c_str()));
            }
        }
        //  4.3.12.7: the algorithm that is not reliable; without validationObjectId - of the signature itself
        if (!it.algorithm.empty()) {
            DO_JSON(json_object_set_value(jo_data, "cryptoInformation", json_value_init_object()));
            JSON_Object* jo_crypto = json_object_get_object(jo_data, "cryptoInformation");
            if (it.cerItem) {
                DO(json_object_set_base64(jo_crypto, "validationObjectId", it.cerItem->getCertId()));
            }
            DO_JSON(json_object_set_string(jo_crypto, "algorithm", it.algorithmUri.c_str()));
            if (it.keySize > 0) {
                DO_JSON(ParsonHelper::jsonObjectSetUint32(jo_crypto, "keySize", it.keySize));
            }
            DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_crypto, "secureAlgorithm", false));
            DO_JSON(json_object_set_string(jo_crypto, "notAfter", (it.reliableUntil + " 00:00:00").c_str()));
        }
        DO_JSON(json_object_set_value(jo_data, "additionalValidationReportData", json_value_init_object()));
        JSON_Object* jo_additional = json_object_get_object(jo_data, "additionalValidationReportData");
        DO_JSON(json_object_set_value(jo_additional, "reportData", json_value_init_array()));
        JSON_Array* ja_reportdata = json_object_get_array(jo_additional, "reportData");
        const auto add_typed = [&](const char* type, const string& value) -> int {
            if (json_array_append_value(ja_reportdata, json_value_init_object()) != JSONSuccess) return RET_UAPKI_JSON_FAILURE;
            JSON_Object* jo_typed = json_array_get_object(ja_reportdata, json_array_get_count(ja_reportdata) - 1);
            if (json_object_set_string(jo_typed, "type", type) != JSONSuccess) return RET_UAPKI_JSON_FAILURE;
            return (json_object_set_string(jo_typed, "value", value.c_str()) == JSONSuccess) ? RET_OK : RET_UAPKI_JSON_FAILURE;
        };
        DO(add_typed("mainIndication", indication_to_str(it.indication, false)));
        DO(add_typed("subIndication", it.subIndication));
        if (!it.info.empty()) {
            DO(add_typed("info", it.info));
        }
        if (!it.algorithm.empty()) {
            DO(add_typed("algorithm", it.algorithm));
        }
        if (!it.reliableUntil.empty()) {
            DO(add_typed("reliableUntil", it.reliableUntil));
        }
        if (!it.tryAfter.empty()) {
            DO(add_typed("tryAfter", it.tryAfter));
        }
    }

cleanup:
    return ret;
}

string crypto_hash_name (const string& oid)
{
    return crypto_hash_name(hash_from_oid(oid.c_str()));
}

//  The hash algorithm of the signature of a certificate
string cert_hash_name (const Cert::CerItem* cerItem)
{
    UapkiNS::AlgorithmIdentifier sign_algo;
    if (Util::algorithmIdentifierFromAsn1(cerItem->getCert()->signatureAlgorithm, sign_algo) != RET_OK) return string();
    return crypto_hash_name(UapkiNS::Verify::signatureHashAlgo(sign_algo.algorithm.c_str(), sign_algo.baParameters));
}

//  The key of a certificate: the family of the cryptographic constraints ("RSA", "EC"; empty - no constraints of
//  the library, as DSTU 4145) and its size in bits (0 - not known: a curve that is not a named one of the table)
void crypto_key_info (const Cert::CerItem* cerItem, string& family, uint32_t& bits)
{
    family.clear();
    bits = 0;
    const SubjectPublicKeyInfo_t& spki = cerItem->getCert()->tbsCertificate.subjectPublicKeyInfo;
    const string& key_algo = cerItem->getKeyAlgo();
    if (key_algo.compare(0, 19, "1.2.840.113549.1.1.") == 0) {
        //  RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }: the size of the modulus
        family = "RSA";
        const uint8_t* buf = spki.subjectPublicKey.buf;
        const size_t len = (size_t)spki.subjectPublicKey.size;
        size_t pos = 0;
        const auto read_len = [&](size_t& value) -> bool {
            if (pos >= len) return false;
            if (buf[pos] < 0x80) { value = buf[pos++]; return true; }
            const size_t cnt = buf[pos++] & 0x7F;
            if ((cnt == 0) || (cnt > 4) || (cnt > len - pos)) return false;
            value = 0;
            for (size_t i = 0; i < cnt; i++) value = (value << 8) | buf[pos++];
            return true;
        };
        size_t len_seq = 0, len_int = 0;
        if (!buf || (len < 4) || (buf[pos++] != 0x30) || !read_len(len_seq)) return;
        if ((pos >= len) || (buf[pos++] != 0x02) || !read_len(len_int) || (len_int > len - pos)) return;
        while ((len_int > 0) && (buf[pos] == 0)) { pos++; len_int--; }
        if (len_int == 0) return;
        bits = (uint32_t)(len_int * 8);
        for (uint8_t mask = 0x80; mask && !(buf[pos] & mask); mask >>= 1) bits--;
    }
    else if (key_algo == "1.2.840.10045.2.1") {
        //  The named curves
        family = "EC";
        static const struct { const char* oid; uint32_t bits; } CURVES[] = {
            { "1.3.132.0.8", 160 }, { "1.3.132.0.9", 160 }, { "1.3.132.0.30", 160 }, { "1.3.132.0.1", 163 },
            { "1.3.132.0.2", 163 }, { "1.3.132.0.15", 163 }, { "1.2.840.10045.3.1.1", 192 }, { "1.3.132.0.31", 192 },
            { "1.3.132.0.24", 193 }, { "1.3.132.0.25", 193 }, { "1.3.132.0.32", 224 }, { "1.3.132.0.33", 224 },
            { "1.3.132.0.26", 233 }, { "1.3.132.0.27", 233 }, { "1.3.132.0.3", 239 },
            { "1.3.36.3.3.2.8.1.1.1", 160 }, { "1.3.36.3.3.2.8.1.1.3", 192 }, { "1.3.36.3.3.2.8.1.1.5", 224 },
            { "1.2.840.10045.3.1.7", 256 }, { "1.3.132.0.10", 256 }, { "1.3.132.0.34", 384 }, { "1.3.132.0.35", 521 },
            { "1.3.36.3.3.2.8.1.1.7", 256 }, { "1.3.36.3.3.2.8.1.1.11", 384 }, { "1.3.36.3.3.2.8.1.1.13", 512 }
        };
        if (!spki.algorithm.parameters || (spki.algorithm.parameters->size < 3) || (spki.algorithm.parameters->buf[0] != 0x06)) return;
        const uint8_t* buf = spki.algorithm.parameters->buf;
        const size_t len = (size_t)buf[1];
        if ((len >= 0x80) || ((size_t)spki.algorithm.parameters->size < len + 2)) return;
        string s_oid = to_string(buf[2] / 40) + "." + to_string(buf[2] % 40);
        uint64_t arc = 0;
        for (size_t i = 3; i < len + 2; i++) {
            arc = (arc << 7) | (buf[i] & 0x7F);
            if (!(buf[i] & 0x80)) { s_oid += "." + to_string(arc); arc = 0; }
        }
        for (const auto& it : CURVES) {
            if (s_oid == it.oid) bits = it.bits;
        }
    }
}

//  The algorithm of the key of a certificate the constraints say nothing about, empty - another one: ETSI TS 119 312 V2.2.1 has no SM2
//  (table 2) and no sets of SLH-DSA of 128 bits (table 3.2). DSTU 4145 and DSTU 9212 are national algorithms, EdDSA and ML-DSA
//  are in table 2
string unlisted_key_algo (const Cert::CerItem& cerItem)
{
    switch (slhdsa_params_from_oid(cerItem.getKeyAlgo().c_str())) {
    case SLHDSA_SHA2_128S:  return "SLH-DSA-SHA2-128s";
    case SLHDSA_SHA2_128F:  return "SLH-DSA-SHA2-128f";
    case SLHDSA_SHAKE_128S: return "SLH-DSA-SHAKE-128s";
    case SLHDSA_SHAKE_128F: return "SLH-DSA-SHAKE-128f";
    default:                break;
    }
    UapkiNS::AlgorithmIdentifier aid_key;
    string s_curve;
    const bool is_sm2 = (Util::algorithmIdentifierFromAsn1(cerItem.getCert()->tbsCertificate.subjectPublicKeyInfo.algorithm, aid_key) == RET_OK) &&
        aid_key.baParameters && (Util::decodeOid(aid_key.baParameters, s_curve) == RET_OK) && oid_is_equal(OID_SM2DSA_P256, s_curve.c_str());
    return is_sm2 ? "SM2" : string();
}

//  The freshness (5.2.5): the revocation data of every certificate is fresh for the time the signature (the time-stamp)
//  is known to have existed at (for the certificate of an OCSP responder a CRL in force at that time is enough); else
//  the validation is to be repeated when newer data is issued
void add_freshness_findings (
        const vector<CertValidator::CertChainItem*>& chainItems,
        const uint64_t msTime,
        const CertValidator::Freshness& freshness,
        vector<Finding>& findings
)
{
    for (const auto& it : chainItems) {
        if (it->isExpired() || (it->getCertEntity() == CertValidator::CertEntity::ROOT) || (it->getCertStatus() != UapkiNS::CertStatus::GOOD)) continue;
        uint64_t ms_issued = 0, ms_next = 0;
        if ((it->getValidationType() == Cert::ValidationType::CRL) && it->getResultValidationByCrl().crlItem) {
            ms_issued = it->getResultValidationByCrl().crlItem->getThisUpdate();
            ms_next = it->getResultValidationByCrl().crlItem->getNextUpdate();
        }
        else if (it->getValidationType() == Cert::ValidationType::OCSP) {
            ms_issued = it->getResultValidationByOcsp().singleResponseInfo.msThisUpdate;
            ms_next = it->getResultValidationByOcsp().singleResponseInfo.msNextUpdate;
        }
        if ((ms_issued == 0) || (msTime == 0) || it->isStatusDataFresh(msTime, freshness)) continue;
        Finding finding(Indication::INDETERMINATE, SUB_TRY_LATER, "REVOCATION_DATA_NOT_FRESH", it->getSubject());
        if (ms_next > 0) {
            finding.tryAfter = TimeUtil::mtimeToFtime(ms_next);
        }
        findings.push_back(finding);
    }
}

//  The cryptographic constraints (ETSI EN 319 102-1, 5.2.8.4.1; 5.5.4, steps 8 and 10): an algorithm or a key size
//  must be reliable at the time the object is known to have existed. An algorithm withdrawn by a regulator: only a
//  certificate issued after the date does not meet the constraint; a signature or a time-stamp made after it is
//  reported in reportWithdrawn (a warning)
//  The time data of the signature - a certificate, a CRL, an OCSP response - is known to have existed at: of the earliest archive
//  time-stamp that is used and covers it, else msBase
uint64_t archived_at (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const ByteArray* baData,
        const uint64_t msBase
)
{
    uint64_t rv_time = msBase;
    if (!baData || !verifyInfo.hasData(baData)) return rv_time;
    for (const auto& it : verifyInfo.getArchiveTSs()) {
        if (
            it->isUsable() && (it->statusCertificate == DataVerifyStatus::VALID) && (it->msGenTime < rv_time) &&
            verifyInfo.archiveTimeStampCovers(*it, baData)
        ) {
            rv_time = it->msGenTime;
        }
    }
    return rv_time;
}

//  The proof of existence of a certificate or of revocation data: of the signature - given by the caller with the signature (msBase)
//  or by an archive time-stamp that covers it; else the validation time
uint64_t poe_of_object (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const ByteArray* baData,
        const uint64_t msNow,
        const uint64_t msBase
)
{
    return (baData && verifyInfo.hasData(baData)) ? archived_at(verifyInfo, baData, msBase) : msNow;
}

//  The revocation data the status of a certificate is taken from; nullptr - none
const ByteArray* revocation_data_of (
        const CertValidator::CertChainItem& chainItem
)
{
    if (chainItem.getValidationType() == Cert::ValidationType::OCSP) return chainItem.getResultValidationByOcsp().basicOcspResponse.get();
    const Crl::CrlItem* crl_item = (chainItem.getValidationType() == Cert::ValidationType::CRL) ? chainItem.getResultValidationByCrl().crlItem : nullptr;
    return crl_item ? crl_item->getEncoded() : nullptr;
}

//  The hash algorithm of its signature
string revocation_data_hash (
        const CertValidator::CertChainItem& chainItem
)
{
    if (chainItem.getValidationType() == Cert::ValidationType::OCSP) return crypto_hash_name(chainItem.getResultValidationByOcsp().signHashAlgo);
    const Crl::CrlItem* crl_item = (chainItem.getValidationType() == Cert::ValidationType::CRL) ? chainItem.getResultValidationByCrl().crlItem : nullptr;
    return crl_item ? crypto_hash_name(crl_item->getSignHashAlgo()) : string();
}

class CryptoConstraints {
    typedef Doc::Verify::CryptoRule CryptoRule;

    const Doc::Verify::ValidationPolicy&
                m_Policy;
    ConstraintReport&
                m_Report;
    ConstraintReport&
                m_ReportWithdrawn;
    const Doc::Verify::VerifiedSignerInfo&
                m_VerifyInfo;

    static void addFinding (ConstraintReport& to, const Indication indication, const char* sub, const char* info,
            const string& algorithm, const uint32_t keySize, const CryptoRule& rule, const Cert::CerItem* cerItem)
    {
        Finding finding(indication, sub, info, cerItem);
        finding.algorithm = algorithm;
        if (keySize > 0) {
            finding.algorithm += "-" + to_string(keySize);
            finding.algorithmUri = "urn:oid:" + cerItem->getKeyAlgo();
            finding.keySize = keySize;
        }
        else {
            finding.algorithmUri = crypto_hash_uri(algorithm);
        }
        finding.reliableUntil = TimeUtil::mtimeToFtime(rule.msEnd).substr(0, 10);
        for (const auto& it : to.findings) {
            if ((it.info == finding.info) && (it.algorithm == finding.algorithm) && (it.cerItem == cerItem)) return;
        }
        to.add(finding);
    }
    //  An object made by its author at a time: a signature, a time-stamp. msMade - when (a withdrawn algorithm),
    //  msKnown - the time it is known to have existed at (the other ones); msAfter - a proof it was made later
    void checkMade (const string& algorithm, const uint64_t msMade, const uint64_t msKnown, const uint64_t msAfter,
            const char* info, const Cert::CerItem* cerItem)
    {
        const CryptoRule* rule = m_Policy.findCryptoRule(algorithm, 0, false);
        if (!rule) return;
        if (rule->withdrawn) {
            if (msMade >= rule->msEnd) {
                addFinding(m_ReportWithdrawn, Indication::INDETERMINATE, SUB_CRYPTO_CONSTRAINTS_FAILURE_NO_POE, "ALGORITHM_WITHDRAWN", algorithm, 0, *rule, cerItem);
            }
        }
        else if ((msAfter > 0) && (msAfter >= rule->msEnd)) {
            addFinding(m_Report, Indication::INDETERMINATE, SUB_CRYPTO_CONSTRAINTS_FAILURE, info, algorithm, 0, *rule, cerItem);
        }
        else if (msKnown >= rule->msEnd) {
            addFinding(m_Report, Indication::INDETERMINATE, SUB_CRYPTO_CONSTRAINTS_FAILURE_NO_POE, info, algorithm, 0, *rule, cerItem);
        }
    }
    void checkCert (const string& algorithm, const uint32_t bits, const bool isKey, const uint64_t msKnown, const Cert::CerItem* cerItem)
    {
        const CryptoRule* rule = m_Policy.findCryptoRule(algorithm, bits, isKey);
        if (!rule) return;
        if (rule->withdrawn) {
            if (cerItem->getNotBefore() >= rule->msEnd) {
                addFinding(m_Report, Indication::INDETERMINATE, SUB_CRYPTO_CONSTRAINTS_FAILURE_NO_POE, "CERTIFICATE_ISSUED_WITH_WITHDRAWN_ALGORITHM", algorithm, bits, *rule, cerItem);
            }
        }
        else if (msKnown >= rule->msEnd) {
            addFinding(m_Report, Indication::INDETERMINATE, SUB_CRYPTO_CONSTRAINTS_FAILURE_NO_POE, "CERTIFICATE_ALGORITHM_NOT_RELIABLE", algorithm, bits, *rule, cerItem);
        }
    }

public:
    CryptoConstraints (const Doc::Verify::VerifiedSignerInfo& verifyInfo, const Doc::Verify::ValidationPolicy& policy, ConstraintReport& report, ConstraintReport& reportWithdrawn)
        : m_Policy(policy)
        , m_Report(report)
        , m_ReportWithdrawn(reportWithdrawn)
        , m_VerifyInfo(verifyInfo)
    {}

    void checkSignerInfo (const Pkcs7::SignedDataParser::SignerInfo& signerInfo, const uint64_t msMade, const uint64_t msKnown,
            const uint64_t msAfter, const char* info)
    {
        const string s_digest = crypto_hash_name(signerInfo.getDigestAlgorithm().algorithm);
        const UapkiNS::AlgorithmIdentifier& sign_algo = signerInfo.getSignatureAlgorithm();
        const string s_signhash = crypto_hash_name(UapkiNS::Verify::signatureHashAlgo(sign_algo.algorithm.c_str(), sign_algo.baParameters));
        if (!s_digest.empty()) checkMade(s_digest, msMade, msKnown, msAfter, info, nullptr);
        if (!s_signhash.empty() && (s_signhash != s_digest)) checkMade(s_signhash, msMade, msKnown, msAfter, info, nullptr);
    }
    //  The digests of all the data an XML signature signs: the references with the one of the signed properties, the entries of
    //  a signed manifest
    void checkReferences (const Xades::Signature& signature, const uint64_t msMade, const uint64_t msKnown, const uint64_t msAfter, const char* info)
    {
        for (const auto* references : { &signature.references, &signature.manifestReferences }) {
            for (const auto& it : *references) {
                checkMade(crypto_hash_name(hash_to_oid(it->hashAlgo)), msMade, msKnown, msAfter, info, nullptr);
            }
        }
    }
    bool isReliable (const string& algorithm, const uint64_t msKnown) const
    {
        const CryptoRule* rule = m_Policy.findCryptoRule(algorithm, 0, false);
        return !rule || rule->withdrawn || (msKnown < rule->msEnd);
    }
    //  A certificate of a path with its revocation data. msCertKnown - the time the certificate is known to have existed at, 0 - by
    //  the archive time-stamps, as the revocation data
    void checkItem (const CertValidator::CertChainItem& chainItem, const uint64_t msCertKnown)
    {
        const Cert::CerItem* cer_subject = chainItem.getSubject();
        const uint64_t ms_now = TimeUtil::mtimeNow();
        const uint64_t ms_base = m_VerifyInfo.getKnownTime();
        const uint64_t msKnown = (msCertKnown > 0) ? msCertKnown : poe_of_object(m_VerifyInfo, cer_subject->getEncoded(), ms_now, ms_base);
        const string s_datahash = revocation_data_hash(chainItem);
        const uint64_t ms_issued = (chainItem.getValidationType() == Cert::ValidationType::OCSP) ? chainItem.getResultValidationByOcsp().msProducedAt
            : (s_datahash.empty() ? 0 : chainItem.getResultValidationByCrl().crlItem->getThisUpdate());
        if (!s_datahash.empty() && (ms_issued > 0)) {
            checkMade(s_datahash, ms_issued, poe_of_object(m_VerifyInfo, revocation_data_of(chainItem), ms_now, ms_base), 0, "REVOCATION_DATA_ALGORITHM_NOT_RELIABLE", cer_subject);
        }

        string s_family;
        uint32_t bits = 0;
        crypto_key_info(cer_subject, s_family, bits);
        if (!s_family.empty()) checkCert(s_family, bits, true, msKnown, cer_subject);
        //  The signature of a trust anchor is not relied on
        if (!chainItem.isTrusted() && !chainItem.isSelfSigned()) {
            const string s_hash = cert_hash_name(cer_subject);
            if (!s_hash.empty()) checkCert(s_hash, 0, false, msKnown, cer_subject);
        }
    }
    //  A time-stamp and the certificate of its TSA - known to have existed at the time of a later valid time-stamp, else
    //  at the validation time
    void checkTimeStamp (const Doc::Verify::AttrTimeStamp& attrTS, const uint64_t msKnown)
    {
        const string s_imprint = crypto_hash_name(attrTS.hashAlgo);
        if (!s_imprint.empty()) checkMade(s_imprint, attrTS.msGenTime, msKnown, 0, "TIME_STAMP_ALGORITHM_NOT_RELIABLE", attrTS.cerSigner);
        checkSignerInfo(attrTS.signerInfo, attrTS.msGenTime, msKnown, 0, "TIME_STAMP_ALGORITHM_NOT_RELIABLE");
        //  The hashes of the hash index of an archive time-stamp
        Pkcs7::AtsV3::IndexType index_type = Pkcs7::AtsV3::IndexType::EN_319_122;
        const ByteArray* ba_hashindex = attrTS.isV2 ? nullptr : attrTS.getAtsHashIndex(index_type);
        const string s_index = ba_hashindex ? crypto_hash_name(Pkcs7::AtsV3::hashAlgoOfIndex(index_type, ba_hashindex)) : string();
        if (!s_index.empty()) checkMade(s_index, attrTS.msGenTime, msKnown, 0, "TIME_STAMP_ALGORITHM_NOT_RELIABLE", attrTS.cerSigner);
        if (!attrTS.tsaInfo) return;
        for (const auto& it : attrTS.tsaInfo->getCertChainItems()) {
            checkItem(*it, (it->getSubject() == attrTS.cerSigner) ? msKnown : 0);
        }
    }
};

//  The time a time-stamp is known to have existed at: of a later valid one that covers it, else the validation time
uint64_t timestamp_known_at (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::AttrTimeStamp& attrTS
)
{
    const auto& content_tss = verifyInfo.getContentTSs();
    const bool is_content = std::any_of(content_tss.begin(), content_tss.end(), [&attrTS](const shared_ptr<Doc::Verify::AttrTimeStamp>& it) {
        return (it.get() == &attrTS);
    });
    //  the content time-stamp is covered by the signature
    const uint64_t ms_later = is_content ? verifyInfo.getBestSignatureTime() : verifyInfo.timeOfLaterTimeStamp(attrTS);
    return (ms_later > 0) ? ms_later : verifyInfo.getKnownTime();
}

void evaluate_crypto_constraints (
        Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::ValidationPolicy& policy,
        const vector<const CertValidator::CertChainItem*>& path,
        ConstraintReport& report,
        ConstraintReport& reportWithdrawn
)
{
    CryptoConstraints constraints(verifyInfo, policy, report, reportWithdrawn);
    const uint64_t ms_signature = (verifyInfo.getBestSignatureTime() > 0) ? verifyInfo.getBestSignatureTime() : TimeUtil::mtimeNow();

    //  The signature: a valid content time-stamp proves it was made later
    const Doc::Verify::AttrTimeStamp& content_ts = verifyInfo.getContentTS();
    const uint64_t ms_after = content_ts.isUsable() ? content_ts.msGenTime : 0;
    constraints.checkSignerInfo(verifyInfo.getSignerInfo(), ms_signature, ms_signature, ms_after, "SIGNATURE_ALGORITHM_NOT_RELIABLE");
    if (verifyInfo.getXades()) {
        constraints.checkReferences(*verifyInfo.getXades(), ms_signature, ms_signature, ms_after, "SIGNATURE_ALGORITHM_NOT_RELIABLE");
    }
    //  The digest that names a certificate is not the one of the signed data: a remark
    for (const auto& it : verifyInfo.getEssCerts()) {
        const string s_hash = crypto_hash_name(it.hashAlgorithm.algorithm);
        if (!constraints.isReliable(s_hash, ms_signature)) {
            verifyInfo.addWarning("A REFERENCE TO A CERTIFICATE HAS A HASH ALGORITHM THAT IS NOT RELIABLE: " + s_hash);
        }
    }

    //  The signing certificate - at the best signature time; the CA certificates of its path and the signers of revocation
    //  data - at the time they are proven to have existed at: of an archive time-stamp, else the validation time (5.5.4,
    //  step 10, NOTE 7)
    for (const auto& it : verifyInfo.getCertChainItems()) {
        const bool is_signer = !path.empty() && (it == path.front());
        constraints.checkItem(*it, is_signer ? ms_signature : 0);
    }
    for (const auto* stamps : { &verifyInfo.getContentTSs(), &verifyInfo.getSignatureTSs(), &verifyInfo.getArchiveTSs() }) {
        for (const auto& it : *stamps) {
            if (it->isUsable()) constraints.checkTimeStamp(*it, timestamp_known_at(verifyInfo, *it));
        }
    }
}

//  The past validation (ETSI EN 319 102-1, 5.6.2): the proofs of existence the time-stamps give and the time each
//  certification path can be validated at (the control time, 5.6.2.2). A proof of existence: every object - at the
//  validation time; the signature value - at the time of a time-stamp over it; a time-stamp and the certificates
//  and revocation data embedded in the signature - at the time of a later archive time-stamp that covers them. A
//  time-stamp gives proofs when it is valid and its own past validation passes, the newest first (5.6.3.4, step 5)
struct PastValidation {
    struct Item {
        string      id;             //  of a time-stamp; empty - the signature
        bool        valid;          //  a time-stamp: the token is cryptographically valid
        bool        passed;
        string      reason;         //  why not passed
        string      slide;          //  why the control time is not the validation time
        bool        onHold;         //  the control time is the time the certificate is on hold since (certificateHold)
        uint64_t    msControlTime;  //  the path can be validated at
        uint64_t    msPoe;          //  the proof of existence of the object
        string      poeObject;      //  the time-stamp that gives it; empty - the validation time

        Item (void) : valid(true), passed(false), onHold(false), msControlTime(0), msPoe(0) {}
    };
    uint64_t    msNow;
    Item        signature;
    vector<Item>
                timeStamps;         //  in the order of the signature

    PastValidation (void) : msNow(0) {}
};

//  The certificates from a certificate of the chain up to its root, in this order
vector<const CertValidator::CertChainItem*> path_of (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Cert::CerItem* cerItem
)
{
    vector<const CertValidator::CertChainItem*> rv_path;
    const Cert::CerItem* cer_next = cerItem;
    while (cer_next && (rv_path.size() < 64)) {
        const CertValidator::CertChainItem* item = nullptr;
        for (const auto& it : verifyInfo.getCertChainItems()) {
            if (it->getSubject() == cer_next) {
                item = it;
                break;
            }
        }
        if (!item) break;
        rv_path.push_back(item);
        const Cert::CerItem* cer_issuer = item->getIssuer();
        if (!cer_issuer || (cer_issuer == item->getSubject())) break;
        cer_next = cer_issuer;
    }
    return rv_path;
}

vector<const Cert::CerItem*> certs_of (
        const vector<const CertValidator::CertChainItem*>& path
)
{
    vector<const Cert::CerItem*> rv_certs;
    for (const auto& it : path) {
        rv_certs.push_back(it->getSubject());
    }
    return rv_certs;
}

//  Why the signer of revocation data does not make it usable for the past validation; nullptr - it does. The certificate of a trust
//  anchor is trusted by itself: only its name and key are used (RFC 5280, 6.1.1), or another certificate of its key
const char* signer_of_data_failure (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::RevocationInstance& instance,
        const Cert::CerItem& cerAnchor,
        const uint64_t msNow,
        const uint64_t msBase
)
{
    const Cert::CerItem* cer_signer = instance.cerSigner;
    if (!cer_signer) return nullptr;

    const uint64_t ms_issued = instance.msIssued;
    vector<Cert::CerItem*> cer_valid;
    verifyInfo.getCerStore()->getCertsIf([cer_signer, ms_issued](const Cert::CerItem& it) {
        return (ba_cmp(it.getSpki(), cer_signer->getSpki()) == 0) && ((it.checkValidity(ms_issued) == RET_OK) || it.isTrustedAt(ms_issued));
    }, cer_valid);
    //  Another certificate of the key counts if it has a path to a trust anchor: anybody can issue one with the key of a CA
    const bool is_valid = std::any_of(cer_valid.begin(), cer_valid.end(), [&verifyInfo, cer_signer](const Cert::CerItem* it) {
        return (it == cer_signer) || CertValidator::hasTrustAnchor(*verifyInfo.getCerStore(), it);
    });
    if (!is_valid) return "REVOCATION_DATA_OUT_OF_ISSUER_VALIDITY";

    const bool is_anchor = (ba_cmp(cer_signer->getSpki(), cerAnchor.getSpki()) == 0);
    return (!is_anchor && (poe_of_object(verifyInfo, cer_signer->getEncoded(), msNow, msBase) > cer_signer->getNotAfter()))
        ? "NO_POE_OF_REVOCATION_DATA_SIGNER" : nullptr;
}

//  The validation time sliding process (5.6.2.2), the shell or the chain model by the policy. pathInfo - of the path: of the signature
//  or of the TSA of its time-stamp. msBase - the time all the objects of the signature are known to have existed at.
//  msFreshTime - the time the object is known to have existed at: the revocation data of every certificate of the path
//  meets the freshness of the policy for it (5.2.5). msSignature - the best signature time, 0 - the path is of a time-stamp
bool control_time_of_path (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::VerifiedSignerInfo& pathInfo,
        const Doc::Verify::ValidationPolicy& policy,
        const vector<const CertValidator::CertChainItem*>& path,
        const uint64_t msNow,
        const uint64_t msBase,
        const uint64_t msFreshTime,
        const uint64_t msSignature,
        uint64_t& msControlTime,
        string& reason,
        string& slide,
        bool& onHold,
        uint64_t& msTrustStart
)
{
    msControlTime = msNow;
    msTrustStart = 0;
    reason.clear();
    slide.clear();
    onHold = false;
    if (path.empty()) {
        reason = "NO_CERTIFICATE_CHAIN_FOUND";
        return false;
    }

    //  The trust anchor: the first certificate of the path that is trusted now, else the first one that was
    const auto find_anchor = [&path](const std::function<bool(const Cert::CerItem&)>& isAnchor) {
        return (size_t)(std::find_if(path.begin(), path.end(), [&isAnchor](const CertValidator::CertChainItem* it) { return isAnchor(*it->getSubject()); }) - path.begin());
    };
    size_t idx_anchor = find_anchor([msNow](const Cert::CerItem& it) { return it.isTrustedAt(msNow); });
    if (idx_anchor == path.size()) {
        idx_anchor = find_anchor([](const Cert::CerItem& it) { return it.wasTrusted(); });
    }
    if (idx_anchor == path.size()) {
        reason = "NO_CERTIFICATE_CHAIN_FOUND";
        return false;
    }
    const Cert::CerItem* cer_anchor = path[idx_anchor]->getSubject();
    {
        uint64_t ms_start = 0, ms_sunset = 0;
        if (!cer_anchor->isTrustedInit() && cer_anchor->trustPeriod(ms_start, ms_sunset)) {
            msTrustStart = ms_start;
            if ((ms_sunset > 0) && (ms_sunset < msNow)) {
                msControlTime = ms_sunset;
                slide = "TRUST_ANCHOR_SUNSET";
            }
        }
    }

    //  From the certificate issued by the trust anchor down to the target one
    for (size_t i = idx_anchor; i-- > 0; ) {
        const CertValidator::CertChainItem& item = *path[i];
        const Cert::CerItem* cer_subject = item.getSubject();
        const uint64_t ms_poecert = poe_of_object(verifyInfo, cer_subject->getEncoded(), msNow, msBase);
        if (ms_poecert > msControlTime) {
            reason = "NO_POE_OF_CERTIFICATE";
            return false;
        }
        const Doc::Verify::RevocationInstance* selected = nullptr;      //  of instances
        vector<Doc::Verify::RevocationInstance> instances;
        if (item.getValidationType() != Cert::ValidationType::NONE) {
            //  5.6.2.2.4, step 2 a), b), c): of the revocation data issued before the control time with a proof of existence at it -
            //  the latest that tells of a revocation, else the latest
            instances = pathInfo.getRevocationInstances(item);
            const auto is_known = [&](const Doc::Verify::RevocationInstance& instance) {
                return (instance.msIssued <= msControlTime) && (poe_of_object(verifyInfo, instance.baData, msNow, msBase) <= msControlTime);
            };
            //  5.2.6.4, step 4; 5.6.2.4.4, step 1: the revocation data of the target certificate is issued within the validity of the
            //  certificate of its signer, which is proven to have existed before it expired. The other data is removed
            if (i == 0) {
                string s_unusable;
                instances.erase(std::remove_if(instances.begin(), instances.end(), [&](const Doc::Verify::RevocationInstance& it) {
                    const char* s_reason = signer_of_data_failure(verifyInfo, it, *cer_anchor, msNow, msBase);
                    if (s_reason) s_unusable = s_reason;
                    return (s_reason != nullptr);
                }), instances.end());
                if (instances.empty() && !s_unusable.empty()) {
                    reason = s_unusable;
                    return false;
                }
            }
            //  Of the data that tells of no revocation - the one with reliable algorithms, when there is any
            const auto is_reliable = [&](const Doc::Verify::RevocationInstance& instance) {
                const auto rule = (policy.cryptoLevel != Doc::Verify::CryptoLevel::OFF) ? policy.findCryptoRule(crypto_hash_name(instance.signHashAlgo), 0, false) : nullptr;
                return !rule || rule->withdrawn || (rule->msEnd >= msControlTime);
            };
            for (const auto& it : instances) {
                //  A hold that later data does not tell of is over
                const bool is_lifted = it.isRevoked && (it.reason == CrlReason::CERTIFICATE_HOLD) && std::any_of(instances.begin(), instances.end(),
                    [&](const Doc::Verify::RevocationInstance& later) { return !later.isRevoked && (later.msIssued > it.msIssued) && is_known(later); }
                );
                if (!is_known(it) || is_lifted) continue;
                const bool is_better = !selected || ((it.isRevoked != selected->isRevoked) ? it.isRevoked
                    : ((!it.isRevoked && (is_reliable(it) != is_reliable(*selected))) ? is_reliable(it) : (it.msIssued > selected->msIssued)));
                if (is_better) {
                    selected = &it;
                }
            }
            if (!selected) {
                reason = instances.empty() ? "NO_REVOCATION_DATA" : "NO_POE_OF_REVOCATION_DATA";
                return false;
            }
            //  The chain model: the revocation of a CA certificate counts if the reason is a compromise or not given
            const CrlReason reason_revoked = selected->reason;
            const bool reason_counts = (reason_revoked == CrlReason::UNDEFINED) || (reason_revoked == CrlReason::UNSPECIFIED)
                || (reason_revoked == CrlReason::KEY_COMPROMISE) || (reason_revoked == CrlReason::CA_COMPROMISE)
                || (reason_revoked == CrlReason::AA_COMPROMISE);
            //  5.5.4, step 4 a): the revocation of a CA later than the best signature time does not matter, the past validation is for the
            //  signatures that have not passed there (5.6.3.4, step 3)
            const bool is_later = (i > 0) && (msSignature > 0) && (selected->msRevoked > msSignature) &&
                (path[0]->getSubject()->checkValidity(msSignature) == RET_OK);
            if (selected->isRevoked && !is_later && (selected->msRevoked < msControlTime) && (!policy.chainModel || (i == 0) || reason_counts)) {
                msControlTime = selected->msRevoked;
                slide = (i == 0) ? "CERTIFICATE_REVOKED" : "CA_CERTIFICATE_REVOKED";
                onHold = (i == 0) && (reason_revoked == CrlReason::CERTIFICATE_HOLD);
            }
            //  Data with nextUpdate the policy gives no freshness for is not judged here: the latest issued one may be out of
            //  date at that time while the status is told by data in force (add_freshness_findings)
            else if (
                !selected->isRevoked && (verifyInfo.getFreshness().isGiven || (selected->msNextUpdate == 0)) &&
                !CertValidator::isStatusDataFresh(selected->msIssued, selected->msNextUpdate, msFreshTime, verifyInfo.getFreshness())
            ) {
                reason = "REVOCATION_DATA_NOT_FRESH";
                return false;
            }
        }
        //  The cryptographic constraints: up to the time the algorithms were all reliable
        if (policy.cryptoLevel != Doc::Verify::CryptoLevel::OFF) {
            string s_family;
            uint32_t bits = 0;
            crypto_key_info(cer_subject, s_family, bits);
            const string s_hash = cert_hash_name(cer_subject);
            const string s_datahash = selected ? crypto_hash_name(selected->signHashAlgo) : string();
            for (const auto& rule : {
                policy.findCryptoRule(s_family, bits, true), policy.findCryptoRule(s_hash, 0, false), policy.findCryptoRule(s_datahash, 0, false)
            }) {
                if (rule && !rule->withdrawn && (rule->msEnd < msControlTime)) {
                    msControlTime = rule->msEnd;
                    slide = "ALGORITHM_NOT_RELIABLE";
                }
            }
        }
    }
    return true;
}

//  A time-stamp passes the past validation: proven to have existed (item.msPoe) before the time its path can be validated at
bool pass_past_validation (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::ValidationPolicy& policy,
        const Doc::Verify::AttrTimeStamp& attrTS,
        const uint64_t msNow,
        const uint64_t msBase,
        PastValidation::Item& item
)
{
    uint64_t ms_truststart = 0;
    const Doc::Verify::VerifiedSignerInfo& tsa_info = attrTS.tsaInfo ? *attrTS.tsaInfo : verifyInfo;
    if (!control_time_of_path(verifyInfo, tsa_info, policy, path_of(tsa_info, attrTS.cerSigner), msNow, msBase, attrTS.msGenTime, 0, item.msControlTime, item.reason, item.slide, item.onHold, ms_truststart)) return false;
    if (item.msPoe > item.msControlTime) {
        item.reason = "NO_POE_OF_TIME_STAMP";
    }
    //  5.6.2.4.4, step 3: the time-stamp is proven to have existed within the validity of the certificate of its TSA
    else if (item.msPoe > attrTS.cerSigner->getNotAfter()) {
        item.reason = "NO_POE_BEFORE_EXPIRATION";
    }
    else if (attrTS.msGenTime < ms_truststart) {
        item.reason = "TRUST_ANCHOR_NOT_YET_TRUSTED";
    }
    else {
        item.passed = true;
    }
    return item.passed;
}

//  Why the past validation did not pass: the sub-indication is the one of the reason the control time is not the validation time
Finding past_finding (
        const PastValidation::Item& item,
        const Cert::CerItem* cerSigner
)
{
    if (item.reason == "NOT_YET_VALID") return Finding(Indication::FAILED, SUB_NOT_YET_VALID, item.reason, cerSigner);

    const char* sub = SUB_NO_CERTIFICATE_CHAIN_FOUND;
    if (item.reason == "NO_POE_BEFORE_EXPIRATION") sub = SUB_OUT_OF_BOUNDS_NO_POE;
    else if ((item.reason == "REVOCATION_DATA_OUT_OF_ISSUER_VALIDITY") || (item.reason == "NO_POE_OF_REVOCATION_DATA_SIGNER")) sub = SUB_REVOCATION_OUT_OF_BOUNDS_NO_POE;
    else if ((item.reason == "REVOCATION_DATA_NOT_FRESH") || (item.reason == "NO_REVOCATION_DATA")) sub = SUB_TRY_LATER;
    else if (item.reason.compare(0, 6, "NO_POE") == 0) {
        //  A certificate on hold may become valid again: TRY_LATER (5.2.6.4, step 4 c); 5.5.4, step 7 b)
        sub = (item.slide == "CERTIFICATE_REVOKED") ? (item.onHold ? SUB_TRY_LATER : SUB_REVOKED_NO_POE)
            : (item.slide == "CA_CERTIFICATE_REVOKED") ? SUB_REVOKED_CA_NO_POE
            : (item.slide == "ALGORITHM_NOT_RELIABLE") ? SUB_CRYPTO_CONSTRAINTS_FAILURE_NO_POE
            : SUB_NO_CERTIFICATE_CHAIN_FOUND_NO_POE;
    }
    return Finding(Indication::INDETERMINATE, sub, item.reason, cerSigner);
}

//  What the validation policy requires from a time-stamp, besides the constraints of the path of its TSA
vector<Finding> timestamp_policy_findings (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::VerifyOptions& verifyOptions,
        const Doc::Verify::AttrTimeStamp& attrTS,
        const uint64_t msLater
)
{
    const Doc::Verify::ValidationPolicy& policy = verifyOptions.policy;
    vector<Finding> rv_findings;
    if (!attrTS.cerSigner || !attrTS.tsaInfo) return rv_findings;

    //  RFC 3161, 2.3: the TSA certificate has only the key purpose id-kp-timeStamping
    const Cert::CertExtKeyUsage& ext_keyusage = attrTS.cerSigner->getCertExtKeyUsage();
    if (!policy.tsaAdditionalKeyPurposes && (ext_keyusage.isUnknown() || ext_keyusage.isOcsp() || ext_keyusage.isCmp())) {
        rv_findings.push_back(Finding(Indication::INDETERMINATE, SUB_CHAIN_CONSTRAINTS_FAILURE, "TSA_CERTIFICATE_HAS_ADDITIONAL_KEY_PURPOSES", attrTS.cerSigner));
    }
    if (policy.cryptoLevel == Doc::Verify::CryptoLevel::FAIL) {
        const uint64_t ms_known = (msLater > 0) ? msLater : verifyInfo.getKnownTime();
        ConstraintReport report(CONSTRAINT_CRYPTO_CONSTRAINTS), report_withdrawn(CONSTRAINT_WITHDRAWN_ALGORITHMS);
        CryptoConstraints(verifyInfo, policy, report, report_withdrawn).checkTimeStamp(attrTS, ms_known);
        rv_findings.insert(rv_findings.end(), report.findings.begin(), report.findings.end());
    }
    add_freshness_findings(attrTS.tsaInfo->getCertChainItems(), attrTS.msGenTime, verifyInfo.getFreshness(), rv_findings);
    //  5.2.6.4, step 4 a), 5.2.5: a time-stamp no later one covers is validated at the time the signature is known to
    //  have existed at, the revocation data about its TSA is fresh for it (the current time: freshnessAtCurrentTime).
    //  Else the validation is to be repeated with newer data
    const uint64_t ms_validation = verifyInfo.getKnownTime();
    const CertValidator::Freshness freshness_now = CertValidator::freshnessAtCurrentTime(verifyInfo.getFreshness(), verifyInfo.getLibConfig()->getOcsp().maxFreshness);
    if (policy.tsaTrustByProofOfExistence && ((msLater == 0) || (msLater >= ms_validation))) {
        for (const auto& it : attrTS.tsaInfo->getCertChainItems()) {
            if ((it->getSubject() != attrTS.cerSigner) || !it->isStatusDetermined() || it->isRevokedFinally() || (attrTS.cerSigner->getNotAfter() < ms_validation)) continue;
            if (!it->isStatusDataFresh(ms_validation, freshness_now)) {
                rv_findings.push_back(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "REVOCATION_DATA_NOT_FRESH", attrTS.cerSigner));
            }
        }
    }
    if (policy.pastValidationByPoe) {
        //  The time-stamp gives a proof of existence when it passes the past validation itself (EN 319 102-1, 5.6.3.4 5) c), d))
        const uint64_t ms_now = TimeUtil::mtimeNow();
        const uint64_t ms_base = ((verifyOptions.msProvidedPoe > 0) && (verifyOptions.msProvidedPoe < ms_now)) ? verifyOptions.msProvidedPoe : ms_now;
        PastValidation::Item item;
        item.msPoe = (msLater > 0) ? std::min(msLater, ms_base) : ms_base;
        if (!pass_past_validation(verifyInfo, policy, attrTS, ms_now, ms_base, item)) {
            rv_findings.push_back(past_finding(item, attrTS.cerSigner));
        }
    }
    return rv_findings;
}

string timestamp_id (
        const size_t idxSigner,
        const char* kind,
        const size_t number
)
{
    return string("TS-") + to_string(idxSigner) + "-" + kind + ((number > 0) ? ("-" + to_string(number)) : string());
}

//  A time-stamp is validated as an object of its own (TS 119 102-2, 4.4.8): one that does not pass is not used
//  (EN 319 102-1, 5.5.4 3), 5.6.3.4 5) d)) and does not change the indication of the signature
Indication evaluate_timestamp (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::VerifyOptions& verifyOptions,
        const Doc::Verify::AttrTimeStamp& attrTS,
        vector<Finding>& findings
)
{
    findings.clear();
    if (attrTS.isUsable()) return Indication::PASSED;

    if (attrTS.parseFailed) {
        findings.push_back(Finding(Indication::FAILED, SUB_FORMAT_FAILURE));
    }
    else if (attrTS.noHashIndex) {
        findings.push_back(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "NO_HASH_INDEX"));
    }
    else if (attrTS.statusDigest == DigestVerifyStatus::INVALID) {
        findings.push_back(Finding(Indication::FAILED, SUB_HASH_FAILURE));
    }
    else if (attrTS.statusSignature == SignatureVerifyStatus::INVALID) {
        findings.push_back(Finding(Indication::FAILED, SUB_SIG_CRYPTO_FAILURE));
    }
    else if (!attrTS.cerSigner) {
        findings.push_back(Finding(Indication::INDETERMINATE, SUB_NO_SIGNING_CERTIFICATE_FOUND));
    }
    else if (attrTS.statusEssCert != DataVerifyStatus::VALID) {
        findings.push_back(Finding(Indication::INDETERMINATE, SUB_NO_SIGNING_CERTIFICATE_FOUND, "SIGNING_CERTIFICATE_ATTRIBUTE_MISMATCH", attrTS.cerSigner));
    }
    else if (attrTS.statusDigest != DigestVerifyStatus::VALID) {
        findings.push_back(Finding(Indication::INDETERMINATE, SUB_SIGNED_DATA_NOT_FOUND));
    }
    else if (attrTS.isCryptoValid() && attrTS.tsaInfo) {
        //  The certificate of the TSA: its path, its status, the validation policy
        ConstraintReport report(CONSTRAINT_X509_VALIDATION_DATA);
        bool signer_status_not_determined = false;
        for (const auto& it : attrTS.tsaInfo->getCertChainItems()) {
            evaluate_chain_item(*attrTS.tsaInfo, *it, verifyOptions.checkCriticalExtensions, report, signer_status_not_determined);
        }
        if (signer_status_not_determined) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "STATUS_OF_REVOCATION_DATA_SIGNER_NOT_DETERMINED"));
        }
        if (!attrTS.cerSigner->getCertExtKeyUsage().isTsp() || !attrTS.cerSigner->keyUsageAllowsSigning()) {
            const char* s_info = CertValidator::chainConstraintToStr(CertValidator::ChainConstraint::TSP_KEY_PURPOSE);
            const bool is_told = std::any_of(report.findings.begin(), report.findings.end(), [s_info](const Finding& it) { return (it.info == s_info); });
            if (!is_told) report.add(Finding(Indication::INDETERMINATE, SUB_CHAIN_CONSTRAINTS_FAILURE, s_info, attrTS.cerSigner));
        }
        findings = report.findings;
        const vector<Finding> policy_findings = timestamp_policy_findings(verifyInfo, verifyOptions, attrTS, timestamp_known_at(verifyInfo, attrTS));
        findings.insert(findings.end(), policy_findings.begin(), policy_findings.end());
    }
    if (findings.empty()) {
        findings.push_back(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "TIME_STAMP_NOT_VERIFIED"));
    }
    Indication rv_indication = Indication::PASSED;
    for (const auto& it : findings) {
        if ((uint32_t)it.indication > (uint32_t)rv_indication) rv_indication = it.indication;
    }
    return rv_indication;
}

void evaluate_past_validation (
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::ValidationPolicy& policy,
        const size_t idxSigner,
        const vector<const CertValidator::CertChainItem*>& path,
        const uint64_t msProvidedPoe,
        PastValidation& past
)
{
    using Doc::Verify::AttrTimeStamp;
    enum class Kind { CONTENT, SIGNATURE, ARCHIVE };
    struct Stamp {
        const AttrTimeStamp* ts;
        Kind        kind;
        size_t      idx;            //  of past.timeStamps
    };
    vector<Stamp> stamps;
    past.msNow = TimeUtil::mtimeNow();
    past.timeStamps.clear();
    const auto add_stamps = [&](const vector<shared_ptr<AttrTimeStamp>>& timeStamps, const Kind kind, const char* name) {
        for (size_t i = 0; i < timeStamps.size(); i++) {
            if (!timeStamps[i]->isPresent()) continue;
            stamps.push_back({ timeStamps[i].get(), kind, past.timeStamps.size() });
            PastValidation::Item item;
            item.id = timestamp_id(idxSigner, name, i);
            item.valid = timeStamps[i]->isUsable();
            past.timeStamps.push_back(item);
        }
    };
    add_stamps(verifyInfo.getContentTSs(), Kind::CONTENT, "CONTENT");
    add_stamps(verifyInfo.getSignatureTSs(), Kind::SIGNATURE, "SIGNATURE");
    add_stamps(verifyInfo.getArchiveTSs(), Kind::ARCHIVE, "ARCHIVE");
    //  From the newest: the archive time-stamps, the signature ones, the content ones
    std::stable_sort(stamps.begin(), stamps.end(), [](const Stamp& a, const Stamp& b) {
        if (a.kind != b.kind) return (a.kind > b.kind);
        return (a.ts->msGenTime > b.ts->msGenTime);
    });

    //  A proof of existence given by the caller: of the signature with all its objects
    const uint64_t ms_base = ((msProvidedPoe > 0) && (msProvidedPoe < past.msNow)) ? msProvidedPoe : past.msNow;
    uint64_t ms_poesignature = ms_base;
    string s_poesignature;
    //  The archive time-stamps that passed, with their identifiers
    vector<pair<const AttrTimeStamp*, string>> archives;

    for (const auto& it : stamps) {
        PastValidation::Item& item = past.timeStamps[it.idx];
        const AttrTimeStamp& ts = *it.ts;
        if (it.kind == Kind::CONTENT) {
            //  a signed attribute: proven with the signature value
            item.msPoe = ms_poesignature;
            item.poeObject = s_poesignature;
        }
        else {
            item.msPoe = ms_base;
            //  From the earliest one: the first that covers the time-stamp is the proof
            for (auto it_archive = archives.rbegin(); it_archive != archives.rend(); it_archive++) {
                if (
                    (it_archive->first->msGenTime < item.msPoe) && !Doc::Verify::VerifiedSignerInfo::isMadeBefore(*it_archive->first, ts) &&
                    verifyInfo.isCoveredBy(ts, *it_archive->first)
                ) {
                    item.msPoe = it_archive->first->msGenTime;
                    item.poeObject = it_archive->second;
                }
            }
        }
        if (!item.valid) {
            item.reason = "TIME_STAMP_NOT_VALID";
            continue;
        }
        if (!pass_past_validation(verifyInfo, policy, ts, past.msNow, ms_base, item)) continue;
        item.passed = true;
        if ((it.kind != Kind::CONTENT) && (ts.msGenTime <= ms_poesignature)) {
            ms_poesignature = ts.msGenTime;
            s_poesignature = item.id;
        }
        if (it.kind == Kind::ARCHIVE) {
            archives.push_back(std::make_pair(&ts, item.id));
        }
    }

    past.signature = PastValidation::Item();
    past.signature.msPoe = ms_poesignature;
    past.signature.poeObject = s_poesignature;
    uint64_t ms_truststart = 0;
    if (control_time_of_path(verifyInfo, verifyInfo, policy, path, past.msNow, ms_base, ms_poesignature, ms_poesignature, past.signature.msControlTime, past.signature.reason, past.signature.slide, past.signature.onHold, ms_truststart)) {
        const Cert::CerItem* cer_signer = path.front()->getSubject();
        if (past.signature.msPoe > past.signature.msControlTime) {
            past.signature.reason = "NO_POE_OF_SIGNATURE";
        }
        //  5.6.2.4.4, step 3: the signature is proven to have existed within the validity of the signing certificate
        else if (past.signature.msPoe < cer_signer->getNotBefore()) {
            past.signature.reason = "NOT_YET_VALID";
        }
        else if (past.signature.msPoe > cer_signer->getNotAfter()) {
            past.signature.reason = "NO_POE_BEFORE_EXPIRATION";
        }
        else if (past.signature.msPoe < ms_truststart) {
            past.signature.reason = "TRUST_ANCHOR_NOT_YET_TRUSTED";
        }
        else {
            past.signature.passed = true;
        }
    }
}

static int past_item_to_json (
        JSON_Object* joItem,
        const PastValidation& past,
        const PastValidation::Item& item
)
{
    int ret = RET_OK;
    if (!item.id.empty()) {
        DO_JSON(json_object_set_string(joItem, "id", item.id.c_str()));
    }
    DO_JSON(json_object_set_string(joItem, "status", item.passed ? "PASSED" : "NO_POE"));
    if (!item.reason.empty()) {
        DO_JSON(json_object_set_string(joItem, "reason", item.reason.c_str()));
    }
    if (!item.slide.empty()) {
        DO_JSON(json_object_set_string(joItem, "controlTimeReason", item.slide.c_str()));
    }
    if (item.msControlTime > 0) {
        DO_JSON(json_object_set_string(joItem, "controlTime", TimeUtil::mtimeToFtime(item.msControlTime).c_str()));
    }
    if (item.msPoe > 0) {
        DO_JSON(json_object_dotset_string(joItem, "poe.poeTime", TimeUtil::mtimeToFtime(item.msPoe).c_str()));
        //  given by the caller: earlier than the validation time and not by a time-stamp
        DO_JSON(json_object_dotset_string(joItem, "poe.typeOfProof", (item.poeObject.empty() && (item.msPoe < past.msNow)) ? "provided" : "validation"));
        if (!item.poeObject.empty()) {
            DO_JSON(json_object_dotset_string(joItem, "poe.poeObject", item.poeObject.c_str()));
        }
    }

cleanup:
    return ret;
}

int past_validation_to_json (
        JSON_Object* joReport,
        const PastValidation& past
)
{
    int ret = RET_OK;

    DO_JSON(json_object_dotset_value(joReport, "pastValidation.signature", json_value_init_object()));
    DO(past_item_to_json(json_object_dotget_object(joReport, "pastValidation.signature"), past, past.signature));
    if (!past.timeStamps.empty()) {
        DO_JSON(json_object_dotset_value(joReport, "pastValidation.timeStamps", json_value_init_array()));
        JSON_Array* ja_stamps = json_object_dotget_array(joReport, "pastValidation.timeStamps");
        for (const auto& it : past.timeStamps) {
            DO_JSON(json_array_append_value(ja_stamps, json_value_init_object()));
            DO(past_item_to_json(json_array_get_object(ja_stamps, json_array_get_count(ja_stamps) - 1), past, it));
        }
    }

cleanup:
    return ret;
}

//  IndividualValidationConstraintReportType
int constraint_to_json (
        JSON_Array* jaConstraints,
        const ConstraintReport& report
)
{
    int ret = RET_OK;
    DO_JSON(json_array_append_value(jaConstraints, json_value_init_object()));
    {
        JSON_Object* jo_constraint = json_array_get_object(jaConstraints, json_array_get_count(jaConstraints) - 1);
        DO_JSON(json_object_set_string(jo_constraint, "validationConstraintIdentifier", report.id.c_str()));
        if (!report.parameter.empty()) {
            DO_JSON(json_object_dotset_string(jo_constraint, "validationConstraintParameter.type", "value"));
            DO_JSON(json_object_dotset_string(jo_constraint, "validationConstraintParameter.value", report.parameter.c_str()));
        }
        DO_JSON(json_object_dotset_string(jo_constraint, "constraintStatus.status", report.applied ? "applied" : "disabled"));
        if (report.applied) {
            DO_JSON(json_object_set_string(jo_constraint, "level", report.warning ? "warning" : "fail"));
            DO_JSON(json_object_set_value(jo_constraint, "validationStatus", json_value_init_object()));
            DO(validation_status_to_json(
                json_object_get_object(jo_constraint, "validationStatus"), report.indication(), false, report.findings
            ));
        }
    }

cleanup:
    return ret;
}

//  ValidationObjectType of a time-stamp, with the report of its own validation (4.4.8)
int timestamp_object_to_json (
        JSON_Array* jaObjects,
        const string& id,
        const char* kind,
        const Doc::Verify::VerifiedSignerInfo& verifyInfo,
        const Doc::Verify::VerifyOptions& verifyOptions,
        const Doc::Verify::AttrTimeStamp& attrTS
)
{
    int ret = RET_OK;
    vector<Finding> findings;
    const Indication indication = evaluate_timestamp(verifyInfo, verifyOptions, attrTS, findings);
    DO_JSON(json_array_append_value(jaObjects, json_value_init_object()));
    {
        JSON_Object* jo_object = json_array_get_object(jaObjects, json_array_get_count(jaObjects) - 1);
        DO_JSON(json_object_set_string(jo_object, "id", id.c_str()));
        DO_JSON(json_object_set_string(jo_object, "objectType", "timestamp"));
        DO_JSON(json_object_set_string(jo_object, "timeStampType", kind));
        if (attrTS.cerSigner && (attrTS.msGenTime > 0)) {
            //  The TSA is of a time-stamping service of a trusted list: qualified ("QTSA") when the service
            //  was granted at the time of the time-stamp (ETSI TS 119 615, 4.7), else "TSA"
            vector<const Cert::CerItem*> tsa_path = certs_of(path_of(attrTS.tsaInfo ? *attrTS.tsaInfo : verifyInfo, attrTS.cerSigner));
            if (tsa_path.empty()) tsa_path.push_back(attrTS.cerSigner);
            const Qualification::TsaQualification qualification = Qualification::ofTsa(*verifyInfo.getCerStore(), tsa_path, attrTS.msGenTime);
            if (qualification != Qualification::TsaQualification::NOT_LISTED) {
                DO_JSON(json_object_set_string(jo_object, "timeStampQualification",
                    (qualification == Qualification::TsaQualification::QTSA) ? "QTSA" : "TSA"));
            }
        }
        if ((indication == Indication::PASSED) && (attrTS.msGenTime > 0)) {
            //  What the time-stamp proves the existence of at its time, when it passes the validation
            DO_JSON(json_object_dotset_string(jo_object, "poeProvisioning.poeTime", TimeUtil::mtimeToFtime(attrTS.msGenTime).c_str()));
        }
        DO_JSON(json_object_dotset_value(jo_object, "validationReport.signatureValidationStatus", json_value_init_object()));
        DO(validation_status_to_json(
            json_object_dotget_object(jo_object, "validationReport.signatureValidationStatus"), indication, false, findings
        ));
        DO(Doc::Verify::attrTimeStampToJson(jo_object, nullptr, attrTS));
    }

cleanup:
    return ret;
}

//  The warnings about the lists the quality is determined by (ETSI TS 119 615, PRO-4.2.4-10)
int list_warnings_to_json (
        JSON_Object* joQuality,
        Cert::CerStore& cerStore,
        const set<string>& listIds
)
{
    int ret = RET_OK;
    set<string> warnings;
    for (const auto& it : cerStore.getAcceptedTrustLists()) {
        if (listIds.count(it.listId) == 0) continue;
        const vector<string> list_warnings = it.warnings();
        warnings.insert(list_warnings.begin(), list_warnings.end());
    }
    if (warnings.empty()) return RET_OK;
    DO_JSON(json_object_set_value(joQuality, "warnings", json_value_init_array()));
    for (const auto& it : warnings) {
        DO_JSON(json_array_append_string(json_object_get_array(joQuality, "warnings"), it.c_str()));
    }

cleanup:
    return ret;
}

//  5.2.7.4, steps 1 and 2, for the data of every reference of an XML signature, with its URI (table 15)
void evaluate_references (
        const Xades::Signature& signature,
        ConstraintReport& report
)
{
    for (const auto* references : { &signature.references, &signature.manifestReferences }) {
        for (const auto& it : *references) {
            if ((it->status == DigestVerifyStatus::INVALID) && (it->error != RET_UAPKI_INVALID_COUNT_ITEMS)) {
                report.add(Finding(Indication::FAILED, SUB_HASH_FAILURE, it->uri));
            }
            else if (it->error == RET_UAPKI_NOT_SUPPORTED) {
                report.add(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "NOT_SUPPORTED: " + it->notSupported));
            }
            else if (it->error == RET_UAPKI_UNSUPPORTED_ALG) {
                report.add(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "UNSUPPORTED_ALG"));
            }
            else if (it->error != RET_OK) {
                //  The data is not obtained (5.2.7.4, 1)); a file that is not read - with its error
                const bool is_read_error = (it->error != RET_UAPKI_CONTENT_NOT_PRESENT) && (it->error != RET_UAPKI_INVALID_COUNT_ITEMS);
                report.add(Finding(Indication::INDETERMINATE, SUB_SIGNED_DATA_NOT_FOUND, is_read_error ? string(error_code_to_str(it->error)) + ": " + it->uri : it->uri));
            }
        }
    }
}

int signature_report_to_json (
        JSON_Object* joReport,
        JSON_Array* jaObjects,
        set<string>& objectIds,
        Doc::Verify::VerifySignedDoc& verifySdoc,
        const size_t idxSigner
)
{
    int ret = RET_OK;
    Doc::Verify::VerifiedSignerInfo& verify_info = verifySdoc.verifiedSignerInfos[idxSigner];
    const Doc::Verify::VerifyOptions& verify_options = verifySdoc.verifyOptions;
    const Doc::Verify::ValidationPolicy& policy = verify_options.policy;
    const Pkcs7::SignedDataParser::SignerInfo& signer_info = verify_info.getSignerInfo();
    const vector<const CertValidator::CertChainItem*> path = signer_path(verify_info);
    const bool has_signer_cert = (verify_info.getSignerCertId() != nullptr);
    vector<ConstraintReport> constraints;
    bool signer_status_not_determined = false;
    string s_poeobject;
    //  The verification may stop before the signature value and the data are looked at
    const bool is_signature_reached = !verify_info.isNotProcessed() || (verify_info.getStatusSignature() != SignatureVerifyStatus::UNDEFINED);
    const bool is_digest_reached = !verify_info.isNotProcessed() || (verify_info.getStatusMessageDigest() != DigestVerifyStatus::UNDEFINED);

    //  5.2.2 Format checking. What the library could not process is not proven to be malformed: INDETERMINATE
    {
        ConstraintReport report(CONSTRAINT_FORMAT);
        if (verify_info.isNotProcessed()) {
            //  content-type or message-digest is absent, repeated or has several values (RFC 5652, 5.3, 11.1, 11.2): the
            //  signature cannot be verified cryptographically, it is not conformant (5.2.2.3)
            const bool is_malformed = (verify_info.getLastError() == RET_UAPKI_INVALID_ATTRIBUTE);
            report.add(Finding(
                is_malformed ? Indication::FAILED : Indication::INDETERMINATE,
                is_malformed ? SUB_FORMAT_FAILURE : SUB_CUSTOM,
                error_code_to_str(verify_info.getLastError())
            ));
        }
        if (verify_info.getXades()) {
            //  Which of the elements is signed is not known
            for (const auto* references : { &verify_info.getXades()->references, &verify_info.getXades()->manifestReferences }) {
                for (const auto& it : *references) {
                    if (it->error == RET_UAPKI_INVALID_COUNT_ITEMS) {
                        report.add(Finding(Indication::FAILED, SUB_FORMAT_FAILURE, "REPEATED_IDENTIFIER: " + it->uri));
                    }
                }
            }
        }
        constraints.push_back(report);
    }

    //  5.2.3 Identification of the signing certificate
    {
        ConstraintReport report(CONSTRAINT_SIGNING_CERTIFICATE);
        if (!is_signature_reached) {
            //  Told by the format checking
        }
        else if (!has_signer_cert) {
            report.add(Finding(Indication::INDETERMINATE, SUB_NO_SIGNING_CERTIFICATE_FOUND));
        }
        else if (verify_info.getStatusEssCert() == DataVerifyStatus::INVALID) {
            report.add(Finding(Indication::INDETERMINATE, SUB_NO_SIGNING_CERTIFICATE_FOUND, "SIGNING_CERTIFICATE_ATTRIBUTE_MISMATCH"));
        }
        else if (verify_info.getStatusEssCert() == DataVerifyStatus::FAILED) {
            report.add(Finding(Indication::INDETERMINATE, SUB_NO_SIGNING_CERTIFICATE_FOUND, "SIGNING_CERTIFICATE_ATTRIBUTE_NOT_DECODED"));
        }
        constraints.push_back(report);
    }

    //  5.2.6 X.509 certificate validation: the path of the signing certificate, then the certificates of the signers of
    //  the revocation data used (the certificates of the TSAs - see evaluate_timestamp()). The cryptographic verification failed - the certificates are
    //  not validated (the result is TOTAL-FAILED whatever they are, 5.3.4 5)): the constraints are not applied
    const bool x509_applied = !verify_info.isCryptoFailed();
    {
        ConstraintReport report(CONSTRAINT_X509, x509_applied), report_data(CONSTRAINT_X509_VALIDATION_DATA, x509_applied);
        for (const auto& it : verify_info.getCertChainItems()) {
            const bool in_path = (std::find(path.begin(), path.end(), it) != path.end());
            evaluate_chain_item(verify_info, *it, verify_options.checkCriticalExtensions, in_path ? report : report_data, signer_status_not_determined);
        }
        //  RFC 5280, 4.2.1.12: the key of a TSA or of an OCSP responder signs no documents
        if (verify_info.getCerSigner() && !CertValidator::checkSignerKeyPurpose(verify_info.getCerSigner(), verify_info.getSignerInfo().getContentType())) {
            report.add(Finding(
                Indication::INDETERMINATE, SUB_CHAIN_CONSTRAINTS_FAILURE,
                CertValidator::chainConstraintToStr(CertValidator::ChainConstraint::SIGNER_KEY_PURPOSE), verify_info.getCerSigner()
            ));
        }
        if (has_signer_cert && path.empty() && !verify_info.isNotProcessed()) {
            report.add(Finding(Indication::INDETERMINATE, SUB_NO_CERTIFICATE_CHAIN_FOUND));
        }
        if (verify_info.isExpectedCertNeeded()) {
            report.add(Finding(Indication::INDETERMINATE, SUB_NO_CERTIFICATE_CHAIN_FOUND, "CERTIFICATES_NOT_FOUND"));
        }
        if (!verify_info.getExpectedCrls().empty()) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "CRLS_NOT_OBTAINED"));
        }
        constraints.push_back(report);
        constraints.push_back(report_data);
    }

    //  5.2.7 Cryptographic verification
    {
        ConstraintReport report(CONSTRAINT_CRYPTO);
        if (verify_info.getXades()) {
            evaluate_references(*verify_info.getXades(), report);
        }
        switch (verify_info.getStatusMessageDigest()) {
        case DigestVerifyStatus::VALID:
            break;
        case DigestVerifyStatus::INVALID:
            if (!verify_info.getXades()) report.add(Finding(Indication::FAILED, SUB_HASH_FAILURE));
            break;
        case DigestVerifyStatus::FAILED:
            //  The data is there, its hash cannot be computed (EN 319 102-1, 5.1.3: a custom diagnostic), or a file is not read (5.2.7.4, 1))
            if (verify_info.getXades()) break;      //  evaluate_references()
            if ((verify_info.getLastError() == RET_UAPKI_UNSUPPORTED_ALG) || (verify_info.getLastError() == RET_OK)) {
                report.add(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "UNSUPPORTED_ALG"));
            }
            else {
                report.add(Finding(Indication::INDETERMINATE, SUB_SIGNED_DATA_NOT_FOUND, error_code_to_str(verify_info.getLastError())));
            }
            break;
        default:
            if (is_digest_reached && report.findings.empty()) report.add(Finding(Indication::INDETERMINATE, SUB_SIGNED_DATA_NOT_FOUND));
            break;
        }
        switch (verify_info.getStatusSignature()) {
        case SignatureVerifyStatus::VALID:
            break;
        case SignatureVerifyStatus::INVALID:
            report.add(Finding(Indication::FAILED, SUB_SIG_CRYPTO_FAILURE));
            break;
        default:
            if (!is_signature_reached) break;
            if (has_signer_cert) {
                report.add(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "SIGNATURE_VALUE_NOT_VERIFIED"));
            }
            else {
                report.add(Finding(Indication::INDETERMINATE, SUB_NO_SIGNING_CERTIFICATE_FOUND));
            }
            break;
        }
        constraints.push_back(report);
    }

    //  The references to the validation material (TS 101 733: complete-certificate/revocation-references)
    {
        Doc::Verify::CadesXlInfo& xl_info = verify_info.getCadesXlInfo();
        if (xl_info.isPresentCertRefs || xl_info.isPresentRevocRefs) {
            ConstraintReport report(CONSTRAINT_VALIDATION_MATERIAL);
            if (xl_info.statusRevocationRefs == DigestVerifyStatus::INVALID) {
                report.add(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "REVOCATION_REFERENCES_DO_NOT_MATCH"));
            }
            if (xl_info.isPresentCertRefs && (xl_info.statusCertRefs == DigestVerifyStatus::INVALID)) {
                report.add(Finding(Indication::INDETERMINATE, SUB_CUSTOM, "CERTIFICATE_REFERENCES_DO_NOT_MATCH"));
            }
            constraints.push_back(report);
        }
    }

    //  The constraints of the validation policy
    {
        //  RFC 5280, 4.2: a certificate with a critical extension that is not recognized
        ConstraintReport report(CONSTRAINT_CRITICAL_EXTENSIONS);
        report.warning = !policy.checkCriticalExtensions;
        for (const auto& it : verify_info.getUsedChainItems()) {
            if (it->getSubject()->hasUnknownCriticalExtension()) {
                report.add(Finding(Indication::INDETERMINATE, SUB_CHAIN_CONSTRAINTS_FAILURE, "UNKNOWN_CRITICAL_EXTENSION", it->getSubject()));
            }
        }
        constraints.push_back(report);
    }
    {
        //  5.2.5: the revocation data of every certificate is fresh for the best signature time; else the validation
        //  is to be repeated when newer data is issued. The parameter - the freshness the policy gives, if any
        ConstraintReport report(CONSTRAINT_REVOCATION_FRESHNESS, true, policy.hasRevocationFreshness ? to_string(policy.revocationFreshness) : string());
        add_freshness_findings(verify_info.getCertChainItems(), verify_info.getBestSignatureTime(), verify_info.getFreshness(), report.findings);
        constraints.push_back(report);
    }
    constraints.push_back(ConstraintReport(CONSTRAINT_EXPIRED_CERTS_ON_CRL, true, policy.caRemovesExpiredCerts ? "true" : "false"));
    constraints.push_back(ConstraintReport(CONSTRAINT_TSA_TRUST, true, policy.tsaTrustByProofOfExistence ? "proofOfExistence" : "timeStampTime"));
    {
        //  The status of an OCSP responder (a CRL signer) is always required: the certificate is a service of
        //  a trusted list, or has id-pkix-ocsp-nocheck, or its status is determined by a CRL (of the signature
        //  or obtained online). Else the signature is not validated yet
        ConstraintReport report(CONSTRAINT_REVOCATION_SIGNER_STATUS);
        if (signer_status_not_determined) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TRY_LATER, "STATUS_OF_REVOCATION_DATA_SIGNER_NOT_DETERMINED"));
        }
        constraints.push_back(report);
    }
    {
        //  RFC 3161, 2.3: the TSA certificate has only the key purpose id-kp-timeStamping. A time-stamp of another TSA is
        //  not used (timestamp_policy_findings)
        constraints.push_back(ConstraintReport(CONSTRAINT_TSA_KEY_PURPOSE, true, policy.tsaAdditionalKeyPurposes ? "allowAdditional" : "strict"));
    }
    {
        ConstraintReport report(CONSTRAINT_SIGNER_KEY_USAGE, true, policy.signerNonRepudiation ? "nonRepudiation" : "digitalSignatureOrNonRepudiation");
        if (policy.signerNonRepudiation && !path.empty() && !path.front()->getSubject()->keyUsageByBit(KeyUsage_nonRepudiation)) {
            report.add(Finding(Indication::INDETERMINATE, SUB_CHAIN_CONSTRAINTS_FAILURE, "SIGNING_CERTIFICATE_WITHOUT_NON_REPUDIATION", path.front()->getSubject()));
        }
        constraints.push_back(report);
    }
    {
        const bool applied = (policy.cryptoLevel != Doc::Verify::CryptoLevel::OFF);
        const char* s_level = (policy.cryptoLevel == Doc::Verify::CryptoLevel::FAIL) ? "fail" : (applied ? "warning" : "off");
        ConstraintReport report(CONSTRAINT_CRYPTO_CONSTRAINTS, applied, s_level);
        ConstraintReport report_withdrawn(CONSTRAINT_WITHDRAWN_ALGORITHMS, applied);
        report.warning = (policy.cryptoLevel == Doc::Verify::CryptoLevel::WARNING);
        report_withdrawn.warning = true;
        if (applied) {
            evaluate_crypto_constraints(verify_info, policy, path, report, report_withdrawn);
        }
        constraints.push_back(report);
        constraints.push_back(report_withdrawn);

        //  ETSI TS 119 172-4, REQ-4.2-03 e): an algorithm that is not in the constraints is reported; it is not told to be unreliable
        //  (ETSI EN 319 102-1, 5.2.8.4.1), so it is a warning
        ConstraintReport report_unlisted(CONSTRAINT_UNLISTED_ALGORITHMS, applied);
        report_unlisted.warning = true;
        for (const auto& it : verify_info.getUsedChainItems()) {
            const string s_algo = applied ? unlisted_key_algo(*it->getSubject()) : string();
            if (s_algo.empty()) continue;
            Finding finding(Indication::INDETERMINATE, SUB_CUSTOM, "ALGORITHM_NOT_IN_CONSTRAINTS", it->getSubject());
            finding.algorithm = s_algo;
            report_unlisted.add(finding);
        }
        constraints.push_back(report_unlisted);
    }
    {
        //  RFC 5280, 5.3.2: the date the key is known or suspected to be compromised since. The status is decided by the
        //  date of the revocation, so it is a warning
        ConstraintReport report(CONSTRAINT_INVALIDITY_DATE);
        report.warning = true;
        for (const auto& it : verify_info.getCertChainItems()) {
            if (verify_info.isSignedAfterInvalidityDate(*it)) {
                report.add(Finding(Indication::INDETERMINATE, SUB_REVOKED_NO_POE, "SIGNED_AFTER_INVALIDITY_DATE", it->getSubject()));
            }
        }
        constraints.push_back(report);
    }
    {
        //  ETSI EN 319 102-1, 5.5.4: the order of the time-stamps (step 4 e), the time-stamp delay (step 5) when
        //  the policy specifies one
        ConstraintReport report(CONSTRAINT_TIMESTAMP_ORDER, true, to_string(policy.timeStampDelay));
        for (const auto& it : verify_info.getTimeStampOrderFailures(false)) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TIMESTAMP_ORDER_FAILURE, it));
        }
        const Doc::Verify::AttrTimeStamp& signature_ts = verify_info.getSignatureTS();
        if (
            (policy.timeStampDelay > 0) && signature_ts.isUsable()
        ) {
            if (verify_info.getSigningTime() == 0) {
                report.add(Finding(Indication::INDETERMINATE, SUB_SIG_CONSTRAINTS_FAILURE, "SIGNING_TIME_NOT_PRESENT"));
            }
            else if (verify_info.getSigningTime() + (uint64_t)policy.timeStampDelay * 60000 <= signature_ts.msGenTime) {
                report.add(Finding(Indication::INDETERMINATE, SUB_SIG_CONSTRAINTS_FAILURE, "TIME_STAMP_DELAY_EXCEEDED"));
            }
        }
        constraints.push_back(report);
    }
    {
        //  The order of the archive time-stamps is not required (5.5.4, step 4 e) is about the content time-stamps): a remark
        ConstraintReport report(CONSTRAINT_ARCHIVE_TIMESTAMP_ORDER);
        report.warning = true;
        for (const auto& it : verify_info.getTimeStampOrderFailures(true)) {
            report.add(Finding(Indication::INDETERMINATE, SUB_TIMESTAMP_ORDER_FAILURE, it));
        }
        constraints.push_back(report);
    }
    {
        //  The past validation of the signature (ETSI EN 319 102-1, 5.6.2.4): the sub-indication is the one of the
        //  reason the control time is not the validation time
        ConstraintReport report(CONSTRAINT_PAST_VALIDATION, true, policy.pastValidationByPoe ? "proofOfExistence" : "bestSignatureTime");
        if (policy.pastValidationByPoe && !path.empty()) {
            PastValidation past;
            evaluate_past_validation(verify_info, policy, idxSigner, path, verify_options.msProvidedPoe, past);
            const PastValidation::Item& sig = past.signature;
            const Cert::CerItem* cer_signer = path.front()->getSubject();
            //  No path, no revocation data: told by the other constraints
            if (!sig.passed && (sig.reason != "NO_CERTIFICATE_CHAIN_FOUND") && (sig.reason != "NO_REVOCATION_DATA")) {
                report.add(past_finding(sig, cer_signer));
            }
        }
        constraints.push_back(report);
    }
    constraints.push_back(ConstraintReport(CONSTRAINT_SIGNATURE_POLICY, false));

    //  The indication of the signature (5.1.3)
    vector<Finding> all_findings;
    for (const auto& it : constraints) {
        if (!it.applied || it.warning) continue;
        for (const auto& it_finding : it.findings) {
            all_findings.push_back(it_finding);
        }
    }
    Indication indication = Indication::PASSED;
    for (const auto& it : all_findings) {
        if ((uint32_t)it.indication > (uint32_t)indication) indication = it.indication;
    }
    //  The sub-indications of the signature are the ones of its indication
    vector<Finding> main_findings;
    for (const auto& it : all_findings) {
        if (it.indication == indication) main_findings.push_back(it);
    }

    //  =signatureIdentifier= (4.3.3): the hash of the data to be signed representation, the signature value
    DO_JSON(json_object_set_number(joReport, "signerInfoIndex", (double)idxSigner));
    {
        DO_JSON(json_object_set_value(joReport, "signatureIdentifier", json_value_init_object()));
        JSON_Object* jo_sigid = json_object_get_object(joReport, "signatureIdentifier");
        const string& s_digestalgo = signer_info.getDigestAlgorithm().algorithm;
        const HashAlg hash_alg = UapkiNS::Verify::digestHashAlgo(s_digestalgo.c_str(), signer_info.getDigestAlgorithm().baParameters);
        SmartBA sba_hash;
        if ((hash_alg != HASH_ALG_UNDEFINED) && signer_info.getSignedAttrsEncoded()) {
            (void)::hash(hash_alg, signer_info.getSignedAttrsEncoded(), &sba_hash);
        }
        DO(digest_alg_and_value_to_json(jo_sigid, s_digestalgo, sba_hash.get()));
        if (signer_info.getSignature()) {
            DO(json_object_set_base64(jo_sigid, "signatureValue", signer_info.getSignature()));
        }
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_sigid, "hashOnly", false));
        DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_sigid, "docHashOnly", verify_info.isContentDigest()));
    }

    //  =signatureValidationStatus= (4.3.4)
    DO_JSON(json_object_set_value(joReport, "signatureValidationStatus", json_value_init_object()));
    DO(validation_status_to_json(
        json_object_get_object(joReport, "signatureValidationStatus"), indication, true, main_findings, &path
    ));

    //  =signatureValidationProcess= (4.3.11)
    {
//  The process that was performed: with the time-stamps that were validated, whatever the result for their TSAs
        const vector<shared_ptr<Doc::Verify::AttrTimeStamp>>& archive_tss = verify_info.getArchiveTSs();
        const bool has_archive_ts = std::any_of(archive_tss.begin(), archive_tss.end(), [](const shared_ptr<Doc::Verify::AttrTimeStamp>& it) {
            return it->isCryptoValid();
        });
        const char* s_process = has_archive_ts ? PROCESS_LTA
            : (verify_info.getSignatureTS().isCryptoValid() ? PROCESS_LTVM : PROCESS_BASIC);
        DO_JSON(json_object_dotset_string(joReport, "signatureValidationProcess.signatureValidationProcessId", s_process));
    }

    //  =validationTimeInfo= (4.3.6): the best signature time is proven by the earliest valid time-stamp over
    //  the signature, else it is the validation time
    {
        const uint64_t best_time = verify_info.getBestSignatureTime();
        const auto find_stamp = [&](const vector<shared_ptr<Doc::Verify::AttrTimeStamp>>& timeStamps, const char* kind) {
            for (size_t i = 0; i < timeStamps.size(); i++) {
                if (s_poeobject.empty() && timeStamps[i]->isUsable() && (timeStamps[i]->msGenTime == best_time)) {
                    s_poeobject = timestamp_id(idxSigner, kind, i);
                }
            }
        };
        find_stamp(verify_info.getSignatureTSs(), "SIGNATURE");
        find_stamp(verify_info.getArchiveTSs(), "ARCHIVE");
        DO_JSON(json_object_dotset_string(joReport, "validationTimeInfo.validationTime", TimeUtil::mtimeToFtime(verifySdoc.validateTime).c_str()));
        if (best_time > 0) {
            DO_JSON(json_object_dotset_string(joReport, "validationTimeInfo.bestSignatureTime.poeTime", TimeUtil::mtimeToFtime(best_time).c_str()));
            DO_JSON(json_object_dotset_string(joReport, "validationTimeInfo.bestSignatureTime.typeOfProof",
                (s_poeobject.empty() && (best_time < verifySdoc.validateTime)) ? "provided" : "validation"));
            if (!s_poeobject.empty()) {
                DO_JSON(json_object_dotset_string(joReport, "validationTimeInfo.bestSignatureTime.poeObject", s_poeobject.c_str()));
            }
        }
    }

    //  The past validation (ETSI EN 319 102-1, 5.6.2): the proofs of existence and the control times
    {
        PastValidation past;
        evaluate_past_validation(verify_info, policy, idxSigner, path, verify_options.msProvidedPoe, past);
        DO(past_validation_to_json(joReport, past));
    }

    //  =signersDocument= (4.3.7): the hash of the signed data, as signed
    if (signer_info.getMessageDigest()) {
        DO_JSON(json_object_set_value(joReport, "signersDocument", json_value_init_object()));
        DO(digest_alg_and_value_to_json(
            json_object_get_object(joReport, "signersDocument"), signer_info.getDigestAlgorithm().algorithm, signer_info.getMessageDigest()
        ));
    }

    //  =signerInformation= (4.3.9)
    if (has_signer_cert) {
        DO_JSON(json_object_set_value(joReport, "signerInformation", json_value_init_object()));
        JSON_Object* jo_signer = json_object_get_object(joReport, "signerInformation");
        DO(json_object_set_base64(jo_signer, "signerCertificate", verify_info.getSignerCertId()));
        if (!path.empty()) {
            DO_JSON(json_object_set_string(jo_signer, "signer", path.front()->getCommonName().c_str()));
        }
        //  The subject has the pseudonym attribute (4.3.9.1; RFC 5280, 4.1.2.4)
        string s_pseudonym;
        if (
            verify_info.getCerSigner() &&
            (rdnameFromName(verify_info.getCerSigner()->getCert()->tbsCertificate.subject, OID_X520_Pseudonym, s_pseudonym) == RET_OK) &&
            !s_pseudonym.empty()
        ) {
            DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_signer, "pseudonym", true));
        }
    }

    //  =signatureQuality= (4.3.10): of a signature that passed, by the statements of the signing certificate.
    //  The values are the ones of EU DSS; a certificate with only the former Ukrainian policy of a qualified
    //  certificate says nothing about the signature creation device
    if ((indication == Indication::PASSED) && !path.empty()) {
        const vector<const Cert::CerItem*> cer_path = certs_of(path);
        Qualification::CertClaims claims;
        Qualification::ListedQualification listed;
        DO(claims.parse(cer_path.front()));
        //  The certificate is qualified when a trusted list confirms it (ETSI TS 119 615, 4.4, 4.5), its own statements alone
        //  do not count: without a list nobody has told that its issuer provides a qualified service
        Qualification::byTrustedLists(*verify_info.getCerStore(), cer_path, claims, verify_info.getBestSignatureTime(), listed);
        const bool is_seal = listed.isListed ? listed.isSeal : claims.isSeal;
        const bool is_qualified = listed.isListed && listed.isConfirmed;
        const bool on_qscd = listed.isListed && listed.onQscd;

        string s_quality = is_seal ? "AdESeal" : "AdESig";
        if (is_qualified && !claims.isCompliant && claims.isOldUkrainian && !on_qscd) {
            s_quality += "-QC-old";
        }
        else if (is_qualified) {
            s_quality = on_qscd ? (is_seal ? "QESeal" : "QESig") : (s_quality + "-QC");
        }
        DO_JSON(json_object_set_value(joReport, "signatureQuality", json_value_init_object()));
        JSON_Object* jo_quality = json_object_get_object(joReport, "signatureQuality");
        DO_JSON(json_object_set_value(jo_quality, "signatureQualityInformation", json_value_init_array()));
        DO_JSON(json_array_append_string(json_object_get_array(jo_quality, "signatureQualityInformation"), s_quality.c_str()));
        //  "trustedList": a CA of the path is in a trusted list, the level is what the list confirms;
        //  "certificate": no list, the statements of the certificate are not confirmed
        DO_JSON(json_object_set_string(jo_quality, "basis", listed.isListed ? "trustedList" : "certificate"));
        if (listed.isListed) {
            DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_quality, "confirmedByTrustedList", listed.isConfirmed));
            if (listed.hasService) {
                DO_JSON(json_object_dotset_string(jo_quality, "trustService.listId", listed.service.listId.c_str()));
                DO_JSON(json_object_dotset_string(jo_quality, "trustService.type", listed.service.type.c_str()));
                DO_JSON(json_object_dotset_string(jo_quality, "trustService.tspName", listed.service.tspName.c_str()));
                DO_JSON(json_object_dotset_string(jo_quality, "trustService.serviceName", listed.service.serviceName.c_str()));
            }
            if (!listed.isConfirmed) {
                DO_JSON(json_object_set_string(jo_quality, "notConfirmedReason", listed.reason.c_str()));
                DO_JSON(json_object_set_string(jo_quality, "notConfirmedTime", TimeUtil::mtimeToFtime(listed.msReasonTime).c_str()));
            }
            DO(list_warnings_to_json(jo_quality, *verify_info.getCerStore(), listed.listIds));
            //  What the list says about this very certificate
            if (!listed.qualifiers.empty()) {
                DO_JSON(json_object_set_value(jo_quality, "qualifiers", json_value_init_array()));
                for (const auto& it : listed.qualifiers) {
                    DO_JSON(json_array_append_string(json_object_get_array(jo_quality, "qualifiers"), it.c_str()));
                }
            }
        }
        DO_JSON(json_object_set_value(jo_quality, "qcStatements", json_value_init_array()));
        JSON_Array* ja_statements = json_object_get_array(jo_quality, "qcStatements");
        for (const auto& it : claims.statements) {
            DO_JSON(json_array_append_string(ja_statements, it.c_str()));
        }
    }

    //  =validationConstraintsEvaluationReport= (4.3.5)
    {
        //  signatureValidationPolicy (4.3.5.3): the name of the policy; a custom one - with the named policy it is based on
        DO_JSON(json_object_dotset_string(joReport, "validationConstraintsEvaluationReport.signatureValidationPolicy.policyName", policy.name.c_str()));
        if (policy.isCustom()) {
            DO_JSON(json_object_dotset_string(joReport, "validationConstraintsEvaluationReport.signatureValidationPolicy.basedOn", policy.basedOn.c_str()));
        }
        DO_JSON(json_object_dotset_value(joReport, "validationConstraintsEvaluationReport.validationConstraints", json_value_init_array()));
        JSON_Array* ja_constraints = json_object_dotget_array(joReport, "validationConstraintsEvaluationReport.validationConstraints");
        for (const auto& it : constraints) {
            DO(constraint_to_json(ja_constraints, it));
        }
    }

    //  What TS 119 102-2 does not define: the format, the algorithm, the claimed signing time
    DO_JSON(json_object_set_string(joReport, "signatureFormat", verify_info.getSignatureFormatName()));
    DO_JSON(json_object_set_string(joReport, "signAlgo", signer_info.getSignatureAlgorithm().algorithm.c_str()));
    if (verify_info.getSigningTime() > 0) {
        DO_JSON(json_object_set_string(joReport, "signingTime", TimeUtil::mtimeToFtime(verify_info.getSigningTime()).c_str()));
    }

    //  The time-stamps of the signature: objects with their own validation, referenced from here
    {
        DO_JSON(json_object_set_value(joReport, "timeStamps", json_value_init_array()));
        JSON_Array* ja_timestamps = json_object_get_array(joReport, "timeStamps");
        const auto add_timestamp = [&](const char* kind, const size_t number, const Doc::Verify::AttrTimeStamp& attr_ts) -> int {
            if (!attr_ts.isPresent() && !attr_ts.parseFailed) return RET_OK;
            const string s_id = timestamp_id(idxSigner, kind, number);
            const int r = timestamp_object_to_json(jaObjects, s_id, attr_ts.isV2 ? "ARCHIVE-V2" : kind, verify_info, verify_options, attr_ts);
            if (r != RET_OK) return r;
            return (json_array_append_string(ja_timestamps, s_id.c_str()) == JSONSuccess) ? RET_OK : RET_UAPKI_JSON_FAILURE;
        };
        for (size_t i = 0; i < verify_info.getContentTSs().size(); i++) {
            DO(add_timestamp("CONTENT", i, *verify_info.getContentTSs()[i]));
        }
        for (size_t i = 0; i < verify_info.getSignatureTSs().size(); i++) {
            DO(add_timestamp("SIGNATURE", i, *verify_info.getSignatureTSs()[i]));
        }
        for (size_t i = 0; i < verify_info.getArchiveTSs().size(); i++) {
            DO(add_timestamp("ARCHIVE", i, *verify_info.getArchiveTSs()[i]));
        }
    }

    //  The certificates used, with the revocation data of each: the same form as certificateChain of the other types
    {
        DO_JSON(json_object_set_value(joReport, "certificates", json_value_init_array()));
        JSON_Array* ja_certs = json_object_get_array(joReport, "certificates");
        for (const auto& it : verify_info.getUniqueChainItems()) {
            DO_JSON(json_array_append_value(ja_certs, json_value_init_object()));
            DO(Doc::Verify::certChainItemToJson(
                json_array_get_object(ja_certs, json_array_get_count(ja_certs) - 1), *it, verify_options, verify_info.getTimeOfChainItem(it)
            ));

            //  =signatureValidationObjects=: every certificate once
            const string s_id = ba_to_base64_string(it->getSubjectCertId());
            if (objectIds.insert(s_id).second) {
                DO_JSON(json_array_append_value(jaObjects, json_value_init_object()));
                JSON_Object* jo_object = json_array_get_object(jaObjects, json_array_get_count(jaObjects) - 1);
                DO_JSON(json_object_set_string(jo_object, "id", s_id.c_str()));
                DO_JSON(json_object_set_string(jo_object, "objectType", "certificate"));
                DO_JSON(json_object_set_string(jo_object, "CN", it->getCommonName().c_str()));
                DO(Cert::validityToJson(jo_object, it->getSubject()));
                DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_object, "selfSigned", it->isSelfSigned()));
                DO_JSON(ParsonHelper::jsonObjectSetBoolean(jo_object, "trusted", it->isTrusted()));
                if (it->getIssuerCertId()) {
                    DO(json_object_set_base64(jo_object, "issuerCertId", it->getIssuerCertId()));
                }
                //  The signer of revocation data whose own status was not looked for: why
                if (
                    ((it->getCertEntity() == CertValidator::CertEntity::OCSP) || (it->getCertEntity() == CertValidator::CertEntity::CRL)) &&
                    !it->isSelfSigned()
                ) {
                    const Cert::CerItem* cer_subject = it->getSubject();
                    const char* type_mark = (it->getCertEntity() == CertValidator::CertEntity::OCSP) ? "OCSP" : "CRL";
                    const uint64_t status_time = verify_info.getTimeOfStatusData(it->getCertEntity(), cer_subject);
                    if (CertValidator::isStatusNotChecked(it->getCertEntity(), cer_subject)) {
                        DO_JSON(json_object_set_string(jo_object, "revocationNotChecked",
                            cer_subject->isNoRevocationCheck() ? "noRevocationAvailable" : "ocspNoCheck"));
                    }
                    else if (
                        (it->getValidationType() == Cert::ValidationType::NONE) &&
                        listed_service(cer_subject->getTrustServices(), type_mark, (status_time > 0) ? status_time : verify_info.getBestSignatureTime())
                    ) {
                        DO_JSON(json_object_set_string(jo_object, "revocationNotChecked", "trustedList"));
                    }
                }
            }
        }
    }

    if (!verify_info.getAllExpectedCerts().empty()) {
        DO_JSON(json_object_set_value(joReport, "expectedCerts", json_value_init_array()));
        JSON_Array* ja_items = json_object_get_array(joReport, "expectedCerts");
        size_t idx = 0;
        for (const auto& it : verify_info.getAllExpectedCerts()) {
            DO_JSON(json_array_append_value(ja_items, json_value_init_object()));
            DO(CertValidator::expectedCertItemToJson(json_array_get_object(ja_items, idx++), *it));
        }
    }
    if (!verify_info.getAllExpectedCrls().empty()) {
        DO_JSON(json_object_set_value(joReport, "expectedCrls", json_value_init_array()));
        JSON_Array* ja_items = json_object_get_array(joReport, "expectedCrls");
        size_t idx = 0;
        for (const auto& it : verify_info.getAllExpectedCrls()) {
            DO_JSON(json_array_append_value(ja_items, json_value_init_object()));
            DO(CertValidator::expectedCrlItemToJson(json_array_get_object(ja_items, idx++), *it));
        }
    }

    //  The remarks (5.1.3): the same as of the other validation types
    if (!verify_info.getWarningMessages().empty()) {
        DO_JSON(json_object_set_value(joReport, "warnings", json_value_init_array()));
        for (const auto& it : verify_info.getWarningMessages()) {
            DO_JSON(json_array_append_string(json_object_get_array(joReport, "warnings"), it.c_str()));
        }
    }

    //  The attributes of the signature (4.3.8), as they are
    DO(Doc::Verify::attributesToJson(joReport, "signedAttributes", signer_info.getSignedAttrs()));
    DO(Doc::Verify::attributesToJson(joReport, "unsignedAttributes", signer_info.getUnsignedAttrs()));

cleanup:
    return ret;
}

}   //  end namespace


void UapkiNS::Doc::Verify::applyPolicyToTimeStamp (
        const Doc::Verify::VerifiedSignerInfo& verifiedInfo,
        const Doc::Verify::VerifyOptions& verifyOptions,
        Doc::Verify::AttrTimeStamp& attrTS,
        const uint64_t msLater
)
{
    for (const auto& it : timestamp_policy_findings(verifiedInfo, verifyOptions, attrTS, msLater)) {
        attrTS.statusCertificate = DataVerifyStatus::INDETERMINATE;
        attrTS.reasons.push_back(it.info);
    }
}

int UapkiNS::Doc::Verify::etsiReportToJson (
        JSON_Object* joResult,
        Doc::Verify::VerifySignedDoc& verifySdoc,
        const bool returnContent
)
{
    int ret = RET_OK;
    set<string> object_ids;
    JSON_Array* ja_objects = nullptr;
    JSON_Array* ja_reports = nullptr;

    if (!verifySdoc.xades) {    //  =content=
        const Pkcs7::EncapsulatedContentInfo& encap_cinfo = verifySdoc.sdataParser.getEncapContentInfo();
        DO_JSON(json_object_set_value(joResult, "content", json_value_init_object()));
        JSON_Object* jo_content = json_object_get_object(joResult, "content");
        DO_JSON(json_object_set_string(jo_content, "type", encap_cinfo.contentType.c_str()));
        if (returnContent && encap_cinfo.baEncapContent) {
            DO(json_object_set_base64(jo_content, "bytes", encap_cinfo.baEncapContent));
        }
    }

    DO_JSON(json_object_set_value(joResult, "signatureValidationReports", json_value_init_array()));
    ja_reports = json_object_get_array(joResult, "signatureValidationReports");
    DO_JSON(json_object_set_value(joResult, "signatureValidationObjects", json_value_init_array()));
    ja_objects = json_object_get_array(joResult, "signatureValidationObjects");

    for (size_t idx = 0; idx < verifySdoc.verifiedSignerInfos.size(); idx++) {
        //  Only the signatures that were asked to be validated
        if (
            (verifySdoc.verifyOptions.verifySignerInfoIndex >= 0) &&
            (verifySdoc.verifyOptions.verifySignerInfoIndex != (int)idx)
        ) continue;
        DO_JSON(json_array_append_value(ja_reports, json_value_init_object()));
        JSON_Object* jo_report = json_array_get_object(ja_reports, json_array_get_count(ja_reports) - 1);
        ret = signature_report_to_json(jo_report, ja_objects, object_ids, verifySdoc, idx);
        if ((ret == RET_OK) && verifySdoc.xades) {
            ret = xmlReferencesToJson(jo_report, *verifySdoc.xades->signatures[idx], returnContent);
        }
        DO(setReportError(jo_report, ret));
    }

cleanup:
    return ret;
}
