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

#define FILE_MARKER "uapki/doc-xades.cpp"

#include "doc-xades.h"
#include "macros-internal.h"
#include "parson-ba-utils.h"
#include "uapki-errors.h"
#include <algorithm>


using namespace std;


namespace UapkiNS {

namespace Doc {


static const uint8_t* octets_of (const string& document)
{
    return (const uint8_t*)document.data();
}

//  The data of every signature of the document are the ones it signs (the values of the signatures are not verified)
static int data_are_valid (const string& document, const Xades::ExternalContents& contents, vector<bool>& valid)
{
    Xades::SignedDocument signed_doc;
    valid.clear();
    const int ret = signed_doc.parse(octets_of(document), document.size());
    if (ret != RET_OK) return ret;
    for (auto& it : signed_doc.signatures) {
        valid.push_back((it->parse() == RET_OK) && (it->verifyReferences(contents) == DigestVerifyStatus::VALID));
    }
    return RET_OK;
}

int createXades (
        LibraryConfig* libConfig,
        Cert::CerStore* cerStore,
        Crl::CrlStore* crlStore,
        const Xades::SignatureParams& params,
        const Xades::ExternalContents& contents,
        const Cert::CerItem* cerSigner,
        const bool includeContentTimeStamp,
        string& id,
        string& document,
        ByteArray** baSignedInfo,
        XadesTimes& times
)
{
    int ret = RET_OK;
    string canonical;

    DO(Xades::createSignature(params, contents, nullptr, id, document));
    if (includeContentTimeStamp) {
        //  The time-stamp is over the data and is one of the signed properties
        Xades::SignedDocument signed_doc;
        size_t index = 0;
        SmartBA sba_hash, sba_token;
        DO(signed_doc.parse(octets_of(document), document.size()));
        DO(Xades::findSignature(signed_doc, id, index));
        DO(signed_doc.signatures[index]->parse());
        DO(signed_doc.signatures[index]->messageImprint(Xades::TimeStamp::Kind::ALL_DATA_OBJECTS, Xades::C14N_NEW, params.hashDigest, contents, &sba_hash));
        DO(Augment::requestTimeStamp(libConfig, cerStore, crlStore, cerSigner, params.hashDigest, sba_hash.get(), sba_token, times.contentTimeStamp));
        DO(Xades::createSignature(params, contents, sba_token.get(), id, document));
    }

    {
        Xades::SignedDocument signed_doc;
        size_t index = 0;
        DO(signed_doc.parse(octets_of(document), document.size()));
        DO(Xades::findSignature(signed_doc, id, index));
        DO(signed_doc.signatures[index]->parse());
        DO(signed_doc.signatures[index]->canonicalSignedInfo(canonical));
        CHECK_NOT_NULL(*baSignedInfo = ba_alloc_from_uint8((const uint8_t*)canonical.data(), canonical.size()));

        if ((params.packaging == Xades::Packaging::ENVELOPED) && (signed_doc.signatures.size() > 1)) {
            //  The signatures the document has: the new one, the last child of the root, is after or before them
            SmartBA sba_before;
            vector<bool> before, after;
            DO(contents.items()[0]->hasher.getBytes(&sba_before));
            DO(data_are_valid(string((const char*)sba_before.buf(), sba_before.size()), Xades::ExternalContents(), before));
            DO(data_are_valid(document, Xades::ExternalContents(), after));
            after.erase(after.begin() + index);
            for (size_t i = 0; i < before.size(); i++) {
                if (before[i] && !after[i]) {
                    SET_ERROR(RET_UAPKI_NOT_ALLOWED);
                }
            }
        }
    }

cleanup:
    return ret;
}


//  The validation data a signature has not, by its parts: of the signing certificate, of the TSA of a time-stamp
struct ValidationData {
    vector<const ByteArray*> certs;
    vector<const ByteArray*> crls;
    vector<const ByteArray*> ocspResponses;

    bool empty (void) const {
        return certs.empty() && crls.empty() && ocspResponses.empty();
    }
    void append (const ValidationData& data) {
        certs.insert(certs.end(), data.certs.begin(), data.certs.end());
        crls.insert(crls.end(), data.crls.begin(), data.crls.end());
        ocspResponses.insert(ocspResponses.end(), data.ocspResponses.begin(), data.ocspResponses.end());
    }
    string xml (void) const {
        string rv;
        if (!certs.empty()) {
            rv += "<xades:CertificateValues>" + Xades::certificateValues(certs) + "</xades:CertificateValues>";
        }
        if (!crls.empty() || !ocspResponses.empty()) {
            rv += "<xades:RevocationValues>" + Xades::revocationValues(crls, ocspResponses) + "</xades:RevocationValues>";
        }
        return rv;
    }
};

class ValidationDataCollector {
    vector<CertValidator::CertChainItem*>
                m_ChainItems;
    const size_t
                m_ResponderCrlMaxSize;
    vector<const CertValidator::CertChainItem*>
                m_Collected;
    vector<const ByteArray*>
                m_Certs;            //  that the signature has or is to have
    vector<const ByteArray*>
                m_Crls;
    vector<const ByteArray*>
                m_OcspResponses;
    VectorBA    m_NewOcspResponses;

    static bool contains (const vector<const ByteArray*>& items, const ByteArray* item) {
        return std::any_of(items.begin(), items.end(), [item](const ByteArray* it) { return (ba_cmp(it, item) == 0); });
    }
    //  The certificate of a responder is usually in its response
    bool isCertPresent (const ByteArray* baCert) const {
        if (contains(m_Certs, baCert)) return true;
        const uint8_t* cert = ba_get_buf_const(baCert);
        return std::any_of(m_OcspResponses.begin(), m_OcspResponses.end(), [cert, baCert](const ByteArray* it) {
            const uint8_t* end = ba_get_buf_const(it) + ba_get_len(it);
            return (std::search(ba_get_buf_const(it), end, cert, cert + ba_get_len(baCert)) != end);
        });
    }
    void addCrl (const Crl::CrlItem* crlItem, ValidationData& data) {
        if (crlItem && !contains(m_Crls, crlItem->getEncoded())) {
            m_Crls.push_back(crlItem->getEncoded());
            data.crls.push_back(crlItem->getEncoded());
        }
    }

public:
    vector<string>
                warnings;

    ValidationDataCollector (Verify::VerifiedSignerInfo& verifiedInfo, const size_t responderCrlMaxSize)
        : m_ChainItems(verifiedInfo.getCertChainItems())
        , m_ResponderCrlMaxSize(responderCrlMaxSize)
    {
        const Xades::Signature& signature = *verifiedInfo.getXades();
        for (const auto& it : signature.certValues) {
            m_Certs.push_back(it->encoded.get());
        }
        for (const VectorBA* crls : { &signature.crlValues, &signature.tsCrlValues }) {
            m_Crls.insert(m_Crls.end(), crls->begin(), crls->end());
        }
        for (const auto& it : signature.ocspProperties) {
            m_OcspResponses.push_back(it.first);
        }
    }

    //  The items to look for the certificates in: of the signature, of a time-stamp
    void setChainItems (const vector<CertValidator::CertChainItem*>& chainItems) {
        m_ChainItems = chainItems;
    }
    void addPresentCerts (const VectorBA& certs) {
        m_Certs.insert(m_Certs.end(), certs.begin(), certs.end());
    }

    //  The path of the certificate up to the trust anchor (its certificate included, EN 319 132-1, 5.4.2), the
    //  revocation data of its certificates and the paths of the signers of these data
    int collect (const Cert::CerItem* cerItem, ValidationData& data)
    {
        if (!cerItem) return RET_OK;
        const auto item = std::find_if(m_ChainItems.begin(), m_ChainItems.end(), [cerItem](const CertValidator::CertChainItem* it) {
            return (it->getSubject() == cerItem);
        });
        if ((item != m_ChainItems.end()) && (std::find(m_Collected.begin(), m_Collected.end(), *item) != m_Collected.end())) return RET_OK;

        if (!isCertPresent(cerItem->getEncoded())) {
            m_Certs.push_back(cerItem->getEncoded());
            data.certs.push_back(cerItem->getEncoded());
        }
        if (item == m_ChainItems.end()) return RET_OK;
        m_Collected.push_back(*item);

        int ret = RET_OK;
        if ((*item)->getValidationType() == Cert::ValidationType::CRL) {
            const CertValidator::ResultValidationByCrl& result = (*item)->getResultValidationByCrl();
            const auto is_big = [this](const Crl::CrlItem* it) { return it && (ba_get_len(it->getEncoded()) > m_ResponderCrlMaxSize); };
            const CertValidator::CertEntity entity = (*item)->getCertEntity();
            if (
                ((entity == CertValidator::CertEntity::OCSP) || (entity == CertValidator::CertEntity::CRL)) &&
                (is_big(result.crlFull) || is_big(result.crlItem))
            ) {
                //  As CAdES-B-LT: INIT ocsp.responderCrlEmbedMaxSize
                warnings.push_back("THE CRL OF THE OCSP RESPONDER IS NOT EMBEDDED (SIZE LIMIT)");
            }
            else {
                addCrl(result.crlFull, data);
                addCrl(result.crlItem, data);
                ret = collect(result.cerIssuer, data);
            }
        }
        else if ((*item)->getValidationType() == Cert::ValidationType::OCSP) {
            const CertValidator::ResultValidationByOcsp& result = (*item)->getResultValidationByOcsp();
            if (result.dataSource != CertValidator::DataSource::SIGNATURE) {
                ByteArray* ba_response = result.ocspResponse.empty()
                    ? Verify::ocspResponseFromBasic(result.basicOcspResponse.get())
                    : ba_copy_with_alloc(result.ocspResponse.get(), 0, 0);
                if (!ba_response) return RET_UAPKI_GENERAL_ERROR;
                m_NewOcspResponses.push_back(ba_response);
                if (!contains(m_OcspResponses, ba_response)) {
                    m_OcspResponses.push_back(ba_response);
                    data.ocspResponses.push_back(ba_response);
                }
            }
            ret = collect(result.cerResponder, data);
        }
        return (ret == RET_OK) ? collect((*item)->getIssuer(), data) : ret;
    }
};

//  The validation data the validation of the signature used and the signature has not are added to it. They go
//  (EN 319 132-1, 5.4, 5.5.1): of the signing certificate - to CertificateValues and RevocationValues, of a time-stamp -
//  to TimeStampValidationData next to it. What an archive time-stamp covers cannot be changed: after it, or when the
//  property is there already, the data go to AnyValidationData
static int add_validation_data (
        LibraryConfig* libConfig,
        Verify::VerifiedSignerInfo& verifiedInfo,
        const size_t index,
        string& document,
        vector<string>& warnings
)
{
    int ret = RET_OK;
    const Xades::Signature& signature = *verifiedInfo.getXades();
    ValidationDataCollector collector(verifiedInfo, libConfig->getOcsp().responderCrlEmbedMaxSize);
    ValidationData signer_data, other_data;
    vector<const Verify::AttrTimeStamp*> stamps;
    vector<pair<const Verify::AttrTimeStamp*, ValidationData>> stamps_data;
    size_t last_archive = SIZE_MAX;
    bool has_values = false;

    for (size_t i = 0; i < signature.timeStamps.size(); i++) {
        const Xades::TimeStamp::Kind kind = signature.timeStamps[i]->kind;
        if ((kind == Xades::TimeStamp::Kind::ARCHIVE) || (kind == Xades::TimeStamp::Kind::ARCHIVE_OLD)) {
            last_archive = i;
        }
    }
    if (signature.unsignedSignatureProperties()) {
        has_values = signature.unsignedSignatureProperties()->child(Xades::NS_XADES_132, "CertificateValues") ||
            signature.unsignedSignatureProperties()->child(Xades::NS_XADES_132, "RevocationValues");
    }

    //  The time-stamps that are not used need no validation data
    for (const auto* time_stamps : { &verifiedInfo.getContentTSs(), &verifiedInfo.getSignatureTSs(), &verifiedInfo.getArchiveTSs() }) {
        for (const auto& it : *time_stamps) {
            if (it->isPresent()) {
                collector.addPresentCerts(it->tsTokenParser.getSignedDataParser().getCerts());
            }
            if (it->isUsable() && it->tsaInfo) {
                stamps.push_back(it.get());
            }
        }
    }

    DO(collector.collect(verifiedInfo.getCerSigner(), signer_data));
    for (const auto& it : stamps) {
        ValidationData data;
        collector.setChainItems(it->tsaInfo->getCertChainItems());
        DO(collector.collect(it->cerSigner, data));
        if (!data.empty()) {
            stamps_data.push_back(std::make_pair(it, data));
        }
    }
    warnings.insert(warnings.end(), collector.warnings.begin(), collector.warnings.end());

    if (has_values || (last_archive != SIZE_MAX)) {
        other_data.append(signer_data);
    }
    else {
        if (!signer_data.certs.empty()) {
            DO(Xades::addUnsignedProperty(document, index, Xades::PropertyPlace(), Xades::NS_XADES_132, "CertificateValues", string(),
                Xades::certificateValues(signer_data.certs)));
        }
        if (!signer_data.crls.empty() || !signer_data.ocspResponses.empty()) {
            DO(Xades::addUnsignedProperty(document, index, Xades::PropertyPlace(), Xades::NS_XADES_132, "RevocationValues", string(),
                Xades::revocationValues(signer_data.crls, signer_data.ocspResponses)));
        }
    }

    for (const auto& it : stamps_data) {
        const size_t index_ts = it.first->attrIndex;
        const Xades::TimeStamp& time_stamp = *signature.timeStamps[index_ts];
        const bool is_content = (time_stamp.kind == Xades::TimeStamp::Kind::ALL_DATA_OBJECTS) || (time_stamp.kind == Xades::TimeStamp::Kind::INDIVIDUAL_DATA_OBJECTS);
        const string* id = time_stamp.node->attribute("Id");
        const bool is_covered = (last_archive != SIZE_MAX) && (index_ts != last_archive);
        if (is_covered || (is_content && !id) || signature.hasValidationData(index_ts)) {
            other_data.append(it.second);
        }
        else if (is_content) {
            //  The first child, with a reference to the time-stamp (5.5.1.2)
            DO(Xades::addUnsignedProperty(document, index, Xades::PropertyPlace(Xades::PropertyPlace::Kind::FIRST), Xades::NS_XADES_141, "TimeStampValidationData",
                " URI=\"#" + *id + "\"", it.second.xml()));
        }
        else {
            DO(Xades::addUnsignedProperty(document, index, Xades::PropertyPlace(Xades::PropertyPlace::Kind::AFTER_TIMESTAMP, index_ts), Xades::NS_XADES_141,
                "TimeStampValidationData", string(), it.second.xml()));
        }
    }

    if (!other_data.empty()) {
        DO(Xades::addUnsignedProperty(document, index, Xades::PropertyPlace(), Xades::NS_XADES_141, "AnyValidationData", string(), other_data.xml()));
    }

cleanup:
    return ret;
}

//  SignatureTimeStamp, ArchiveTimeStamp
static int add_timestamp (
        LibraryConfig* libConfig,
        Cert::CerStore* cerStore,
        Crl::CrlStore* crlStore,
        const Xades::TimeStamp::Kind kind,
        const Cert::CerItem* cerSigner,
        const Xades::ExternalContents& contents,
        const size_t index,
        string& document,
        uint64_t& msGenTime
)
{
    int ret = RET_OK;
    const bool is_archive = (kind == Xades::TimeStamp::Kind::ARCHIVE);
    Xades::SignedDocument signed_doc;
    SmartBA sba_hash, sba_token;
    string s_id;

    DO(signed_doc.parse(octets_of(document), document.size()));
    {
        Xades::Signature& signature = *signed_doc.signatures[index];
        DO(signature.parse());
        //  The hash algorithm of the signature
        HashAlg hash_algo = signature.dataReference()->hashAlgo;
        if (hash_algo == HASH_ALG_SHA1) {
            hash_algo = HASH_ALG_SHA256;
        }
        DO(signature.messageImprint(kind, Xades::C14N_NEW, hash_algo, contents, &sba_hash));
        DO(Augment::requestTimeStamp(libConfig, cerStore, crlStore, cerSigner, hash_algo, sba_hash.get(), sba_token, msGenTime));
    }
    DO(Xades::randomId("ts-", s_id));
    DO(Xades::addUnsignedProperty(document, index, Xades::PropertyPlace(), is_archive ? Xades::NS_XADES_141 : Xades::NS_XADES_132,
        is_archive ? "ArchiveTimeStamp" : "SignatureTimeStamp", s_id, Xades::timeStampContent(sba_token.get())));

cleanup:
    return ret;
}

int augmentXades (
        LibraryConfig* libConfig,
        Cert::CerStore* cerStore,
        Crl::CrlStore* crlStore,
        string& document,
        const Xades::ExternalContents& contents,
        const Augment::Params& params,
        XadesTimes& times,
        vector<string>& warnings,
        JSON_Object* joResult
)
{
    if (!libConfig || !cerStore || !crlStore) return RET_UAPKI_INVALID_PARAMETER;
    switch (params.signatureFormat) {
    case SignatureFormat::CADES_T:
    case SignatureFormat::CADES_B_LT:
    case SignatureFormat::CADES_B_LTA:
        break;
    default:
        return RET_UAPKI_INVALID_PARAMETER;
    }

    int ret = RET_OK;
    vector<size_t> indexes;
    vector<Cert::CerItem*> signers;
    vector<bool> valid_before, valid_after;

    DO(data_are_valid(document, contents, valid_before));

    {   //  The signatures to augment; T: a time-stamp of the signature value (EN 319 132-1, 5.3)
        SmartBA sba_document;
        vector<size_t> without_timestamp;
        Verify::VerifyOptions verify_options;
        verify_options.validationType = Verify::VerifyOptions::ValidationType::STRUCT;
        verify_options.verifySignerInfoIndex = params.signerInfoIndex;
        Verify::VerifySignedDoc verify_sdoc(libConfig, cerStore, crlStore, verify_options);
        CHECK_NOT_NULL(sba_document.set(ba_alloc_from_uint8(octets_of(document), document.size())) ? &sba_document : nullptr);
        DO(Verify::verifyXmlDocument(verify_sdoc, sba_document.get(), contents));
        if (params.signerInfoIndex >= (int)verify_sdoc.verifiedSignerInfos.size()) {
            SET_ERROR(RET_UAPKI_INDEX_OUT_OF_RANGE);
        }
        for (size_t i = 0; i < verify_sdoc.verifiedSignerInfos.size(); i++) {
            const Verify::VerifiedSignerInfo& verified_info = verify_sdoc.verifiedSignerInfos[i];
            if ((params.signerInfoIndex >= 0) && ((size_t)params.signerInfoIndex != i)) continue;
            if (!verified_info.getXades() || !verified_info.getXades()->isXades) {
                SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
            }
            if ((verified_info.getStatusSignature() != SignatureVerifyStatus::VALID) || verified_info.isCryptoFailed()) {
                SET_ERROR(RET_UAPKI_NOT_ALLOWED);
            }
            indexes.push_back(i);
            signers.push_back(verified_info.getCerSigner());
            const auto& stamps = verified_info.getXades()->timeStamps;
            if (std::none_of(stamps.begin(), stamps.end(), [](const unique_ptr<Xades::TimeStamp>& it) { return (it->kind == Xades::TimeStamp::Kind::SIGNATURE); })) {
                without_timestamp.push_back(indexes.size() - 1);
            }
            //  SIGN with options.revocationFreshness 0: the status of the TSAs is asked for after the time-stamp, also when the
            //  response the cache has is issued in the same second (thisUpdate 0: the validation below asks for it again)
            if ((params.msFreshnessTime > 0) && (params.revocationFreshness == 0)) {
                for (const auto* time_stamps : { &verified_info.getContentTSs(), &verified_info.getSignatureTSs() }) {
                    for (const auto& it : *time_stamps) {
                        if (!it->cerSigner) continue;
                        //  The cached status is shared by the threads: changed under its mutex, as validateByOcsp() does
                        std::lock_guard<std::mutex> lock(it->cerSigner->getStatusMutex());
                        it->cerSigner->getCertStatusByOcsp().thisUpdate = 0;
                    }
                }
            }
        }
        for (const auto i : without_timestamp) {
            DO(add_timestamp(libConfig, cerStore, crlStore, Xades::TimeStamp::Kind::SIGNATURE, signers[i], contents, indexes[i], document, times.signatureTimeStamp));
        }
    }

    if (params.signatureFormat != SignatureFormat::CADES_T) {
        //  LT: the validation of the signature in its current state (EN 319 102-1, 4.3.4.4), then all the data used by it
        //  that the signature has not (EN 319 132-1, table 2)
        SmartBA sba_document;
        JSON_Array* ja_signinfos = nullptr;
        bool all_valid = true;
        Verify::VerifyOptions verify_options = params.verifyOptions;
        verify_options.validationType = Verify::VerifyOptions::ValidationType::FULL;
        verify_options.verifySignerInfoIndex = params.signerInfoIndex;
        //  options.revocationFreshness is counted from the time of the signature time-stamp added here: what is issued not
        //  later than the freshness before it is obtained again (thisUpdate has whole seconds: with 0 also what is issued
        //  in the second of the time-stamp)
        if (params.hasRevocationFreshness && (times.signatureTimeStamp > 0)) {
            verify_options.revocationMinThisUpdate = times.signatureTimeStamp - (uint64_t)params.revocationFreshness * 1000 + 1;
        }
        //  SIGN with options.revocationFreshness 0: what is issued before the time is obtained again
        if ((params.msFreshnessTime > 0) && (params.revocationFreshness == 0)) {
            verify_options.revocationMinThisUpdate = params.msFreshnessTime;
        }
        Verify::VerifySignedDoc verify_sdoc(libConfig, cerStore, crlStore, verify_options);
        CHECK_NOT_NULL(sba_document.set(ba_alloc_from_uint8(octets_of(document), document.size())) ? &sba_document : nullptr);
        DO(Verify::verifyXmlDocument(verify_sdoc, sba_document.get(), contents));

        if (joResult) {
            DO_JSON(json_object_set_value(joResult, "signatureInfos", json_value_init_array()));
            ja_signinfos = json_object_get_array(joResult, "signatureInfos");
        }
        for (const auto idx : indexes) {
            Verify::VerifiedSignerInfo& verified_info = verify_sdoc.verifiedSignerInfos[idx];
            if (ja_signinfos) {
                DO_JSON(json_array_append_value(ja_signinfos, json_value_init_object()));
                DO(Verify::verifiedSignerInfoToJson(json_array_get_object(ja_signinfos, json_array_get_count(ja_signinfos) - 1), verified_info, verify_options));
            }
            //  B-LT is B-T with the validation data: a signature time-stamp that is used is needed
            all_valid &= verified_info.isTotalValid() && verified_info.getSignatureTS().isUsable();
        }
        //  TOTAL-FAILED, or INDETERMINATE (e.g. no revocation data): not augmented
        if (!all_valid) {
            ret = verify_sdoc.getLastError();
            SET_ERROR((ret != RET_OK) ? ret : RET_UAPKI_NOT_ALLOWED);
        }
        for (const auto idx : indexes) {
            //  SIGN with options.revocationFreshness: the data that goes to the signature meets the freshness
            if (params.msFreshnessTime > 0) {
                DO(Augment::obtainFreshData(libConfig, cerStore, crlStore, verify_sdoc.verifiedSignerInfos[idx], params.msFreshnessTime, params.revocationFreshness));
            }
            DO(add_validation_data(libConfig, verify_sdoc.verifiedSignerInfos[idx], idx, document, warnings));
        }
    }

    if (params.signatureFormat == SignatureFormat::CADES_B_LTA) {
        for (size_t i = 0; i < indexes.size(); i++) {
            DO(add_timestamp(libConfig, cerStore, crlStore, Xades::TimeStamp::Kind::ARCHIVE, signers[i], contents, indexes[i], document, times.archiveTimeStamp));
        }
    }

    //  A signature that covers another one (the transform enveloped-signature) is broken by what is added to that one
    DO(data_are_valid(document, contents, valid_after));
    for (size_t i = 0; i < valid_before.size(); i++) {
        if (valid_before[i] && !valid_after[i]) {
            SET_ERROR(RET_UAPKI_NOT_ALLOWED);
        }
    }

cleanup:
    return ret;
}


}   //  end namespace Doc

}   //  end namespace UapkiNS
