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

#define FILE_MARKER "uapki/api/decrypt.cpp"

#include "api-json-internal.h"
#include "cert-validator.h"
#include "cipher-helper.h"
#include "data-io.h"
#include "envelopeddata-helper.h"
#include "iso15946.h"
#include "key-wrap.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "store-json.h"
#include "uapki-ns-util.h"


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;
using namespace UapkiNS;


struct DecryptOptions {
    bool noDecrypt;
    bool returnEncryptedContent;
    bool returnEncryptionKey;

    DecryptOptions(void)
        : noDecrypt(false)
        , returnEncryptedContent(false)
        , returnEncryptionKey(false)
    {
    }

};  //  end struct DecryptOptions


class ExpectedCerts {
    vector<CertValidator::ExpectedCertItem*>
            m_ExpectedCertItems;
    bool    m_IsExpectedOriginatorCert;
    bool    m_IsExpectedRecipientCert;

public:
    ExpectedCerts (void)
        : m_IsExpectedOriginatorCert(false)
        , m_IsExpectedRecipientCert(false)
    {}
    ~ExpectedCerts (void) {
        for (auto& it : m_ExpectedCertItems) {
            delete it;
        }
    }

    bool isExpectedOriginatorCert (void) const {
        return m_IsExpectedOriginatorCert;
    }
    bool isExpectedRecipientCert (void) const {
        return m_IsExpectedRecipientCert;
    }
    bool isPresent (void) const {
        return (!m_ExpectedCertItems.empty());
    }

    int add (
        const CertValidator::CertEntity certEntity,
        const ByteArray* baKeyIdOrSN,
        const ByteArray* baIssuerName
    ) {
        m_IsExpectedOriginatorCert |= (certEntity == CertValidator::CertEntity::ORIGINATOR);
        m_IsExpectedRecipientCert |= (certEntity == CertValidator::CertEntity::RECIPIENT);
        const bool is_keyid = (!baIssuerName);
        for (const auto& it : m_ExpectedCertItems) {
            if (is_keyid) {
                if (ba_cmp(baKeyIdOrSN, it->getKeyId()) == 0) return RET_OK;
            }
            else {
                if (
                    (ba_cmp(baIssuerName, it->getIssuerName()) == 0) &&
                    (ba_cmp(baKeyIdOrSN, it->getSerialNumber()) == 0)
                ) return RET_OK;
            }
        }

        CertValidator::ExpectedCertItem* expcert_item = new CertValidator::ExpectedCertItem(certEntity);
        if (!expcert_item) return RET_UAPKI_GENERAL_ERROR;

        m_ExpectedCertItems.push_back(expcert_item);
        return expcert_item->setSignerIdentifier(baKeyIdOrSN, baIssuerName);
    }

    int toJson (
        JSON_Object* joResult,
        const char* keyName
    )
    {
        if (m_ExpectedCertItems.empty()) return RET_OK;

        int ret = RET_OK;
        JSON_Array* ja_items = nullptr;
        size_t idx = 0;

        DO_JSON(json_object_set_value(joResult, keyName, json_value_init_array()));
        ja_items = json_object_get_array(joResult, keyName);
        for (const auto& it : m_ExpectedCertItems) {
            DO_JSON(json_array_append_value(ja_items, json_value_init_object()));
            DO(CertValidator::expectedCertItemToJson(json_array_get_object(ja_items, idx++), *it));
        }
    cleanup:
        return ret;
    }
};  //  end class ExpectedCerts


static int decrypt_content (
        const Pkcs7::EncryptedContentInfo& eContentInfo,
        const ByteArray* baSecretKey,
        DataOutput& output
)
{
    int ret = RET_OK;
    Cipher::Content cipher(Cipher::Direction::DECRYPT, [&output](const uint8_t* data, const size_t size) {
        return output.write(data, size);
    });

    DO(cipher.init(eContentInfo.contentEncryptionAlgo, baSecretKey));
    DO(Der::portionsBer(eContentInfo.encryptedContent, [&cipher](const uint8_t* data, const size_t size) {
        return cipher.update(data, size);
    }));
    DO(cipher.final());

cleanup:
    return ret;
}   //  decrypt_content

static bool equal_recipekeyid (
        const ByteArray* baRecipeKeyId,
        const ByteArray* baKeyId,
        const ByteArray* baKeyId2
)
{
    //  Order: first check baKeyId2, next check baKeyId
    return (ba_cmp(baRecipeKeyId, baKeyId2) == 0) || (ba_cmp(baRecipeKeyId, baKeyId) == 0);
}   //  equal_recipekeyid

static int get_originator_spki (
        Cert::CerStore& cerStore,
        const Pkcs7::EnvelopedDataParser::KeyAgreeRecipientInfo& karInfo,
        ExpectedCerts& expectedCerts,
        const ByteArray** baOriginatorSpki,
        Cert::CerItem** cerOriginator
)
{
    int ret = RET_OK;
    SmartBA sba_issuer, sba_serialnumber;

    DEBUG_OUTCON(printf("kar_info.originatorType: %u\n", karInfo.getOriginatorType()));
    DEBUG_OUTCON(printf("kar_info.originator(encoded), hex: "); ba_print(stdout, karInfo.getOriginator()));
    switch (karInfo.getOriginatorType()) {
    case OriginatorIdentifierOrKey_PR_issuerAndSerialNumber:
        ret = Cert::parseIssuerAndSN(karInfo.getOriginator(), &sba_issuer, &sba_serialnumber);
        if (ret != RET_OK) return ret;
        ret = cerStore.getCertByIssuerAndSN(sba_issuer.get(), sba_serialnumber.get(), cerOriginator);
        if (ret == RET_OK) {
            *baOriginatorSpki = (*cerOriginator)->getSpki();
        }
        else if (ret == RET_UAPKI_CERT_NOT_FOUND) {
            ret = expectedCerts.add(CertValidator::CertEntity::ORIGINATOR, sba_serialnumber.get(), sba_issuer.get());
        }
        break;
    case OriginatorIdentifierOrKey_PR_subjectKeyIdentifier:
        ret = cerStore.getCertByKeyId(karInfo.getOriginator(), cerOriginator);
        if (ret == RET_OK) {
            *baOriginatorSpki = (*cerOriginator)->getSpki();
        }
        else if (ret == RET_UAPKI_CERT_NOT_FOUND) {
            ret = expectedCerts.add(CertValidator::CertEntity::ORIGINATOR, karInfo.getOriginator(), nullptr);
        }
        break;
    case OriginatorIdentifierOrKey_PR_originatorKey:
        *baOriginatorSpki = karInfo.getOriginator();
        break;
    default:
        ret = RET_UAPKI_INVALID_PARAMETER;
    }

    return ret;
}   //  get_originator_spki

static int get_recipekeyid (
        Cert::CerStore& cerStore,
        const Pkcs7::EnvelopedDataParser::KeyAgreeRecipientIdentifier& karId,
        ExpectedCerts& expectedCerts,
        ByteArray** baRecipEKeyId,
        Cert::CerItem** cerRecipient
)
{
    int ret = RET_OK;
    SmartBA sba_issuer, sba_serialnumber;

    DEBUG_OUTCON(printf("karId.type: %u\n", karId.getType()));
    switch (karId.getType()) {
    case KeyAgreeRecipientIdentifier_PR_issuerAndSerialNumber:
        ret = karId.toIssuerAndSN(&sba_issuer, &sba_serialnumber);
        if (ret != RET_OK) return ret;
        ret = cerStore.getCertByIssuerAndSN(sba_issuer.get(), sba_serialnumber.get(), cerRecipient);
        if (ret == RET_OK) {
            *baRecipEKeyId = ba_copy_with_alloc((*cerRecipient)->getKeyId(), 0, 0);
            ret = (*baRecipEKeyId) ? RET_OK : RET_UAPKI_GENERAL_ERROR;
        }
        else if (ret == RET_UAPKI_CERT_NOT_FOUND) {
            ret = expectedCerts.add(CertValidator::CertEntity::RECIPIENT, sba_serialnumber.get(), sba_issuer.get());
        }

        break;
    case KeyAgreeRecipientIdentifier_PR_rKeyId:
        ret = karId.toRecipientKeyId(baRecipEKeyId);
        break;
    default:
        ret = RET_UAPKI_INVALID_PARAMETER;
        break;
    }

    return ret;
}   //  get_recipekeyid

static DecryptOptions options_from_json (
        JSON_Object* joParams
) {
    DecryptOptions rv_options;
    JSON_Object* jo_options = json_object_get_object(joParams, "options");
    rv_options.noDecrypt = ParsonHelper::jsonObjectGetBoolean(jo_options, "noDecrypt", false) || ParsonHelper::jsonObjectGetBoolean(joParams, "noDecrypt", false);
    rv_options.returnEncryptedContent = ParsonHelper::jsonObjectGetBoolean(jo_options, "returnEncryptedContent", false);
    rv_options.returnEncryptionKey = ParsonHelper::jsonObjectGetBoolean(jo_options, "returnEncryptionKey", false);
    return rv_options;
}   //  options_from_json

static int parse_keyencryption_algo (
        const UapkiNS::AlgorithmIdentifier& aidKeyEncryptionAlgo,
        string& oidDhKdf,
        string& oidWrapAlgo
)
{
    int ret = RET_OK;
    AlgorithmIdentifier_t* aid = nullptr;

    DEBUG_OUTCON(printf("parse_keyencryption_algo(), algorithm: '%s'\n", aidKeyEncryptionAlgo.algorithm.c_str()));
    DEBUG_OUTCON(printf("parse_keyencryption_algo(), baParameters, hex: "); ba_print(stdout, aidKeyEncryptionAlgo.baParameters));

    oidDhKdf = aidKeyEncryptionAlgo.algorithm;
    if (
        (oidDhKdf == string(OID_COFACTOR_DH_DSTU7564_KDF)) ||
        (oidDhKdf == string(OID_STD_DH_DSTU7564_KDF)) ||
        (oidDhKdf == string(OID_COFACTOR_DH_GOST34311_KDF)) ||
        (oidDhKdf == string(OID_STD_DH_GOST34311_KDF))
    ) {
        if (!aidKeyEncryptionAlgo.baParameters) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }

        CHECK_NOT_NULL(aid = (AlgorithmIdentifier_t*)asn_decode_ba_with_alloc(get_AlgorithmIdentifier_desc(), aidKeyEncryptionAlgo.baParameters));
        DO(Util::oidFromAsn1(&aid->algorithm, oidWrapAlgo));
        if ((oidWrapAlgo == string(OID_DSTU7624_WRAP)) || (oidWrapAlgo == string(OID_GOST28147_WRAP))) {
            if (!aid->parameters || (aid->parameters->size != 2) || (aid->parameters->buf[0] != 0x05)) {
                SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
            }
        }
        else if (!key_wrap_is_kw(oidWrapAlgo.c_str())) {
            SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
        }
    }
    else if (iso15946_hash_from_oid_dhkdf(oidDhKdf.c_str(), nullptr) != HASH_ALG_UNDEFINED) {
        //  dhSinglePass-(std|cofactor)DH-sha*kdf-scheme (RFC 5753, 3.1.1) and dhSinglePass-stdDH-hkdf-sha*-scheme
        //  (RFC 8418, 7): the parameters are the key wrap algorithm
        if (!aidKeyEncryptionAlgo.baParameters) {
            SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
        }

        CHECK_NOT_NULL(aid = (AlgorithmIdentifier_t*)asn_decode_ba_with_alloc(get_AlgorithmIdentifier_desc(), aidKeyEncryptionAlgo.baParameters));
        DO(Util::oidFromAsn1(&aid->algorithm, oidWrapAlgo));
        if (!key_wrap_is_kw(oidWrapAlgo.c_str())) {
            SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
        }
    }
    else {
        SET_ERROR(RET_UAPKI_NOT_SUPPORTED);
    }

cleanup:
    asn_free(get_AlgorithmIdentifier_desc(), aid);
    return ret;
}   //  parse_keyencryption_algo

//  The recipient of a KeyTransRecipientInfo: its certificate and key identifier, the record in "recipientKeys"
static int get_ktri_recipient (
        Cert::CerStore& cerStore,
        const Pkcs7::EnvelopedDataParser::KeyTransRecipientInfo& ktrInfo,
        ExpectedCerts& expectedCerts,
        JSON_Object* joRecipientKey,
        ByteArray** baRecipKeyId
)
{
    int ret = RET_OK;
    Cert::CerItem* cer_recipient = nullptr;

    if (ktrInfo.ridType == RecipientIdentifier_PR_issuerAndSerialNumber) {
        DO_JSON(json_object_set_value(joRecipientKey, "issuer", json_value_init_object()));
        DO(nameToJson(json_object_get_object(joRecipientKey, "issuer"), ktrInfo.baIssuer));
        DO(json_object_set_hex(joRecipientKey, "serialNumber", ktrInfo.baSerialNumber));
        DO(json_object_set_base64(joRecipientKey, "issuerBytes", ktrInfo.baIssuer));

        ret = cerStore.getCertByIssuerAndSN(ktrInfo.baIssuer, ktrInfo.baSerialNumber, &cer_recipient);
        if (ret == RET_OK) {
            DO(json_object_set_base64(joRecipientKey, "certId", cer_recipient->getCertId()));
            DO(json_object_set_hex(joRecipientKey, "keyId", cer_recipient->getKeyId()));
            CHECK_NOT_NULL(*baRecipKeyId = ba_copy_with_alloc(cer_recipient->getKeyId(), 0, 0));
        }
        else if (ret == RET_UAPKI_CERT_NOT_FOUND) {
            ret = expectedCerts.add(CertValidator::CertEntity::RECIPIENT, ktrInfo.baSerialNumber, ktrInfo.baIssuer);
        }
    }
    else {
        DO(json_object_set_hex(joRecipientKey, "keyId", ktrInfo.baSubjectKeyId));
        CHECK_NOT_NULL(*baRecipKeyId = ba_copy_with_alloc(ktrInfo.baSubjectKeyId, 0, 0));
    }

cleanup:
    return ret;
}   //  get_ktri_recipient

//  The content-encryption key is obtained: return it if it is asked, decrypt the content
static int use_sessionkey (
        const DecryptOptions& options,
        const Pkcs7::EnvelopedDataParser& envDataParser,
        const ByteArray* baSessionKey,
        JSON_Object* joResult,
        DataOutput& output
)
{
    int ret = RET_OK;

    if (options.returnEncryptionKey) {
        JSON_Object* jo_econtent = json_object_get_object(joResult, "encryptedContent");
        if (!jo_econtent) {
            DO_JSON(json_object_set_value(joResult, "encryptedContent", json_value_init_object()));
            jo_econtent = json_object_get_object(joResult, "encryptedContent");
        }
        DO(json_object_set_base64(jo_econtent, "dataEncryptionKey", baSessionKey));
    }
    if (envDataParser.getEncryptedContentInfo().encryptedContent.ptr) {
        DO(decrypt_content(envDataParser.getEncryptedContentInfo(), baSessionKey, output));
    }

cleanup:
    return ret;
}   //  use_sessionkey

static int result_recipientkey_to_json (
        JSON_Object* joResult,
        const Pkcs7::EnvelopedDataParser::KeyAgreeRecipientIdentifier& karId,
        const Cert::CerItem* cerRecipient
)
{
    int ret = RET_OK;
    SmartBA sba_issuer, sba_keyid, sba_serialnumber;

    DEBUG_OUTCON(printf("karId.type: %u\n", karId.getType()));
    switch (karId.getType()) {
    case KeyAgreeRecipientIdentifier_PR_issuerAndSerialNumber:
        DO(karId.toIssuerAndSN(&sba_issuer, &sba_serialnumber));
        DO_JSON(json_object_set_value(joResult, "issuer", json_value_init_object()));
        DO(nameToJson(json_object_get_object(joResult, "issuer"), sba_issuer.get()));
        DO(json_object_set_hex(joResult, "serialNumber", sba_serialnumber.get()));
        DO(json_object_set_base64(joResult, "issuerBytes", sba_issuer.get()));
        if (cerRecipient) {
            DO(json_object_set_base64(joResult, "certId", cerRecipient->getCertId()));
            DO(json_object_set_hex(joResult, "keyId", cerRecipient->getKeyId()));
        }
        break;
    case KeyAgreeRecipientIdentifier_PR_rKeyId:
        DO(karId.toRecipientKeyId(&sba_keyid));
        DO(json_object_set_hex(joResult, "keyId", sba_keyid.get()));
        break;
    default:
        break;
    }

cleanup:
    return ret;
}   //  result_recipientkey_to_json

static int result_set_list_unprattrs (
        JSON_Object* joResult,
        const char* key,
        const vector<UapkiNS::Attribute>& attrs
)
{
    int ret = RET_OK;
    json_object_set_value(joResult, key, json_value_init_array());
    JSON_Array* ja_attrs = json_object_get_array(joResult, key);
    for (size_t i = 0; i < attrs.size(); i++) {
        const UapkiNS::Attribute& attr = attrs[i];
        json_array_append_value(ja_attrs, json_value_init_object());
        JSON_Object* jo_attr = json_array_get_object(ja_attrs, i);
        DO_JSON(json_object_set_string(jo_attr, "type", attr.type.c_str()));
        DO_JSON(json_object_set_base64(jo_attr, "bytes", attr.baValues));
    }

cleanup:
    return ret;
}   //  result_set_list_unprattrs


int uapki_decrypt (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    int ret = RET_OK;
    Cert::CerStore* cer_store = context.cerStore();
    CmStorageProxy* storage = nullptr;
    const ByteArray* rba_keyids[2] = { nullptr, nullptr };
    Pkcs7::EnvelopedDataParser envdata_parser;
    ExpectedCerts expected_certs;
    DataInput input;
    DataOutput output;
    SmartBA sba_sessionkey;
    vector<RecipientInfo_PR> recipinfo_types;
    JSON_Array* ja_recipkeys = nullptr;
    JSON_Object* jo_content = nullptr;
    JSON_Object* jo_econtent = nullptr;
    size_t idx_recipkey = 0;
    bool has_content = false;
    bool is_decrypted = false;

    if (!cer_store) return RET_UAPKI_GENERAL_ERROR;

    const DecryptOptions options = options_from_json(joParams);
    DO(input.open(joParams));
    if (!input.isPresent()) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    storage = context.openedStorage();
    if (!options.noDecrypt) {
        if (!storage) return RET_UAPKI_STORAGE_NOT_OPEN;
        if (!storage->keyIsSelected()) return RET_UAPKI_KEY_NOT_SELECTED;
        rba_keyids[0] = storage->getSelectedKeyId();
        rba_keyids[1] = storage->getSelectedKeyId2();
    }
    else {
        if (storage && storage->keyIsSelected()) {
            rba_keyids[0] = storage->getSelectedKeyId();
            rba_keyids[1] = storage->getSelectedKeyId2();
        }
    }

    DO(envdata_parser.parse(input.getData(), input.getSize()));
    has_content = (envdata_parser.getEncryptedContentInfo().encryptedContent.ptr != nullptr);
    if (has_content && !options.noDecrypt) {
        DO(output.open(json_object_get_object(joParams, "output"), envdata_parser.getEncryptedContentInfo().encryptedContent.lenBody, input));
    }

    DO_JSON(json_object_set_value(joResult, "content", json_value_init_object()));
    jo_content = json_object_get_object(joResult, "content");
    DO_JSON(json_object_set_string(jo_content, "type", envdata_parser.getEncryptedContentInfo().contentType.c_str()));
    if (options.returnEncryptedContent) {
        const Pkcs7::EncryptedContentInfo& econtent_info = envdata_parser.getEncryptedContentInfo();
        DO_JSON(json_object_set_value(joResult, "encryptedContent", json_value_init_object()));
        jo_econtent = json_object_get_object(joResult, "encryptedContent");
        if (has_content) {
            vector<uint8_t> octets;
            octets.reserve(econtent_info.encryptedContent.lenBody);
            DO(Der::portionsBer(econtent_info.encryptedContent, [&octets](const uint8_t* data, const size_t size) {
                octets.insert(octets.end(), data, data + size);
                return RET_OK;
            }));
            const CM_BYTEARRAY bytes = { octets.data(), octets.size() };
            DO(json_object_set_base64(jo_econtent, "bytes", (const ByteArray*)&bytes));
        }
        DO_JSON(json_object_set_string(jo_econtent, "algorithm", econtent_info.contentEncryptionAlgo.algorithm.c_str()));
        if (econtent_info.contentEncryptionAlgo.baParameters) {
            DO(json_object_set_base64(jo_econtent, "parameters", econtent_info.contentEncryptionAlgo.baParameters));
        }
    }
    DO_JSON(json_object_set_value(joResult, "recipientKeys", json_value_init_array()));
    ja_recipkeys = json_object_get_array(joResult, "recipientKeys");
    if (!envdata_parser.getUnprotectedAttrs().empty()) {
        DEBUG_OUTCON(printf("unprotectedAttrs, count: %zu\n", envdata_parser.getUnprotectedAttrs().size()));
        DO(result_set_list_unprattrs(joResult, "unprotectedAttrs", envdata_parser.getUnprotectedAttrs()));
    }

    {   //  Get originator certs
        vector<Cert::CerStore::AddedCerItem> added_ceritems;
        JSON_Array* ja_certs = nullptr;

        DO(cer_store->addCerts(
            Cert::NOT_TRUSTED,
            Cert::NOT_PERMANENT,
            envdata_parser.getOriginatorCerts(),
            added_ceritems
        ));

        DO_JSON(json_object_set_value(joResult, "originatorCertIds", json_value_init_array()));
        ja_certs = json_object_get_array(joResult, "originatorCertIds");
        for (auto& it : added_ceritems) {
            if (it.cerItem) {
                DO(json_array_append_base64(ja_certs, it.cerItem->getCertId()));
            }
        }
    }

    recipinfo_types = envdata_parser.getRecipientInfoTypes();
    for (size_t idx_recip = 0; idx_recip < recipinfo_types.size(); idx_recip++) {
        if (envdata_parser.getRecipientInfoTypes()[idx_recip] == RecipientInfo_PR_kari) {
            Pkcs7::EnvelopedDataParser::KeyAgreeRecipientInfo kar_info;
            Cert::CerItem* cer_originator = nullptr;
            const ByteArray* rba_originatorspki = nullptr;
            string s_kdfalgo, s_keywrapalgo;

            DO(envdata_parser.parseKeyAgreeRecipientInfo(idx_recip, kar_info));

            DO(get_originator_spki(
                *cer_store,
                kar_info,
                expected_certs,
                &rba_originatorspki,
                &cer_originator
            ));
            if (cer_originator) {
                DO(json_object_set_base64(joResult, "originatorCertId", cer_originator->getCertId()));
            }

            DO(parse_keyencryption_algo(kar_info.getKeyEncryptionAlgorithm(), s_kdfalgo, s_keywrapalgo));

            const vector<Pkcs7::RecipientEncryptedKey>& recip_ekeys = kar_info.getRecipientEncryptedKeys();
            DEBUG_OUTCON(printf("kar_info.getRecipientEncryptedKeys(), count: %zu\n", recip_ekeys.size()));
            for (const auto& it : recip_ekeys) {
                Pkcs7::EnvelopedDataParser::KeyAgreeRecipientIdentifier kar_id;
                Cert::CerItem* cer_recipient = nullptr;
                SmartBA sba_recipekeyid;

                DO(kar_id.parse(it.baRid));

                DO(get_recipekeyid(
                    *cer_store,
                    kar_id,
                    expected_certs,
                    &sba_recipekeyid,
                    &cer_recipient
                ));

                DO_JSON(json_array_append_value(ja_recipkeys, json_value_init_object()));
                DO(result_recipientkey_to_json(
                    json_array_get_object(ja_recipkeys, idx_recipkey++),
                    kar_id,
                    cer_recipient
                ));

                if (equal_recipekeyid(sba_recipekeyid.get(), rba_keyids[0], rba_keyids[1])) {
                    if (!options.noDecrypt) {
                        if (!is_decrypted && rba_originatorspki) {
                            DO(storage->keyDhUnwrapKey(
                                s_kdfalgo,
                                s_keywrapalgo,
                                rba_originatorspki,
                                kar_info.getUkm(),
                                it.baEncryptedKey,
                                &sba_sessionkey
                            ));
                            DEBUG_OUTCON(printf("storage->keyDhUnwrapKey(), vba_SessionKeys, hex: "); ba_print(stdout, sba_sessionkey.get()));

                            DO(use_sessionkey(options, envdata_parser, sba_sessionkey.get(), joResult, output));
                            is_decrypted = true;
                        }
                    }
                    DO(json_object_set_hex(joResult, "recipientKeyId", sba_recipekeyid.get()));
                }
            }
        }
        else if (envdata_parser.getRecipientInfoTypes()[idx_recip] == RecipientInfo_PR_ktri) {
            Pkcs7::EnvelopedDataParser::KeyTransRecipientInfo ktr_info;
            SmartBA sba_recipkeyid;

            DO(envdata_parser.parseKeyTransRecipientInfo(idx_recip, ktr_info));

            DO_JSON(json_array_append_value(ja_recipkeys, json_value_init_object()));
            DO(get_ktri_recipient(
                *cer_store,
                ktr_info,
                expected_certs,
                json_array_get_object(ja_recipkeys, idx_recipkey++),
                &sba_recipkeyid
            ));

            if (!sba_recipkeyid.empty() && equal_recipekeyid(sba_recipkeyid.get(), rba_keyids[0], rba_keyids[1])) {
                if (!options.noDecrypt && !is_decrypted) {
                    SmartBA sba_algid;
                    DO(Util::encodeAlgorithmIdentifier(
                        ktr_info.keyEncryptionAlgorithm.algorithm,
                        ktr_info.keyEncryptionAlgorithm.baParameters,
                        &sba_algid
                    ));
                    sba_sessionkey.clear();
                    DO(storage->keyDecrypt(sba_algid.get(), ktr_info.baEncryptedKey, &sba_sessionkey));

                    DO(use_sessionkey(options, envdata_parser, sba_sessionkey.get(), joResult, output));
                    is_decrypted = true;
                }
                DO(json_object_set_hex(joResult, "recipientKeyId", sba_recipkeyid.get()));
            }
        }
        else if (envdata_parser.getRecipientInfoTypes()[idx_recip] == RecipientInfo_PR_ori) {
            //  KEMRecipientInfo (RFC 9629). OtherRecipientInfo of another type is skipped
            Pkcs7::EnvelopedDataParser::KemRecipientInfo kemr_info;
            SmartBA sba_recipkeyid;

            ret = envdata_parser.parseKemRecipientInfo(idx_recip, kemr_info);
            if (ret == RET_UAPKI_NOT_SUPPORTED) {
                ret = RET_OK;
                continue;
            }
            DO(ret);

            DO_JSON(json_array_append_value(ja_recipkeys, json_value_init_object()));
            DO(get_ktri_recipient(
                *cer_store,
                kemr_info,
                expected_certs,
                json_array_get_object(ja_recipkeys, idx_recipkey++),
                &sba_recipkeyid
            ));

            if (!sba_recipkeyid.empty() && equal_recipekeyid(sba_recipkeyid.get(), rba_keyids[0], rba_keyids[1])) {
                if (!options.noDecrypt && !is_decrypted) {
                    SmartBA sba_kdf, sba_kem, sba_wrap;
                    DO(Util::encodeAlgorithmIdentifier(kemr_info.kem.algorithm, kemr_info.kem.baParameters, &sba_kem));
                    DO(Util::encodeAlgorithmIdentifier(kemr_info.kdf.algorithm, kemr_info.kdf.baParameters, &sba_kdf));
                    DO(Util::encodeAlgorithmIdentifier(
                        kemr_info.keyEncryptionAlgorithm.algorithm,
                        kemr_info.keyEncryptionAlgorithm.baParameters,
                        &sba_wrap
                    ));
                    sba_sessionkey.clear();
                    DO(storage->keyKemUnwrapKey(
                        sba_kem.get(),
                        kemr_info.baKemCt,
                        sba_kdf.get(),
                        sba_wrap.get(),
                        kemr_info.kekLength,
                        kemr_info.baUkm,
                        kemr_info.baEncryptedKey,
                        &sba_sessionkey
                    ));

                    DO(use_sessionkey(options, envdata_parser, sba_sessionkey.get(), joResult, output));
                    is_decrypted = true;
                }
                DO(json_object_set_hex(joResult, "recipientKeyId", sba_recipkeyid.get()));
            }
        }
    }

    DO(expected_certs.toJson(joResult, "expectedCerts"));

    if (!options.noDecrypt && has_content) {
        if (!is_decrypted) {
            SET_ERROR(expected_certs.isPresent() ? RET_UAPKI_CERT_NOT_FOUND : RET_UAPKI_OTHER_RECIPIENT);
        }
        //  The file of the envelope may be replaced with the content: it is closed before that
        input.close();
        DO(output.finish(jo_content));
    }

cleanup:
    return ret;
}
