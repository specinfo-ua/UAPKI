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

#ifndef UAPKI_NS_ENVELOPEDDATA_HELPER_H
#define UAPKI_NS_ENVELOPEDDATA_HELPER_H


#include "der-helper.h"
#include "uapki-ns.h"
#include "oids.h"
#include "uapkif.h"
#include <vector>


namespace UapkiNS {

namespace Pkcs7 {

    struct EncryptedContentInfo {
        std::string contentType;
        AlgorithmIdentifier
                    contentEncryptionAlgo;
        //  Where it lies in the envelope: an OCTET STRING, primitive or constructed (see Der::portionsBer).
        //  ptr is nullptr if the envelope has no encrypted content
        Der::Element
                    encryptedContent;
    };  //  end struct EncryptedContentInfo

    struct RecipientEncryptedKey {
        ByteArray* baRid;
        ByteArray* baEncryptedKey;

        RecipientEncryptedKey (void)
            : baRid(nullptr), baEncryptedKey(nullptr) {}
        ~RecipientEncryptedKey (void) {
            ba_free(baRid);
            ba_free(baEncryptedKey);
        }
    };  //  end struct RecipientEncryptedKey

    class EnvelopedDataBuilder {
        class RecipientInfoBase {
            const RecipientInfo_PR
                        m_RecipInfoType;

        public:
            RecipientInfoBase (
                const RecipientInfo_PR iRecipInfoType
            );
            ~RecipientInfoBase (void);

            RecipientInfo_PR getRecipientInfoType (void) const {
                return m_RecipInfoType;
            }

        };  //  end class RecipientInfoBase

        EnvelopedData_t*
                    m_EnvData;
        std::vector<RecipientInfoBase*>
                    m_RecipientInfos;

    public:
        class KeyAgreeRecipientInfo : public RecipientInfoBase {
            KeyAgreeRecipientInfo_t*
                        m_RefKari;

        public:
            KeyAgreeRecipientInfo (
                KeyAgreeRecipientInfo_t* iRefKari
            );
            ~KeyAgreeRecipientInfo (void);

            int setVersion (
                const uint32_t version = 3u
            );
            int setOriginatorByIssuerAndSN (
                const ByteArray* baIssuerAndSN
            );
            int setOriginatorBySubjectKeyId (
                const ByteArray* baSubjectKeyId
            );
            int setOriginatorByPublicKey (
                const UapkiNS::AlgorithmIdentifier& aidOriginator,
                const ByteArray* baPublicKey
            );
            int setOriginatorByPublicKey (
                const ByteArray* baSPKI
            );
            int setUkm (
                const ByteArray* baUkm
            );
            int setKeyEncryptionAlgorithm (
                const UapkiNS::AlgorithmIdentifier& aidKeyEncryptionAlgoId
            );
            int addRecipientEncryptedKey (
                const RecipientEncryptedKey& recipEncryptedKey
            );
            int addRecipientEncryptedKeyByIssuerAndSN (
                const ByteArray* baIssuerAndSN,
                const ByteArray* baEncryptedKey
            );
            int addRecipientEncryptedKeyByRecipientKeyId (
                const ByteArray* baSubjectKeyId,
                const ByteArray* baEncryptedKey,
                const uint64_t date = 0,
                const ByteArray* baOtherKeyAttribute = nullptr
            );

        };  //  end class KeyAgreeRecipientInfo

    public:
        EnvelopedDataBuilder (void);
        ~EnvelopedDataBuilder (void);

        int init (
            const uint32_t version
        );
        int addOriginatorCert (
            const ByteArray* baCertEncoded
        );
        int addOriginatorCrl (
            const ByteArray* baCrlEncoded
        );
        int setVersion (
            const uint32_t version
        );
        int addRecipientInfo (
            const RecipientInfo_PR recipInfoType
        );
        //  KeyTransRecipientInfo of the version 0: the recipient by issuerAndSerialNumber (RFC 5652, 6.2.1)
        int addKeyTransRecipientInfo (
            const ByteArray* baIssuerAndSN,
            const UapkiNS::AlgorithmIdentifier& aidKeyEncryptionAlgoId,
            const ByteArray* baEncryptedKey
        );
        //  KEMRecipientInfo (RFC 9629, 3) in OtherRecipientInfo with the type id-ori-kem: the recipient by
        //  issuerAndSerialNumber, no ukm. The structure has no generated code: its DER is written here
        int addKemRecipientInfo (
            const ByteArray* baIssuerAndSN,
            const UapkiNS::AlgorithmIdentifier& aidKem,
            const ByteArray* baKemCt,
            const UapkiNS::AlgorithmIdentifier& aidKdf,
            const size_t kekLength,
            const UapkiNS::AlgorithmIdentifier& aidWrap,
            const ByteArray* baEncryptedKey
        );
        KeyAgreeRecipientInfo* getKeyAgreeRecipientInfo (
            const size_t index = 0
        ) const;
        int setEncryptedContentInfo (
            const std::string& contentType,
            const UapkiNS::AlgorithmIdentifier& aidContentEncryptionAlgoId
        );
        int addUnprotectedAttr (const UapkiNS::Attribute& unprotectedAttrs);

        //  The envelope is header || encrypted content of lenContent bytes || tail: the content is not held here.
        //  Without the content (hasContent is false) the field encryptedContent is absent
        int encode (
            const bool hasContent,
            const size_t lenContent,
            std::vector<uint8_t>& header,
            std::vector<uint8_t>& tail
        );

    };  //  end class EnvelopedDataBuilder

    class EnvelopedDataParser {
        EnvelopedData_t*
                    m_EnvData;
        uint32_t    m_Version;
        struct OriginatorInfo {
            VectorBA    certs;
            VectorBA    crls;
        }           m_OriginatorInfo;
        std::vector<RecipientInfo_PR>
                    m_RecipientInfoTypes;
        EncryptedContentInfo
                    m_EncryptedContentInfo;
        std::vector<UapkiNS::Attribute>
                    m_UnprotectedAttrs;

    public:
        class KeyAgreeRecipientIdentifier {
            KeyAgreeRecipientIdentifier_t*
                        m_KarId;
        public:
            KeyAgreeRecipientIdentifier (void);
            ~KeyAgreeRecipientIdentifier (void);

            KeyAgreeRecipientIdentifier_PR getType (void) const;
            int parse (
                const ByteArray* baEncoded
            );
            int toIssuerAndSN (
                ByteArray** baIssuerAndSN
            ) const;
            int toIssuerAndSN (
                ByteArray** baIssuer,
                ByteArray** baSerialNumber
            ) const;
            int toRecipientKeyId (
                ByteArray** baSubjectKeyId
            ) const;
            int toRecipientKeyId (
                ByteArray** baSubjectKeyId,
                uint64_t& date,
                ByteArray** baOtherKeyAttribute
            ) const;

        };  //  end class KeyAgreeRecipientIdentifier

        class KeyAgreeRecipientInfo {
            uint32_t    m_Version;
            OriginatorIdentifierOrKey_PR
                        m_OriginatorType;
            ByteArray*  m_BaOriginator;
            ByteArray*  m_BaUkm;
            AlgorithmIdentifier
                        m_KeyEncryptionAlgorithm;
            std::vector<RecipientEncryptedKey>
                        m_RecipientEncryptedKeys;

        public:
            KeyAgreeRecipientInfo (void);
            ~KeyAgreeRecipientInfo (void);

            int parse (const KeyAgreeRecipientInfo_t& kari);

            uint32_t getVersion (void) const {
                return m_Version;
            }
            OriginatorIdentifierOrKey_PR getOriginatorType (void) const {
                return m_OriginatorType;
            }
            const ByteArray* getOriginator (void) const {
                return m_BaOriginator;
            }
            const ByteArray* getUkm (void) const {
                return m_BaUkm;
            }
            const AlgorithmIdentifier& getKeyEncryptionAlgorithm (void) const {
                return m_KeyEncryptionAlgorithm;
            }
            const std::vector<RecipientEncryptedKey>& getRecipientEncryptedKeys (void) const {
                return m_RecipientEncryptedKeys;
            }

        public:
            static int parseOriginator (
                const OriginatorIdentifierOrKey_t& originatorIdOrKey,
                ByteArray** baEncodedOriginator
            );

        };  //  end class KeyAgreeRecipientInfo

        struct KeyTransRecipientInfo {
            uint32_t    version;
            RecipientIdentifier_PR
                        ridType;
            ByteArray*  baIssuer;
            ByteArray*  baSerialNumber;
            ByteArray*  baSubjectKeyId;
            AlgorithmIdentifier
                        keyEncryptionAlgorithm;
            ByteArray*  baEncryptedKey;

            KeyTransRecipientInfo (void)
                : version(0), ridType(RecipientIdentifier_PR_NOTHING), baIssuer(nullptr), baSerialNumber(nullptr)
                , baSubjectKeyId(nullptr), baEncryptedKey(nullptr) {}
            ~KeyTransRecipientInfo (void) {
                ba_free(baIssuer);
                ba_free(baSerialNumber);
                ba_free(baSubjectKeyId);
                ba_free(baEncryptedKey);
            }
        };  //  end struct KeyTransRecipientInfo

        //  KEMRecipientInfo (RFC 9629, 3): version, rid and encryptedKey are as in KeyTransRecipientInfo,
        //  keyEncryptionAlgorithm is its field wrap
        struct KemRecipientInfo : public KeyTransRecipientInfo {
            AlgorithmIdentifier
                        kem;
            ByteArray*  baKemCt;
            AlgorithmIdentifier
                        kdf;
            size_t      kekLength;
            ByteArray*  baUkm;

            KemRecipientInfo (void)
                : baKemCt(nullptr), kekLength(0), baUkm(nullptr) {}
            ~KemRecipientInfo (void) {
                ba_free(baKemCt);
                ba_free(baUkm);
            }
        };  //  end struct KemRecipientInfo

    public:
        EnvelopedDataParser (void);
        ~EnvelopedDataParser (void);

        //  DER or BER. The encrypted content is not copied: encoded has to be in its place while it is read
        int parse (
            const uint8_t* encoded,
            const size_t len
        );
        int parseKeyAgreeRecipientInfo (
            const size_t index,
            KeyAgreeRecipientInfo& kari
        );
        int parseKeyTransRecipientInfo (
            const size_t index,
            KeyTransRecipientInfo& ktri
        );
        //  RET_UAPKI_NOT_SUPPORTED for OtherRecipientInfo of another type
        int parseKemRecipientInfo (
            const size_t index,
            KemRecipientInfo& kemri
        );

        uint32_t getVersion (void) const {
            return m_Version;
        }
        const VectorBA& getOriginatorCerts (void) const {
            return m_OriginatorInfo.certs;
        }
        VectorBA& getOriginatorCerts (void) {
            return m_OriginatorInfo.certs;
        }
        const VectorBA& getOriginatorCrls (void) const {
            return m_OriginatorInfo.crls;
        }
        VectorBA& getOriginatorCrls (void) {
            return m_OriginatorInfo.crls;
        }
        const std::vector<RecipientInfo_PR>& getRecipientInfoTypes (void) const {
            return m_RecipientInfoTypes;
        }
        const EncryptedContentInfo& getEncryptedContentInfo (void) const {
            return m_EncryptedContentInfo;
        }
        const std::vector<UapkiNS::Attribute>& getUnprotectedAttrs (void) const {
            return m_UnprotectedAttrs;
        }

    public:
        static int parseEncryptedContentInfo (
            const EncryptedContentInfo_t& encryptedContentInfo,
            EncryptedContentInfo& parsedECI
        );
        static int parseOriginatorInfo (
            const OriginatorInfo_t& originatorInfo,
            OriginatorInfo& parsedOriginatorInfo
        );
        static int parseUnprotectedAttrs (
            const Attributes_t* attrs,
            std::vector<UapkiNS::Attribute>& parsedAttrs
        );

    };  //  end class EnvelopedDataParser

}   //  end namespace Pkcs7

}   //  end namespace UapkiNS

#endif
