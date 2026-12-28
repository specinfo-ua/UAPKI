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

#ifndef CRYPTOKI_STORAGE_H
#define CRYPTOKI_STORAGE_H


#include "byte-array.h"
#include "cm-api.h"
#include "cm-errors.h"
#include "cryptoki-helper.h"
#include "hash.h"
#include "pkcs11.h"
#include <string>
#include <vector>


class CryptokiStorage
{
public:
    enum class KeyAlgo : uint32_t {
        UNDEFINED   = 0,
        //  Asym-key
        DSTU        = 1,
        ECDSA       = 2,
        RSA         = 3,
        //  Sym-key
        AES         = 4,
        GOST28147   = 5,
        KALYNA      = 6,
        //  Asym-key, the identifier of the key names its parameter set (NamedKey)
        EDDSA       = 7,    //  Ed25519, Ed448
        PQ_SIGN     = 8,    //  ML-DSA, SLH-DSA, DSTU 9212
        PQ_KEM      = 9,    //  ML-KEM, DSTU 8961
        XDH         = 10,   //  X25519, X448
    };  //  end enum KeyAlgo

    //  A key whose identifier is the mechanism of the provider and names the parameter set; the key has no
    //  parameterId. EdDSA, X25519 and X448 (RFC 8410): CKA_EC_PARAMS is the identifier. ML-DSA, SLH-DSA, ML-KEM (PKCS #11 3.2),
    //  DSTU 9212 "Vershyna" and DSTU 8961 "Skelya" (the mechanisms of the vendor): CKA_PARAMETER_SET
    struct NamedKey {
        const char* oid;
        const char* name;
        KeyAlgo     keyAlgo;
        CK_KEY_TYPE keyType;
        CK_MECHANISM_TYPE
                    genMechType;
        CK_MECHANISM_TYPE
                    mechType;
        CK_ULONG    parameterSet;

        //  A key of a KEM, X25519 or X448 does not sign
        bool isSignKey (void) const {
            return (keyAlgo == KeyAlgo::EDDSA) || (keyAlgo == KeyAlgo::PQ_SIGN);
        }
        //  RFC 8410: CKA_EC_PARAMS in place of CKA_PARAMETER_SET
        static bool hasEcParams (const KeyAlgo keyAlgo) {
            return (keyAlgo == KeyAlgo::EDDSA) || (keyAlgo == KeyAlgo::XDH);
        }
    };  //  end struct NamedKey

    struct GenerateKeyFlags {
        bool keyAgreement;
        GenerateKeyFlags (void)
            : keyAgreement(false)
        {}
    };  //  end struct GenerateKeyFlags

    struct DeriveWrapKeyParams {
        //  DerivedKey
        CK_EC_KDF_TYPE
                    kdf;
        CK_MECHANISM_TYPE
                    deriveMechType;
        CK_KEY_TYPE deriveKeyType;
        //  WrappedKey/UnwrappedKey
        CK_KEY_TYPE wrapKeyType;
        CK_MECHANISM_TYPE
                    wrapMechType;
    };  //  end struct DeriveWrapKeyParams

    struct PublicParams {
        //  EC-params
        Cryptoki::Buffer
                    ecParams;
        Cryptoki::Buffer
                    ecPoint;
        //  RSA-params
        Cryptoki::Buffer
                    rsaModulus;
        Cryptoki::Buffer
                    rsaExponent;
        Cryptoki::Buffer
                    rsaPublicKey;
        //  The public key of a NamedKey, as it is in SubjectPublicKeyInfo
        Cryptoki::Buffer
                    publicKey;

        void reset (void) {
            ecParams.clear();
            ecPoint.clear();
            rsaModulus.clear();
            rsaExponent.clear();
            rsaPublicKey.clear();
            publicKey.clear();
        }
    };  //  end struct PublicParams

    //  The confirmation a key needs before each of its operations (CKA_ALWAYS_AUTHENTICATE). BUTTON: the button of
    //  the token has to be held; BUTTON_EACH: a new press for every operation; CONFIRM: the token does not tell how
    enum class Presence : uint32_t {
        NONE        = 0,
        CONFIRM     = 1,
        BUTTON      = 2,
        BUTTON_EACH = 3
    };  //  end enum Presence

    struct KeyInfo {
        KeyAlgo     keyAlgo;
        Presence    presence;
        Cryptoki::Buffer
                    id;             // id equal ID-KeyPair, id not equal keyId
        Cryptoki::Buffer
                    keyId;
        Cryptoki::Buffer
                    keyId2;         // only for DSTU-key
        CK_BYTE     pivSlot;        // 0x9A, 0x9C, 0x9D, 0x9E (CKA_SIS_PIV_SLOT); 0 - not in a PIV slot
        CK_KEY_TYPE keyType;
        CK_MECHANISM_TYPE
                    mechType;
        PublicParams
                    publicParams;
        std::string mechanismId;
        std::string parameterId;
        std::string label;
        std::vector<std::string>
                    signAlgo;
        CK_OBJECT_HANDLE
                    hPrivateKey;    // the object handle will possible be not actual
        CK_OBJECT_HANDLE
                    hPublicKey;     // the object handle will possible be not actual

        KeyInfo (void);
        ~KeyInfo (void);

        bool equalKeyId (
            const uint8_t* bufKeyId,
            const size_t lenKeyId
        ) const;
        bool equalPublicKey (
            const uint8_t* bufPublicKey,
            const size_t lenPublicKey
        ) const;
        bool isPresent (void) const;
        void reset (void);

    };  //  end struct KeyInfo

    class Password : public std::string {
    public:
        ~Password (void);

        void reset (void);
        void set (
            const char* pass
        );

    };  //  end class Password

    struct SupportedKeyDeriveAlgos {
        bool        dstu;
        bool        dstuCofactor;
    };  //  end struct SupportedKeyDeriveAlgos

    struct SupportedKeyParams {
        std::vector<uint32_t>
                    dstuCurves,
                    ecdsaCurves,
                    rsaKeySizes;
        //  The identifiers of the NamedKey the token has both mechanisms of
        std::vector<std::string>
                    namedKeys;
    };  //  end struct SupportedKeyParams

    struct SupportedKeyWrapAlgos {
        bool        gost28147wrap;
        bool        kalyna256wrap;
    };  //  end struct SupportedKeyWrapAlgos

    struct SupportedSignAlgos {
        std::vector<std::string>
                    dstu,
                    ecdsa,
                    rsa;
    };  //  end struct SupportedSignAlgos

private:
    Cryptoki::Session
                m_Session;
    std::string m_StorageId;
    bool        m_ReadOnly;
    SupportedKeyDeriveAlgos
                m_SupportedKeyDeriveAlgos;
    SupportedKeyParams
                m_SupportedKeyParams;
    SupportedSignAlgos
                m_SupportedSignAlgos;
    SupportedKeyWrapAlgos
                m_SupportedKeyWrapAlgos;
    Cryptoki::TokenInfo
                m_TokenInfo;
    KeyInfo     m_SelectedKey;
    Password    m_PasswordRwSession;

public:
    CryptokiStorage (
        Cryptoki::Helper& iHelper
    );
    ~CryptokiStorage (void);

    CM_ERROR open (
        const CK_SLOT_ID slotId,
        const bool readOnly,
        const std::string& storageId
    );
    //  A crypto module by its address (Session::open); RET_CM_INVALID_PARAMETER - the string is not an address
    CM_ERROR open (
        const std::string& address,
        const bool readOnly,
        const std::string& storageId
    );
    CM_ERROR login (
        const CK_USER_TYPE userType,
        const CK_CHAR_PTR pin
    );
    CM_ERROR logout (void);
    CM_ERROR close (void);

    CM_ERROR addCert (
        const bool isToken,
        const bool isPrivate,
        const Cryptoki::Buffer& bufCertEncoded,
        const Cryptoki::Buffer& bufId,
        const std::string& label,
        const std::vector<CK_ATTRIBUTE>& attrs,
        CK_OBJECT_HANDLE& hObject
    );
    CM_ERROR addData (
        const bool isToken,
        const bool isPrivate,
        const bool isModifiable,
        const Cryptoki::Buffer& bufData,
        const std::string& label,
        const std::string& application,
        const std::vector<CK_ATTRIBUTE>& attrs,
        CK_OBJECT_HANDLE& hObject
    );
    CM_ERROR buildGenKeyPairParams (
        KeyInfo& keyInfo
    ) const;
    CM_ERROR changePassword (
        const char* newPassword
    );
    CM_ERROR deleteFile (
        const CK_OBJECT_HANDLE hObject
    );
    CM_ERROR deleteKey (
        const KeyInfo& keyInfo
    );
    CM_ERROR findCerts (
        const bool isPrivate,
        const std::string& application,
        std::vector<CK_OBJECT_HANDLE>& objCerts
    );
    CM_ERROR findCertsInData (
        const bool isPrivate,
        const std::string& application,
        std::vector<CK_OBJECT_HANDLE>& objCerts
    );
    CM_ERROR findFiles (
        const bool isPrivate,
        const CK_OBJECT_CLASS objType,
        std::vector<CK_OBJECT_HANDLE>& objFiles
    );
    CM_ERROR findKeyPairs (
        std::vector<KeyInfo>& keyInfos
    );
    CM_ERROR findObjects (
        const std::vector<CK_ATTRIBUTE>& findObjAttrs,
        std::vector<CK_OBJECT_HANDLE>& objects
    );
    CM_ERROR generateKeyPair (
        const GenerateKeyFlags& flags,
        KeyInfo& keyInfo
    );
    //  The certificate of a key of a PIV slot, into its slot. The slot holds one certificate: the new one takes the
    //  place of the old one, which is written back when the token does not take the new one
    CM_ERROR writePivCert (
        const KeyInfo& keyInfo,
        const Cryptoki::Buffer& bufCertEncoded
    );
    //  The button of the token right now, for a key with Presence::BUTTON or BUTTON_EACH: pressed - it is being
    //  pressed; ready - the key will sign now (BUTTON_EACH: this press is not yet used by an operation)
    CM_ERROR getButtonState (
        const KeyInfo& keyInfo,
        bool& pressed,
        bool& ready
    );
    //  Writes a key pair to the token from PKCS #8 PrivateKeyInfo (not encrypted) - what the export of a key from
    //  a file storage gives: DSTU 4145, ECDSA and RSA keys. keyInfo: label on entry; the handles of the pair on return
    CM_ERROR importKeyPair (
        const ByteArray* baPrivateKeyInfo,
        const GenerateKeyFlags& flags,
        KeyInfo& keyInfo
    );
    CM_ERROR getKeyInfo (
        const CK_OBJECT_HANDLE hObject,
        KeyInfo& keyInfo
    );
    CM_ERROR randomBytes (
        CM_BYTEARRAY* baBuffer
    );
    CM_ERROR readFile (
        const CK_OBJECT_HANDLE hObject,
        CM_BYTEARRAY** baData
    );
    CM_ERROR readFile (
        const CK_OBJECT_HANDLE hObject,
        Cryptoki::Buffer& bufData
    );
    void selectKey (
        const KeyInfo& keyInfo = KeyInfo()
    );
    const char* signAlgoByDefault (
        const KeyInfo& keyInfo
    ) const;
    //  Signatures of the data, or of their ready hashes (cm_key_sign_buffers_f), in the same order: all or none
    CM_ERROR sign (
        const KeyInfo& keyInfo,
        const std::string& signAlgo,    //  Parameter signAlgo must be contains oid-string
        const CM_BYTEARRAY* baSignAlgoParams,
        const CM_SIGN_TYPE type,
        const uint32_t count,
        const CM_BYTEARRAY** abaData,
        CM_BYTEARRAY*** abaSignatures
    );
    CM_ERROR dhWrapKey (
        const KeyInfo& keyInfo,
        bool isStaticKey,
        const char* oidDhKdf,
        const char* oidWrapAlgo,
        const size_t count,
        const CM_BYTEARRAY** abaSpkis,
        const CM_BYTEARRAY** abaSessionKeys,
        CM_BYTEARRAY*** abaSalts,
        CM_BYTEARRAY*** abaWrappedKeys
    );
    //  Decryption of a key by an RSA key: rsaEncryption (CKM_RSA_PKCS) or id-RSAES-OAEP (CKM_RSA_PKCS_OAEP)
    CM_ERROR decrypt (
        const KeyInfo& keyInfo,
        const CM_BYTEARRAY* baAlgorithmIdentifier,
        const CM_BYTEARRAY* baSource,
        CM_BYTEARRAY** baDest
    );
    //  The key wrapped for a key of a KEM (cm_key_kem_unwrap_key_f): C_DecapsulateKey, the KDF and the key unwrap
    //  are done here
    CM_ERROR kemUnwrapKey (
        const KeyInfo& keyInfo,
        const CM_BYTEARRAY* baKem,
        const CM_BYTEARRAY* baKemCt,
        const CM_BYTEARRAY* baKdf,
        const CM_BYTEARRAY* baWrap,
        const uint32_t kekLength,
        const CM_BYTEARRAY* baUkm,
        const CM_BYTEARRAY* baWrappedKey,
        CM_BYTEARRAY** baSessionKey
    );
    CM_ERROR dhUnwrapKey (
        const KeyInfo& keyInfo,
        const char* oidDhKdf,
        const char* oidWrapAlgo,
        const size_t count,
        const CM_BYTEARRAY** abaSpkis,
        const CM_BYTEARRAY** abaSalts,
        const CM_BYTEARRAY** abaWrappedKeys,
        CM_BYTEARRAY*** abaSessionKeys
    );

public:
    Cryptoki::Session& getSession (void) {
        return m_Session;
    }
    const std::string& getStorageId (void) const {
        return m_StorageId;
    }
    const SupportedKeyDeriveAlgos& getSupportedKeyDeriveAlgos (void) const {
        return m_SupportedKeyDeriveAlgos;
    }
    const SupportedKeyParams& getSupportedKeyParams (void) const {
        return m_SupportedKeyParams;
    }
    const SupportedKeyWrapAlgos& getSupportedKeyWrapAlgos (void) const {
        return m_SupportedKeyWrapAlgos;
    }
    const SupportedSignAlgos& getSupportedSignAlgos (void) const {
        return m_SupportedSignAlgos;
    }
    const Cryptoki::TokenInfo& getTokenInfo (void) const {
        return m_TokenInfo;
    }
    bool isAuthorized (void) const {
        return m_Session.isAuthorized();
    }
    bool isOpened (void) const {
        return m_Session.isOpened();
    }
    bool isReadOnly (void) const {
        return m_ReadOnly;
    }
    KeyInfo& selectedKey (void) {
        return m_SelectedKey;
    }

private:
    //  C_DecapsulateKey: the shared secret is a session key object, its value is read and the object is destroyed
    CM_ERROR decapsulate (
        const KeyInfo& keyInfo,
        const CM_BYTEARRAY* baAlgorithmIdentifier,
        const CM_BYTEARRAY* baKemCt,
        Cryptoki::Buffer& bufSecret
    );
    //  A key in the slot keyInfo.pivSlot: the token gives it its label and CKA_ID, the slot says what it can do
    CM_ERROR generatePivKeyPair (
        KeyInfo& keyInfo
    );
    CM_ERROR generateNamedKeyPair (
        KeyInfo& keyInfo
    );
    CM_ERROR getKeyInfoNamed (
        KeyInfo& keyInfo
    );
    CM_ERROR getDerivedKey (
        const KeyInfo& keyInfo,
        const DeriveWrapKeyParams& dwkParams,
        const CM_BYTEARRAY* baSpki,
        const CM_BYTEARRAY* baSalt,
        CK_OBJECT_HANDLE& hDerivedKey
    );
    CM_ERROR getDerivedKeyDstuRaw (
        const KeyInfo& keyInfo,
        const DeriveWrapKeyParams& dwkParams,
        const CM_BYTEARRAY* baSpki,
        Cryptoki::Buffer& bufSharedSecret
    );
    CM_ERROR getDomainParameters (void);
    CM_ERROR getKeyInfoDstu (
        KeyInfo& keyInfo
    );
    CM_ERROR getKeyInfoEcdsa (
        KeyInfo& keyInfo
    );
    CM_ERROR getKeyInfoRsa (
        KeyInfo& keyInfo
    );
    CM_ERROR getSupportedMechanisms (
        const CK_SLOT_ID slotId
    );
    //  What is known of the token without a session: the information and the mechanisms
    CM_ERROR readToken (
        const CK_SLOT_ID slotId
    );
    CM_ERROR getUnwrappedKey (
        const CK_OBJECT_HANDLE hDerivedKey,
        const DeriveWrapKeyParams& dwkParams,
        const CM_BYTEARRAY* baWrappedKey,
        Cryptoki::Buffer& bufUnwrappedKey
    );
    CM_ERROR getWrappedKey (
        const CK_OBJECT_HANDLE hDerivedKey,
        const DeriveWrapKeyParams& dwkParams,
        const CM_BYTEARRAY* baSessionKey,
        Cryptoki::Buffer& bufWrappedKey
    );

    CM_ERROR unwrapKeyDstuRaw (
        const KeyInfo& keyInfo,
        const DeriveWrapKeyParams& dwkParams,
        const CM_BYTEARRAY* baSpki,
        const char* oidDhKdf,
        const char* oidWrapAlgo,
        const CM_BYTEARRAY* baSalt,
        const CM_BYTEARRAY* baWrappedKey,
        Cryptoki::Buffer& bufSessionKey
    );
    //  ECDH with the ANSI X9.63 KDF and a key wrap mode (RFC 5753) for a key on a NIST curve
    CM_ERROR unwrapKeyEcdh (
        const KeyInfo& keyInfo,
        const bool withCofactor,
        const char* oidDhKdf,
        const char* oidWrapAlgo,
        const CM_BYTEARRAY* baSpki,
        const CM_BYTEARRAY* baUkm,
        const CM_BYTEARRAY* baWrappedKey,
        Cryptoki::Buffer& bufSessionKey
    );
    CM_ERROR unwrapKeyOnToken (
        const KeyInfo& keyInfo,
        const DeriveWrapKeyParams& dwkParams,
        const CM_BYTEARRAY* baSpki,
        const CM_BYTEARRAY* baSalt,
        const CM_BYTEARRAY* baWrappedKey,
        Cryptoki::Buffer& bufSessionKey
    );

public:
    static bool bufferFromBa (
        const ByteArray* ba,
        Cryptoki::Buffer& buf
    );
    static ByteArray* bufferToBa (
        const Cryptoki::Buffer& buf
    );
    static bool cmpBuffers (
        const Cryptoki::Buffer& bufA,
        const Cryptoki::Buffer& bufB
    );
    static bool cmpBuffers (
        const Cryptoki::Buffer& bufA,
        const uint8_t* pBufB,
        const size_t lenBufB
    );
    static bool strToUint32 (
        const char* str,
        uint32_t& value
    );
    static bool strToUint32 (
        const std::string& str,
        uint32_t& value
    );

public:
    static CM_ERROR calcKeyId (
        const HashAlg hashAlg,
        const Cryptoki::Buffer& bufPublicKey,
        Cryptoki::Buffer& bufKeyId
    );
    static bool decodeDstuParams (
        const Cryptoki::Buffer& bufEcParams,
        std::string& namedCurve
    );
    static bool decodeEcdsaParams (
        const Cryptoki::Buffer& bufEcParams,
        std::string& namedCurve
    );
    static bool encodeDstuParams (
        const std::string& namedCurve,
        Cryptoki::Buffer& bufEncoded
    );
    static bool encodeEcdsaParams (
        const std::string& namedCurve,
        Cryptoki::Buffer& bufEncoded
    );
    static bool encodeEcdsaSignvalue (
        const Cryptoki::Buffer& bufSignvalue,
        CM_BYTEARRAY** baEncoded
    );
    static bool encodeRsaPublicKey (
        const Cryptoki::Buffer& bufModulus,
        const Cryptoki::Buffer& bufPublicExponent,
        Cryptoki::Buffer& bufEncoded
    );
    static CM_ERROR getAlgorithmIdentifier (
        const KeyInfo& keyInfo,
        ByteArray** baEncoded
    );
    static CM_ERROR getPublicKey (
        const KeyInfo& keyInfo,
        ByteArray** baPubkey
    );
    //  nullptr for an identifier that is not of a NamedKey
    static const NamedKey* namedKey (
        const std::string& oid
    );
    static HashAlg hashAlgBySignAlgo (
        const KeyInfo& keyInfo,
        const std::string& signAlgo,
        const CM_BYTEARRAY* baSignAlgoParams = nullptr
    );
    static CM_ERROR toCmError (
        const CK_RV ckRetValue
    );

    static const uint8_t DER_ASN1_NULL[2];
    static const uint8_t DKE_DEFAULT_SBOX[64];
    static const uint8_t DER_OID_NIST_P256[10];
    static const uint8_t DER_OID_NIST_P384[7];
    static const uint8_t DER_OID_NIST_P521[7];

};  //  end class CryptokiStorage


#endif
