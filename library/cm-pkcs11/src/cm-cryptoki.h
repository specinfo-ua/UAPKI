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

#ifndef CM_CRYPTOKI_H
#define CM_CRYPTOKI_H


#include "cryptoki-storage.h"
#include "cryptoki-helper.h"
#include "hash.h"
#include "parson.h"
#include "uapki-ns.h"
#include <string>


enum class CryptokiProviderId : uint32_t {
    UNDEFINED = 0,
    SIS_P11,
    AVEST_KEY,
    AVTOR_STOKEN33X,
    IIT_ALMAZ1C,
    IIT_GRYADA,
    SOFTHSM2,
    UNKNOWN = 100
};  //  end enum class CryptokiProviderId


class CmCryptoki
{
    struct ProviderParams {
        bool        ekuDevice;
        bool        pkAttestate;
        bool        subjectKeyId;
    };  //  end struct ProviderParams

    struct CryptokiProvider {
        CryptokiProviderId
                    id;
        std::string libName;
        ProviderParams
                    params;
        Cryptoki::Helper
                    helper;

        CryptokiProvider (void)
            : id(CryptokiProviderId::UNDEFINED)
            , params(ProviderParams{false, false, false})
        {}
    };  //  end struct CryptokiProvider

    struct DetectedStorage {
        CryptokiProvider*
                    pCkProvider;
        std::string storageId;
        CK_SLOT_ID  slotId;
        Cryptoki::TokenInfo
                    tokenInfo;

        const std::string& moduleName (void) const {
            return pCkProvider->libName;
        }

        DetectedStorage (
            CryptokiProvider* iCkProvider = nullptr,
            const std::string& iStorageId = std::string{},
            const CK_SLOT_ID iSlotId = (CK_SLOT_ID) - 1,
            const Cryptoki::TokenInfo& iTokenInfo = Cryptoki::TokenInfo{}
        )
            : pCkProvider(iCkProvider)
            , storageId(iStorageId)
            , slotId(iSlotId)
            , tokenInfo(iTokenInfo)
        {}

    };  //  end struct DetectedStorage

    std::vector<CryptokiProvider>
                m_CryptokiProviders;
    std::vector<DetectedStorage>
                m_DetectedStorages;
    //  Lifecycle of the process-wide provider instance (see the contract in cm-api.h):
    //  how many consumers hold it and with which configuration it was created. Kept
    //  INSIDE the heap instance on purpose: a namespace-scope std::string would be
    //  destroyed on the provider's DLL_PROCESS_DETACH, while a consumer's static
    //  destructor may still call provider_deinit() later, at process exit.
    size_t      m_RefCount = 1;
    std::string m_InitParams;

public:
    class SessionContext {
        CryptokiStorage
                    m_Storage;
        CryptokiProviderId
                    m_ProviderId;
        std::string m_ModuleName;
        ProviderParams
                    m_ProviderParams;
        CM_KEY_API  m_KeyApi;
        //  data for sign-init/update/final: the algorithm and the data collected until they are signed
        UapkiNS::AlgorithmIdentifier
                    m_SignAlgo;
        std::vector<uint8_t>
                    m_SignData;

    public:
        SessionContext (
            CryptokiProvider& refCkProvider
        );
        ~SessionContext (void);

        const CM_KEY_API* getKeyApi (void) const {
            return &m_KeyApi;
        }
        CryptokiProviderId getProviderId (void) const {
            return m_ProviderId;
        }
        const std::string& getModuleName (void) const {
            return m_ModuleName;
        }
        const ProviderParams getProviderParams (void) const {
            return m_ProviderParams;
        }
        CryptokiStorage& getStorage (void) {
            return m_Storage;
        }

        void assignSessionApi (
            CM_SESSION_API& session
        );
        void resetLongSign (void);
        UapkiNS::AlgorithmIdentifier& signAlgo (void) {
            return m_SignAlgo;
        }
        std::vector<uint8_t>& signData (void) {
            return m_SignData;
        }

    private:
        void assignKeyApi (void);

    };  //  end class SessionContext

public:
    CmCryptoki (void);
    ~CmCryptoki (void);

    CM_ERROR init (
        JSON_Object* joParams
    );
    void setInitParams (const std::string& params) {
        m_InitParams = params;
    }
    bool isSameInitParams (const std::string& params) const {
        return (m_InitParams == params);
    }
    void addRef (void) {
        m_RefCount++;
    }
    size_t release (void) {
        return (m_RefCount > 0) ? --m_RefCount : 0;
    }

private:
    //  A storage is named by the serial number of the token, or with the library that has it:
    //  "sisp11://3100011"; with a library of SPECINFOSYSTEMS also by the address of a crypto module and the number
    //  of its partition: "sisp11://10.0.0.5:3"
    struct StorageName {
        std::string module;     //  empty - any library
        std::string name;
        StorageName (
            const std::string& storageId
        );
    };  //  end struct StorageName

    size_t detectStorages (void);
    DetectedStorage* foundStorage (
        const StorageName& storageName
    );
    //  The storage with its present information; the libraries are asked for their slots when it is not known
    CM_ERROR findStorage (
        const StorageName& storageName,
        DetectedStorage** detectedStorage
    );
    CryptokiProvider* providerByName (
        const std::string& moduleName
    );
    //  By the address of a crypto module. RET_CM_INVALID_PARAMETER - the name is not an address, or the library of it
    //  does not open by an address
    CM_ERROR openAddress (
        const StorageName& storageName,
        const bool readOnly,
        SessionContext** sessionContext
    );

public:
    CM_ERROR listStorages (
        CM_JSON_PCHAR* jsonList
    );
    CM_ERROR storageInfo (
        const char* storageId,
        CM_JSON_PCHAR* jsonInfo
    );
    CM_ERROR open (
        const char* storageId,
        uint32_t openMode,
        const CM_JSON_PCHAR openParams,
        CM_SESSION_API** session
    );
    CM_ERROR close (
        CM_SESSION_API* session
    );

public:
    static std::string bufferToHex (
        const ByteArray* ba,
        const bool lowerCase
    );
    static std::string bufferToHex (
        const Cryptoki::Buffer& buf,
        const bool lowerCase
    );

    static CryptokiProviderId cryptokiProviderIdByModel(
        const Cryptoki::TokenInfo& tokenInfo
    );

    static CM_ERROR getKeyAttestate (
        CryptokiStorage& storage,
        const CryptokiStorage::KeyInfo& keyInfo,
        Cryptoki::Buffer& buf
    );

    static CM_ERROR deviceInfoToJson (
        const Cryptoki::TokenInfo& tokenInfo,
        const std::string& moduleName,
        JSON_Object* joResult,
        const bool isBasic
    );
    static CM_ERROR keyInfoToJson (
        const CryptokiStorage::KeyInfo& keyInfo,
        JSON_Object* joResult
    );
    static const char* presenceToStr (
        const CryptokiStorage::Presence presence
    );
    static CM_ERROR listMechanismsToJson (
        const CryptokiStorage& storage,
        JSON_Array* jaMechanisms
    );
    static CM_ERROR mechanismParamsToJson (
        const CryptokiStorage& storage,
        const char* mechanismId,
        CM_JSON_PCHAR* jsonResult
    );
    //  The information about the provider with "modules" - the Cryptoki libraries of the parameters of the provider:
    //  the name, whether it is loaded and initialized, and what the library tells about itself (C_GetInfo)
    CM_ERROR providerInfoWithModules (
        CM_JSON_PCHAR* jsonResult
    );
    static CM_ERROR providerInfoToJson (
        CM_JSON_PCHAR* jsonResult
    );
    static CM_ERROR sessionInfoToJson (
        const CryptokiStorage& storage,
        const std::string& moduleName,
        CM_JSON_PCHAR* jsonResult
    );

public:
    static const uint32_t CM_SESSION_API_V1 = 1;

};  //  end class CmCryptoki


#endif
