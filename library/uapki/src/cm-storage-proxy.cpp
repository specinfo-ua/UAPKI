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

#define FILE_MARKER "uapki/cm-storage-proxy.cpp"

#include "cm-storage-proxy.h"
#include "cm-providers.h"
#include "oid-utils.h"
#include "parson-helper.h"
#include "uapki-errors.h"
#include "uapki-ns-verify.h"
#include <stdio.h>


#define DEBUG_OUTCON(expression)
#ifndef DEBUG_OUTCON
#define DEBUG_OUTCON(expression) expression
#endif


using namespace std;


CmStorageProxy::CmStorageProxy (
        shared_ptr<UapkiNS::CmProvider> provider
)
    : m_Provider(std::move(provider))
    , m_IsAuthorizedSession(false)
    , m_Session(nullptr)
    , m_SelectedKey(nullptr)
{
    DEBUG_OUTCON(puts("CmStorageProxy::CmStorageProxy()"));
}

CmStorageProxy::~CmStorageProxy (void)
{
    DEBUG_OUTCON(puts("CmStorageProxy::~CmStorageProxy()"));
    if (isOpenedStorage()) {
        storageClose();
    }
}

void CmStorageProxy::cmFree (
        void* block
)
{
    m_Provider->blockFree(block);
}

void CmStorageProxy::cmbaFree (
        CM_BYTEARRAY* ba
)
{
    m_Provider->baFree(ba);
}

void CmStorageProxy::arrayCmbaFree (
        const uint32_t count,
        CM_BYTEARRAY** arrayBa
)
{
    if (!arrayBa) return;

    for (uint32_t i = 0; i < count; i++) {
        cmbaFree(arrayBa[i]);
        arrayBa[i] = nullptr;
    }
    //  a provider may hand out a non-null (calloc(0)) array for an empty list
    cmFree(arrayBa);
}

int CmStorageProxy::storageOpen (
        const string& storageId,
        const CM_OPEN_MODE openMode,
        const string& openParams
)
{
    const int ret = m_Provider->storageOpen(storageId, openMode, openParams, &m_Session);
    m_IsAuthorizedSession = (ret == RET_OK);
    return ret;
}

int CmStorageProxy::storageClose (void)
{
    int ret = RET_OK;
    if (isAuthorizedSession()) {
        ret = sessionLogout();
    }
    if (isOpenedStorage()) {
        ret = m_Provider->storageClose(m_Session);
        m_Session = nullptr;
        DEBUG_OUTCON(puts("CmStorageProxy::storageClose, storage is cloded"));
    }
    return ret;
}

int CmStorageProxy::sessionInfo (
        string& outInfo
)
{
    CM_JSON_PCHAR json_sesinfo = nullptr;
    const int ret = (int)m_Session->info(m_Session, &json_sesinfo);
    if ((ret == RET_OK) && json_sesinfo) {
        outInfo = string((char*)json_sesinfo);
        cmFree(json_sesinfo);
    }
    return ret;
}

int CmStorageProxy::sessionMechanismParameters (
        const string& mechanismId,
        string& parameterIds
)
{
    CM_JSON_PCHAR json_paramids = nullptr;
    const int ret = (int)m_Session->mechanismParameters(m_Session, (CM_UTF8_CHAR*)mechanismId.c_str(), &json_paramids);
    if ((ret == RET_OK) && json_paramids) {
        parameterIds = string((char*)json_paramids);
        cmFree(json_paramids);
    }
    return ret;
}

int CmStorageProxy::sessionLogin (
        const char* password,
        const void* reserved
)
{
    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;

    const int ret = (int)m_Session->login(m_Session, (const CM_UTF8_CHAR*)password, reserved);
    DEBUG_OUTCON(printf("CmStorageProxy::sessionLogin, ret: %d\n", ret));
    return ret;
}

int CmStorageProxy::sessionLogout (void)
{
    int ret = RET_OK;

    deselectKey();
    if (isAuthorizedSession()) {
        ret = (int)m_Session->logout(m_Session);
        m_IsAuthorizedSession = false;
        DEBUG_OUTCON(puts("CmStorageProxy::storageClose, authorized session is reset"));
    }
    return ret;
}

int CmStorageProxy::sessionCreateKey (
        const string& keyParam
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->createKey) return RET_UAPKI_NOT_SUPPORTED;

    m_SelectedKeySignAlgos.clear();
    const int ret = (int)m_Session->createKey(m_Session, (CM_JSON_PCHAR)keyParam.c_str(), &m_SelectedKey);
    return ret;
}

int CmStorageProxy::sessionDeleteKey (
        const ByteArray* baKeyId,
        const bool deleteRelatedObjects
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->deleteKey) return RET_UAPKI_NOT_SUPPORTED;

    const int ret = (int)m_Session->deleteKey(m_Session, (CM_BYTEARRAY*)baKeyId, deleteRelatedObjects);
    return ret;
}

int CmStorageProxy::sessionImportKey (
        const ByteArray* baP8container,
        const char* password,
        const string& keyParam
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->importKey) return RET_UAPKI_NOT_SUPPORTED;
    if (!baP8container) return RET_UAPKI_INVALID_PARAMETER;

    m_SelectedKeySignAlgos.clear();
    const int ret = (int)m_Session->importKey(
        m_Session,
        (const CM_BYTEARRAY*) baP8container,
        (const CM_UTF8_CHAR*) password,
        (CM_JSON_PCHAR)keyParam.c_str(),
        &m_SelectedKey
    );
    return ret;
}

int CmStorageProxy::sessionListKeys (
        vector<ByteArray*>& vbaKeyIds
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->listKeys) return RET_UAPKI_NOT_SUPPORTED;

    uint32_t cnt_keys = 0;
    CM_BYTEARRAY** cmba_keyids = nullptr;
    const int ret = (int)m_Session->listKeys(m_Session, &cnt_keys, &cmba_keyids, nullptr);
    if (ret != RET_OK) return ret;

    vbaKeyIds.resize(cnt_keys);
    for (uint32_t i = 0; i < cnt_keys; i++) {
        vbaKeyIds[i] = ba_copy_with_alloc((const ByteArray*)cmba_keyids[i], 0, 0);
    }
    arrayCmbaFree(cnt_keys, cmba_keyids);
    return ret;
}

int CmStorageProxy::sessionListKeys (
        vector<ByteArray*>& vbaKeyIds,
        string& infoKeys
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->listKeys) return RET_UAPKI_NOT_SUPPORTED;

    uint32_t cnt_keys = 0;
    CM_BYTEARRAY** cmba_keyids = nullptr;
    CM_JSON_PCHAR json_keysinfo = nullptr;
    const int ret = (int)m_Session->listKeys(m_Session, &cnt_keys, &cmba_keyids, &json_keysinfo);
    if (ret != RET_OK) return ret;

    vbaKeyIds.resize(cnt_keys);
    for (uint32_t i = 0; i < cnt_keys; i++) {
        vbaKeyIds[i] = ba_copy_with_alloc((const ByteArray*)cmba_keyids[i], 0, 0);
    }
    arrayCmbaFree(cnt_keys, cmba_keyids);

    if (json_keysinfo) {
        infoKeys = string((char*)json_keysinfo);
        cmFree(json_keysinfo);
    }
    return ret;
}

int CmStorageProxy::sessionSelectKey (
        const ByteArray* baKeyId
)
{
    lock_guard<mutex> lock(m_Mutex);

    deselectKey();
    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->selectKey) return RET_UAPKI_NOT_SUPPORTED;

    const int ret = (int)m_Session->selectKey(m_Session, (const CM_BYTEARRAY*)baKeyId, &m_SelectedKey);
    return ret;
}

int CmStorageProxy::sessionAddCertificate (
        const ByteArray* baCert
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->addCertificate) return RET_UAPKI_NOT_SUPPORTED;
    if (!baCert) return RET_UAPKI_INVALID_PARAMETER;

    const int ret = (int)m_Session->addCertificate(m_Session, (const CM_BYTEARRAY*)baCert);
    return ret;
}

int CmStorageProxy::sessionDeleteCertificate (
        const ByteArray* baCertId
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->deleteCertificate) return RET_UAPKI_NOT_SUPPORTED;

    const int ret = (int)m_Session->deleteCertificate(m_Session, (const CM_BYTEARRAY*)baCertId);
    return ret;
}

int CmStorageProxy::sessionGetCertificates (
        vector<ByteArray*>& vbaCerts,
        size_t* cntNotRead
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->getCertificates) return RET_UAPKI_NOT_SUPPORTED;

    uint32_t cnt_certs = 0;
    CM_BYTEARRAY** cmba_certs = nullptr;
    const int ret = (int)m_Session->getCertificates(m_Session, &cnt_certs, &cmba_certs);
    if (ret != RET_OK) return ret;

    //  An empty item (nullptr) is a certificate that the provider did not read
    size_t cnt_notread = 0;
    vbaCerts.reserve(cnt_certs);
    for (uint32_t i = 0; cmba_certs && (i < cnt_certs); i++) {
        ByteArray* ba_cert = cmba_certs[i] ? ba_copy_with_alloc((const ByteArray*)cmba_certs[i], 0, 0) : nullptr;
        if (ba_cert) {
            vbaCerts.push_back(ba_cert);
        }
        else {
            cnt_notread++;
        }
    }
    if (cntNotRead) {
        *cntNotRead = cnt_notread;
    }
    arrayCmbaFree(cnt_certs, cmba_certs);
    return ret;
}

int CmStorageProxy::sessionChangePassword (
        const char* newPassword
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->changePassword) return RET_UAPKI_NOT_SUPPORTED;

    const int ret = (int)m_Session->changePassword(m_Session, (const CM_UTF8_CHAR*)newPassword);
    return ret;
}

int CmStorageProxy::sessionRandomBytes (
        ByteArray* baBuffer
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_Session->randomBytes) return RET_UAPKI_NOT_SUPPORTED;
    if (!baBuffer) return RET_UAPKI_INVALID_PARAMETER;

    const int ret = (int)m_Session->randomBytes(m_Session, (CM_BYTEARRAY*)baBuffer);
    return ret;
}

int CmStorageProxy::keyGetInfo (
        string& keyInfo,
        ByteArray** baKeyId
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->getInfo) return RET_UAPKI_NOT_SUPPORTED;

    CM_JSON_PCHAR json_keyinfo = nullptr;
    CM_BYTEARRAY* cmba_keyid = nullptr;
    const int ret = (int)m_SelectedKey->getInfo(m_Session, &json_keyinfo, (baKeyId) ? &cmba_keyid : nullptr);
    if (ret == RET_OK) {
        if (json_keyinfo) {
            keyInfo = string((char*)json_keyinfo);
        }
        if (baKeyId && cmba_keyid) {
            *baKeyId = ba_copy_with_alloc((const ByteArray*)cmba_keyid, 0, 0);
        }
    }
    cmFree(json_keyinfo);
    cmbaFree(cmba_keyid);
    return ret;
}

int CmStorageProxy::keyGetInfo (
        ByteArray** baKeyId
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->getInfo) return RET_UAPKI_NOT_SUPPORTED;
    if (!baKeyId) return RET_UAPKI_INVALID_PARAMETER;

    CM_BYTEARRAY* cmba_keyid = nullptr;
    const int ret = (int)m_SelectedKey->getInfo(m_Session, nullptr, &cmba_keyid);
    if (ret == RET_OK) {
        *baKeyId = ba_copy_with_alloc((const ByteArray*)cmba_keyid, 0, 0);
    }
    cmbaFree(cmba_keyid);
    return ret;
}

int CmStorageProxy::keyExport (
        ByteArray** baPrivateKeyInfo
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->exportKey) return RET_UAPKI_NOT_SUPPORTED;
    if (!baPrivateKeyInfo) return RET_UAPKI_INVALID_PARAMETER;

    CM_BYTEARRAY* cmba_key = nullptr;
    const int ret = (int)m_SelectedKey->exportKey(m_Session, nullptr, &cmba_key);
    if (ret == RET_OK) {
        *baPrivateKeyInfo = ba_copy_with_alloc((const ByteArray*)cmba_key, 0, 0);
    }
    if (cmba_key) {
        //  The copy of the provider is wiped before it is given back
        (void)ba_set((ByteArray*)cmba_key, 0);
    }
    cmbaFree(cmba_key);
    return (ret == RET_OK && !*baPrivateKeyInfo) ? RET_UAPKI_GENERAL_ERROR : ret;
}

int CmStorageProxy::keyGetState (
        string& keyState
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    //  getState is in the table of the key since the version 2 of the interface
    if ((m_SelectedKey->version < 2) || !m_SelectedKey->getState) return RET_UAPKI_NOT_SUPPORTED;

    CM_JSON_PCHAR json_keystate = nullptr;
    const int ret = (int)m_SelectedKey->getState(m_Session, &json_keystate);
    if ((ret == RET_OK) && json_keystate) {
        keyState = string((char*)json_keystate);
    }
    cmFree(json_keystate);
    return ret;
}

int CmStorageProxy::keyGetInfo (
        string& keyInfo
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->getInfo) return RET_UAPKI_NOT_SUPPORTED;

    CM_JSON_PCHAR json_keyinfo = nullptr;
    const int ret = (int)m_SelectedKey->getInfo(m_Session, &json_keyinfo, nullptr);
    if (ret == RET_OK) {
        if (json_keyinfo) {
            keyInfo = string((char*)json_keyinfo);
        }
    }
    cmFree(json_keyinfo);
    return ret;
}

//  Перелік signAlgo залежить лише від обраного ключа: провайдер опитується один раз після SELECT_KEY,
//  далі SIGN обходиться без keyGetInfo (для HSM це окремий запит до токена).
int CmStorageProxy::keyGetSignAlgos (
        vector<string>& signAlgos
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;

    if (m_SelectedKeySignAlgos.empty()) {
        if (!m_SelectedKey->getInfo) return RET_UAPKI_NOT_SUPPORTED;

        CM_JSON_PCHAR json_keyinfo = nullptr;
        const int ret = (int)m_SelectedKey->getInfo(m_Session, &json_keyinfo, nullptr);
        if (ret != RET_OK) {
            cmFree(json_keyinfo);
            return ret;
        }

        ParsonHelper json;
        const bool is_parsed = json_keyinfo && json.parse((const char*)json_keyinfo, false);
        cmFree(json_keyinfo);
        if (!is_parsed) return RET_UAPKI_INVALID_JSON_FORMAT;

        JSON_Array* ja_signalgos = json.getArray("signAlgo");
        for (size_t i = 0; i < json_array_get_count(ja_signalgos); i++) {
            const string s = ParsonHelper::jsonArrayGetString(ja_signalgos, i);
            if (!s.empty()) {
                m_SelectedKeySignAlgos.push_back(s);
            }
        }
    }

    signAlgos = m_SelectedKeySignAlgos;
    return RET_OK;
}

int CmStorageProxy::keyGetPublicKey (
        ByteArray** baAlgoId,
        ByteArray** baPublicKey
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->getPublicKey) return RET_UAPKI_NOT_SUPPORTED;

    CM_BYTEARRAY* cmba_algo = nullptr;
    CM_BYTEARRAY* cmba_publickey = nullptr;
    const int ret = (int)m_SelectedKey->getPublicKey(m_Session, &cmba_algo, &cmba_publickey);
    if (ret == RET_OK) {
        if (baAlgoId) {
            *baAlgoId = ba_copy_with_alloc((const ByteArray*)cmba_algo, 0, 0);
        }
        if (baPublicKey) {
            *baPublicKey = ba_copy_with_alloc((const ByteArray*)cmba_publickey, 0, 0);
        }
    }
    cmbaFree(cmba_algo);
    cmbaFree(cmba_publickey);
    return ret;
}

int CmStorageProxy::keyInitUsage (
        void* param
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->initKeyUsage) return RET_UAPKI_NOT_SUPPORTED;

    const int ret = (int)m_SelectedKey->initKeyUsage(m_Session, param);
    return ret;
}

int CmStorageProxy::keySetOtp (
        const char* otp
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->setOtp) return RET_UAPKI_NOT_SUPPORTED;

    const int ret = (int)m_SelectedKey->setOtp(m_Session, (const CM_UTF8_CHAR*)otp);
    return ret;
}

int CmStorageProxy::keySign (
        const string& signAlgo,
        const ByteArray* baSignAlgoParams,
        const CM_SIGN_TYPE type,
        const vector<const ByteArray*>& abaData,
        vector<ByteArray*>& vbaSignatures
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (abaData.empty()) return RET_UAPKI_INVALID_PARAMETER;

    //  signBuffers is in the table of the key since the version 3 of the interface
    CM_BYTEARRAY** cmba_signatures = nullptr;
    const int ret = ((m_SelectedKey->version >= 3) && m_SelectedKey->signBuffers)
        ? (int)m_SelectedKey->signBuffers(
            m_Session,
            (const CM_UTF8_CHAR*)signAlgo.c_str(),
            (const CM_BYTEARRAY*)baSignAlgoParams,
            type,
            (uint32_t)abaData.size(),
            (const CM_BYTEARRAY**)abaData.data(),
            &cmba_signatures
        )
        : keySignHashes(signAlgo, baSignAlgoParams, type, abaData, &cmba_signatures);
    if (ret == RET_OK) {
        vbaSignatures.resize(abaData.size());
        for (size_t i = 0; i < vbaSignatures.size(); i++) {
            vbaSignatures[i] = ba_copy_with_alloc((const ByteArray*)cmba_signatures[i], 0, 0);
        }
        arrayCmbaFree((uint32_t)vbaSignatures.size(), cmba_signatures);
    }
    return ret;
}

int CmStorageProxy::keySignHashes (
        const string& signAlgo,
        const ByteArray* baSignAlgoParams,
        const CM_SIGN_TYPE type,
        const vector<const ByteArray*>& abaData,
        CM_BYTEARRAY*** abaSignatures
)
{
    if (!m_SelectedKey->sign) return RET_UAPKI_NOT_SUPPORTED;

    vector<const ByteArray*> aba_hashes = abaData;
    UapkiNS::VectorBA vba_hashes;
    if (type == SIGN_TYPE_DATA) {
        if (signature_signs_message(signAlgo.c_str())) return RET_UAPKI_NOT_SUPPORTED;

        HashAlg hash_alg = hash_from_oid(signAlgo.c_str());
        if (signature_from_oid(signAlgo.c_str()) == SIGN_RSA_PSS) {
            //  RSASSA-PSS: the hash is in the parameters of the signature algorithm (RFC 4055, 3.1)
            size_t salt_len = 0;
            const int ret = UapkiNS::Verify::rsaPssParamsDecode(baSignAlgoParams, hash_alg, salt_len);
            if (ret != RET_OK) return ret;
        }
        if (hash_alg == HASH_ALG_UNDEFINED) return RET_UAPKI_UNSUPPORTED_ALG;

        vba_hashes.resize(abaData.size());
        for (size_t i = 0; i < abaData.size(); i++) {
            const int ret = ::hash(hash_alg, abaData[i], &vba_hashes[i]);
            if (ret != RET_OK) return ret;
            aba_hashes[i] = vba_hashes[i];
        }
    }

    return (int)m_SelectedKey->sign(
        m_Session,
        (const CM_UTF8_CHAR*)signAlgo.c_str(),
        (const CM_BYTEARRAY*)baSignAlgoParams,
        (uint32_t)aba_hashes.size(),
        (const CM_BYTEARRAY**)aba_hashes.data(),
        abaSignatures
    );
}

int CmStorageProxy::keyAddCertificate (
        const ByteArray* baCert
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->addCertificate) return RET_UAPKI_NOT_SUPPORTED;
    if (!baCert) return RET_UAPKI_INVALID_PARAMETER;

    const int ret = (int)m_SelectedKey->addCertificate(m_Session, (const CM_BYTEARRAY*)baCert);
    return ret;
}

int CmStorageProxy::keyGetCertificates (
        vector<ByteArray*>& vbaCerts
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->getCertificates) return RET_UAPKI_NOT_SUPPORTED;

    uint32_t cnt_certs = 0;
    CM_BYTEARRAY** cmba_certs = nullptr;
    const int ret = (int)m_SelectedKey->getCertificates(m_Session, &cnt_certs, &cmba_certs);
    if (ret != RET_OK) return ret;

    vbaCerts.resize(cnt_certs);
    for (uint32_t i = 0; i < cnt_certs; i++) {
        vbaCerts[i] = ba_copy_with_alloc((const ByteArray*)cmba_certs[i], 0, 0);
    }
    arrayCmbaFree(cnt_certs, cmba_certs);
    return ret;
}

int CmStorageProxy::keyGetCsr (
        const string& signAlgo,
        const ByteArray* baSignAlgoParams,
        const ByteArray* baSubject,
        const ByteArray* baAttributes,
        ByteArray** baCsr
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->getCsr) return RET_UAPKI_NOT_SUPPORTED;
    if (!baCsr) return RET_UAPKI_INVALID_PARAMETER;

    const int ret = (int)m_SelectedKey->getCsr(m_Session,
        (const CM_UTF8_CHAR*)signAlgo.c_str(),
        (const CM_BYTEARRAY*)baSignAlgoParams,
        (const CM_BYTEARRAY*)baSubject,
        (const CM_BYTEARRAY*)baAttributes,
        (CM_BYTEARRAY**)baCsr
    );
    return ret;
}

int CmStorageProxy::keyDhWrapKey (
        const string& kdfOid,
        const string& wrapAlgOid,
        const ByteArray* baSPKI,
        const ByteArray* baSessionKey,
        ByteArray** baSalt,
        ByteArray** baWrappedKey
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->dhWrapKey) return RET_UAPKI_NOT_SUPPORTED;
    if (
        kdfOid.empty() || wrapAlgOid.empty() ||
        !baSPKI || !baSessionKey || !baWrappedKey
    ) return RET_UAPKI_INVALID_PARAMETER;

    vector<const ByteArray*> aba_spkis, aba_sessionkeys;
    aba_spkis.push_back(baSPKI);
    aba_sessionkeys.push_back(baSessionKey);

    CM_BYTEARRAY** cmba_salts = nullptr;
    CM_BYTEARRAY** cmba_wrappedkeys = nullptr;
    int ret = m_SelectedKey->dhWrapKey(m_Session,
        (const CM_UTF8_CHAR*)kdfOid.c_str(),
        (const CM_UTF8_CHAR*)wrapAlgOid.c_str(),
        1,
        (const CM_BYTEARRAY**)aba_spkis.data(),
        (const CM_BYTEARRAY**)aba_sessionkeys.data(),
        (baSalt) ? &cmba_salts : nullptr,
        &cmba_wrappedkeys
    );
    if (ret == RET_OK) {
        ByteArray* ba_salt = nullptr;
        ByteArray* ba_wrappedkey = nullptr;
        if (cmba_salts) {
            ba_salt = ba_copy_with_alloc((const ByteArray*)cmba_salts[0], 0, 0);
            arrayCmbaFree(1, cmba_salts);
        }
        ba_wrappedkey = ba_copy_with_alloc((const ByteArray*)cmba_wrappedkeys[0], 0, 0);
        arrayCmbaFree(1, cmba_wrappedkeys);

        if ((baSalt && !ba_salt) || !ba_wrappedkey) {
            ret = RET_UAPKI_GENERAL_ERROR;
        }
        else {
            if (baSalt) {
                *baSalt = ba_salt;
            }
            ba_salt = nullptr;
            *baWrappedKey = ba_wrappedkey;
            ba_wrappedkey = nullptr;
        }
        ba_free(ba_salt);
        ba_free(ba_wrappedkey);
    }
    return ret;
}

int CmStorageProxy::keyDhWrapKey (
        const string& kdfOid,
        const string& wrapAlgOid,
        const vector<ByteArray*>& vbaSPKIs,
        const vector<ByteArray*>& vbaSessionKeys,
        vector<ByteArray*>* vbaSalts,
        vector<ByteArray*>& vbaWrappedKeys
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->dhWrapKey) return RET_UAPKI_NOT_SUPPORTED;
    if (
        kdfOid.empty() || wrapAlgOid.empty() || vbaSPKIs.empty() ||
        (vbaSPKIs.size() != vbaSessionKeys.size())
    ) return RET_UAPKI_INVALID_PARAMETER;

    const uint32_t cnt_keys = (uint32_t)vbaSPKIs.size();
    CM_BYTEARRAY** cmba_salts = nullptr;
    CM_BYTEARRAY** cmba_wrappedkeys = nullptr;
    int ret = m_SelectedKey->dhWrapKey(m_Session,
        (const CM_UTF8_CHAR*)kdfOid.c_str(),
        (const CM_UTF8_CHAR*)wrapAlgOid.c_str(),
        cnt_keys,
        (const CM_BYTEARRAY**)vbaSPKIs.data(),
        (const CM_BYTEARRAY**)vbaSessionKeys.data(),
        (vbaSalts) ? &cmba_salts : nullptr,
        &cmba_wrappedkeys
    );
    if (ret != RET_OK) return ret;

    if (vbaSalts && cmba_salts) {
        vector<ByteArray*>& vba_salts = *vbaSalts;
        vba_salts.resize(cnt_keys);
        for (uint32_t i = 0; i < cnt_keys; i++) {
            vba_salts[i] = ba_copy_with_alloc((const ByteArray*)cmba_salts[i], 0, 0);
            if (!vba_salts[i]) {
                ret = RET_UAPKI_GENERAL_ERROR;
                break;
            }
        }
    }
    if (ret == RET_OK) {
        vbaWrappedKeys.resize(cnt_keys);
        for (uint32_t i = 0; i < cnt_keys; i++) {
            vbaWrappedKeys[i] = ba_copy_with_alloc((const ByteArray*)cmba_wrappedkeys[i], 0, 0);
            if (!vbaWrappedKeys[i]) {
                ret = RET_UAPKI_GENERAL_ERROR;
                break;
            }
        }
    }
    arrayCmbaFree(cnt_keys, cmba_salts);
    arrayCmbaFree(cnt_keys, cmba_wrappedkeys);
    if (ret != RET_OK) {
        if (vbaSalts) {
            vector<ByteArray*>& vba_salts = *vbaSalts;
            for (size_t i = 0; i < vba_salts.size(); i++) {
                ba_free(vba_salts[i]);
                vba_salts[i] = nullptr;
            }
            vba_salts.clear();
        }
        for (size_t i = 0; i < vbaWrappedKeys.size(); i++) {
            ba_free(vbaWrappedKeys[i]);
            vbaWrappedKeys[i] = nullptr;
        }
        vbaWrappedKeys.clear();
    }

    return ret;
}

int CmStorageProxy::keyDecrypt (
        const ByteArray* baAlgorithmIdentifier,
        const ByteArray* baEncryptedKey,
        ByteArray** baDecryptedKey
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->decrypt) return RET_UAPKI_NOT_SUPPORTED;
    if (!baAlgorithmIdentifier || !baEncryptedKey || !baDecryptedKey) return RET_UAPKI_INVALID_PARAMETER;

    CM_BYTEARRAY* cmba_decrypted = nullptr;
    const int ret = (int)m_SelectedKey->decrypt(
        m_Session,
        (const CM_BYTEARRAY*)baAlgorithmIdentifier,
        (const CM_BYTEARRAY*)baEncryptedKey,
        &cmba_decrypted
    );
    if (ret == RET_OK) {
        *baDecryptedKey = ba_copy_with_alloc((const ByteArray*)cmba_decrypted, 0, 0);
        cmbaFree(cmba_decrypted);
    }
    return ret;
}

int CmStorageProxy::keyKemUnwrapKey (
        const ByteArray* baKem,
        const ByteArray* baKemCt,
        const ByteArray* baKdf,
        const ByteArray* baWrap,
        const size_t kekLength,
        const ByteArray* baUkm,
        const ByteArray* baWrappedKey,
        ByteArray** baSessionKey
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    //  kemUnwrapKey is in the table of the key since the version 3 of the interface
    if ((m_SelectedKey->version < 3) || !m_SelectedKey->kemUnwrapKey) return RET_UAPKI_NOT_SUPPORTED;
    if (!baKem || !baKemCt || !baKdf || !baWrap || !baWrappedKey || !baSessionKey) return RET_UAPKI_INVALID_PARAMETER;

    CM_BYTEARRAY* cmba_seskey = nullptr;
    const int ret = (int)m_SelectedKey->kemUnwrapKey(
        m_Session,
        (const CM_BYTEARRAY*)baKem,
        (const CM_BYTEARRAY*)baKemCt,
        (const CM_BYTEARRAY*)baKdf,
        (const CM_BYTEARRAY*)baWrap,
        (uint32_t)kekLength,
        (const CM_BYTEARRAY*)baUkm,
        (const CM_BYTEARRAY*)baWrappedKey,
        &cmba_seskey
    );
    if (ret == RET_OK) {
        *baSessionKey = ba_copy_with_alloc((const ByteArray*)cmba_seskey, 0, 0);
        cmbaFree(cmba_seskey);
    }
    return ret;
}

int CmStorageProxy::keyDhUnwrapKey (
        const string& kdfOid,
        const string& wrapAlgOid,
        const ByteArray* baSPKI,
        const ByteArray* baSalt,
        const ByteArray* baWrappedKey,
        ByteArray** baSessionKey
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->dhUnwrapKey) return RET_UAPKI_NOT_SUPPORTED;
    if (
        kdfOid.empty() || wrapAlgOid.empty() ||
        !baSPKI || !baWrappedKey || !baSessionKey
    ) return RET_UAPKI_INVALID_PARAMETER;

    vector<const ByteArray*> aba_spkis, aba_salts, aba_wrappedkeys;
    aba_spkis.push_back(baSPKI);
    if (baSalt) {
        aba_salts.push_back(baSalt);
    }
    aba_wrappedkeys.push_back(baWrappedKey);
    CM_BYTEARRAY** cmba_seskeys = nullptr;
    const int ret =  m_SelectedKey->dhUnwrapKey(m_Session,
        (const CM_UTF8_CHAR*)kdfOid.c_str(),
        (const CM_UTF8_CHAR*)wrapAlgOid.c_str(),
        1,
        (const CM_BYTEARRAY**)aba_spkis.data(),
        (baSalt) ? ((const CM_BYTEARRAY**)aba_salts.data()) : nullptr,
        (const CM_BYTEARRAY**)aba_wrappedkeys.data(),
        &cmba_seskeys
    );
    if (ret == RET_OK) {
        *baSessionKey = ba_copy_with_alloc((const ByteArray*)cmba_seskeys[0], 0, 0);
        arrayCmbaFree(1, cmba_seskeys);
    }
    return ret;
}

int CmStorageProxy::keyDhUnwrapKey (
        const string& kdfOid,
        const string& wrapAlgOid,
        const vector<ByteArray*>& vbaSPKIs,
        const vector<ByteArray*>& vbaSalts,
        const vector<ByteArray*>& vbaWrappedKeys,
        vector<ByteArray*>& vbaSessionKeys
)
{
    lock_guard<mutex> lock(m_Mutex);

    if (!isOpenedStorage()) return RET_UAPKI_STORAGE_NOT_OPEN;
    if (!m_SelectedKey) return RET_UAPKI_KEY_NOT_SELECTED;
    if (!m_SelectedKey->dhUnwrapKey) return RET_UAPKI_NOT_SUPPORTED;
    if (
        kdfOid.empty() || wrapAlgOid.empty() || vbaSPKIs.empty() ||
        (vbaSPKIs.size() != vbaWrappedKeys.size())
    ) return RET_UAPKI_INVALID_PARAMETER;
    if (!vbaSalts.empty() && (vbaSPKIs.size() != vbaSalts.size())) return RET_UAPKI_INVALID_PARAMETER;

    const uint32_t cnt_keys = (uint32_t)vbaSPKIs.size();
    CM_BYTEARRAY** cmba_seskeys = nullptr;
    const int ret = m_SelectedKey->dhUnwrapKey(m_Session,
        (const CM_UTF8_CHAR*)kdfOid.c_str(),
        (const CM_UTF8_CHAR*)wrapAlgOid.c_str(),
        cnt_keys,
        (const CM_BYTEARRAY**)vbaSPKIs.data(),
        (!vbaSalts.empty()) ? ((const CM_BYTEARRAY**)vbaSalts.data()) : nullptr,
        (const CM_BYTEARRAY**)vbaWrappedKeys.data(),
        &cmba_seskeys
    );
    if (ret != RET_OK) return ret;

    vbaSessionKeys.resize(cnt_keys);
    for (uint32_t i = 0; i < cnt_keys; i++) {
        vbaSessionKeys[i] = ba_copy_with_alloc((const ByteArray*)cmba_seskeys[i], 0, 0);
    }
    arrayCmbaFree(cnt_keys, cmba_seskeys);
    return ret;
}

void CmStorageProxy::deselectKey (void)
{
    m_PairedCertId.clear();
    m_SelectedKeyId.clear();
    m_SelectedKeyId2.clear();
    m_SelectedKeySignAlgos.clear();
    m_SelectedKey = nullptr;
}

int CmStorageProxy::setPairedCertId (
        const ByteArray* baCertId
)
{
    m_PairedCertId.clear();
    if (baCertId) {
        if (!m_PairedCertId.set(ba_copy_with_alloc(baCertId, 0, 0))) {
            return RET_UAPKI_GENERAL_ERROR;
        }
    }
    return RET_OK;
}

int CmStorageProxy::setSelectedKeyId (
        const ByteArray* baKeyId,
        const ByteArray* baKeyId2
)
{
    m_SelectedKeyId.clear();
    m_SelectedKeyId2.clear();
    if (baKeyId) {
        if (!m_SelectedKeyId.set(ba_copy_with_alloc(baKeyId, 0, 0))) {
            return RET_UAPKI_GENERAL_ERROR;
        }
    }
    if (baKeyId2) {
        if (!m_SelectedKeyId2.set(ba_copy_with_alloc(baKeyId2, 0, 0))) {
            return RET_UAPKI_GENERAL_ERROR;
        }
    }
    return RET_OK;
}
