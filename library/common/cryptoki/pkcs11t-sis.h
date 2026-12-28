#ifndef _PKCS11T_SIS_H_
#define _PKCS11T_SIS_H_ 1

#define CKA_SIS_KEY_ATTESTATE                   (CKA_VENDOR_DEFINED + 0x53495301UL)
#define CKA_SIS_KEY_PRESENCE_DETECTION_START    (CKA_VENDOR_DEFINED + 0x53495302UL)
#define CKA_SIS_KEY_PRESENCE_DETECTION_FULL     (CKA_VENDOR_DEFINED + 0x53495303UL)
#define CKA_SIS_BUTTON_STATUS                   (CKA_VENDOR_DEFINED + 0x53495304UL)
#define CKA_SIS_PIV_SLOT                        (CKA_VENDOR_DEFINED + 0x53495305UL)

#define CK_SIS_INTERFACE_NAME   "Vendor SPECINFOSYSTEMS"

typedef struct CK_SIS_TOKEN_STATE {
    CK_ULONG ulPinTries;
    CK_ULONG ulPinTriesLeft;
    CK_BBOOL bPivPinSet;
    CK_ULONG ulPivPinTriesLeft;
} CK_SIS_TOKEN_STATE;

typedef CK_SIS_TOKEN_STATE CK_PTR CK_SIS_TOKEN_STATE_PTR;

#define CK_SIS_DATA_MESSAGE     1UL
#define CK_SIS_DATA_HASH        2UL
#define CK_SIS_DATA_MU          3UL

typedef struct CK_SIS_SIGN_DATA {
    CK_BYTE_PTR pData;
    CK_ULONG    ulDataLen;
} CK_SIS_SIGN_DATA;

typedef CK_SIS_SIGN_DATA CK_PTR CK_SIS_SIGN_DATA_PTR;

typedef struct CK_SIS_SIGNATURE {
    CK_BYTE_PTR pSignature;
    CK_ULONG    ulSignatureLen;
    CK_RV       rv;
} CK_SIS_SIGNATURE;

typedef CK_SIS_SIGNATURE CK_PTR CK_SIS_SIGNATURE_PTR;

typedef struct CK_SIS_FUNCTION_LIST {
    CK_VERSION version;
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_OpenSession)(CK_UTF8CHAR_PTR pAddress, CK_FLAGS flags, CK_SESSION_HANDLE_PTR phSession);
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_SignMulti)(CK_SESSION_HANDLE hSession, CK_MECHANISM_PTR pMechanism, CK_OBJECT_HANDLE hKey,
                                                      CK_ULONG ulDataType, CK_SIS_SIGN_DATA_PTR pData,
                                                      CK_SIS_SIGNATURE_PTR pSignatures, CK_ULONG ulCount);
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_InitToken)(CK_SLOT_ID slotID, CK_UTF8CHAR_PTR pSoPin, CK_ULONG ulSoPinLen,
                                                      CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen, CK_UTF8CHAR_PTR pLabel);
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_CreatePartition)(CK_UTF8CHAR_PTR pAddress, CK_UTF8CHAR_PTR pSoPin, CK_ULONG ulSoPinLen,
                                                            CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen, CK_UTF8CHAR_PTR pLabel);
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_DeletePartition)(CK_UTF8CHAR_PTR pAddress, CK_UTF8CHAR_PTR pSoPin, CK_ULONG ulSoPinLen);
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_SetCuPin)(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen);
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_GetTokenState)(CK_SLOT_ID slotID, CK_SIS_TOKEN_STATE_PTR pState);
    CK_DECLARE_FUNCTION_POINTER(CK_RV, SIS_SetPivPin)(CK_SESSION_HANDLE hSession, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen);
} CK_SIS_FUNCTION_LIST;

typedef CK_SIS_FUNCTION_LIST CK_PTR CK_SIS_FUNCTION_LIST_PTR;

#endif /* _PKCS11T_SIS_H_ */
