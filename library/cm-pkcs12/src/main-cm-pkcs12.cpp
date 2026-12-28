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

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include "cm-api.h"
#include "cm-errors.h"
#include "cm-export.h"
#include "cm-pkcs12.h"
#include "parson.h"
#include "uapkic.h"
#include "cm-pkcs12-debug.h"

#ifdef HAVE_RC_VERSION_H
#include "rc-version.h"
#else
//  See cm-pkcs12\CMakeLists.txt
#define STR_FILEVERSION "1.1.0"
#endif


#define DEBUG_OUTPUT(msg)
#ifndef DEBUG_OUTPUT
DEBUG_OUTPUT_FUNC
#define DEBUG_OUTPUT(msg) debug_output(DEBUG_OUTSTREAM_DEFAULT, msg);
#endif


static const char* JSON_PROVIDER_INFO = "{"
    "\"id\": \"PKCS12\","                                   //  required
    "\"apiVersion\": \"1.0.0\","                            //  required
    "\"libVersion\": \"" STR_FILEVERSION "\","              //  required
    "\"description\": \"PKCS#12 CM Provider\","             //  required
    "\"manufacturer\": \"SPECINFOSYSTEMS LLC\","            //  required
    "\"supportListStorages\": false,"                       //  optional
    "\"flags\": 0"                                          //  optional
"}";


static CmPkcs12* cm_pkcs12 = nullptr;
static std::string params_text (const CM_UTF8_CHAR* providerParams)
{
    return providerParams ? std::string(reinterpret_cast<const char*>(providerParams)) : std::string();
}


//  Built into the library uapki, the functions of the provider are reached through its entry only
#ifdef CM_BUILTIN
#define CM_PROVIDER_FUNC static
#else
#define CM_PROVIDER_FUNC CM_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif


CM_PROVIDER_FUNC CM_ERROR provider_info (
        CM_JSON_PCHAR* providerInfo
)
{
    DEBUG_OUTPUT("provider_info()");
    if (!providerInfo) return RET_CM_INVALID_PARAMETER;

    *providerInfo = (CM_JSON_PCHAR)strdup(JSON_PROVIDER_INFO);
    return (*providerInfo != nullptr) ? RET_OK : RET_CM_GENERAL_ERROR;
}

CM_PROVIDER_FUNC CM_ERROR provider_init (
        CM_JSON_PCHAR providerParams
)
{
    DEBUG_OUTPUT("provider_init()");
    CM_ERROR cm_err = RET_CM_GENERAL_ERROR;
    if (!cm_pkcs12) {
        cm_pkcs12 = new CmPkcs12();
        if (cm_pkcs12) {
            cm_err = cm_pkcs12->parseConfig(providerParams, cm_pkcs12->getDefaultParam());
            if (cm_err != RET_OK) {
                delete cm_pkcs12;
                cm_pkcs12 = nullptr;
            }
            else {
                cm_pkcs12->setInitParams(params_text(providerParams));
            }
        }
    }
    else if (cm_pkcs12->isSameInitParams(params_text(providerParams))) {
        //  Idempotent for the SAME configuration: the post-condition already holds.
        cm_pkcs12->addRef();
        cm_err = RET_OK;
    }
    else {
        //  A different configuration is a different request. Reject it loudly and
        //  leave both the instance and the reference count untouched.
        cm_err = RET_CM_ALREADY_INITIALIZED;
    }
    return cm_err;
}

CM_PROVIDER_FUNC CM_ERROR provider_deinit (void)
{
    DEBUG_OUTPUT("provider_deinit()");
    if (!cm_pkcs12) return RET_CM_NOT_INITIALIZED;

    if (cm_pkcs12->release() == 0) {
        delete cm_pkcs12;
        cm_pkcs12 = nullptr;
    }
    return RET_OK;
}

CM_PROVIDER_FUNC CM_ERROR provider_open (
        const char* fileName,
        uint32_t openMode,
        const CM_JSON_PCHAR openParams,
        CM_SESSION_API** session
)
{
    DEBUG_OUTPUT("provider_open()");
    return (cm_pkcs12)
        ? cm_pkcs12->open(
            fileName,
            openMode,
            openParams,
            session)
        : RET_CM_NOT_INITIALIZED;
}

CM_PROVIDER_FUNC CM_ERROR provider_close (
        CM_SESSION_API* session
)
{
    DEBUG_OUTPUT("provider_close()");
    return (cm_pkcs12) ? cm_pkcs12->close(session) : RET_CM_NOT_INITIALIZED;
}

CM_PROVIDER_FUNC void block_free (
        void* ptr
)
{
    ::free(ptr);
}

CM_PROVIDER_FUNC void bytearray_free (
        CM_BYTEARRAY* ba
)
{
    if (ba) {
        ba_free((ByteArray*) ba);
    }
}


#ifdef __cplusplus
}
#endif


#ifdef __cplusplus
extern "C" {
#endif

//  The entry of the provider (see cm-api.h): built into the library uapki it has its own name
#ifdef CM_BUILTIN
const CM_PROVIDER_API* cm_pkcs12_provider_api (void)
#else
CM_EXPORT const CM_PROVIDER_API* cm_provider_api (void)
#endif
{
    static const CM_PROVIDER_API api = {
        CM_API_VERSION, nullptr, nullptr,
        provider_info, provider_init, provider_deinit,
        nullptr, nullptr,
        provider_open, provider_close,
        nullptr,
        block_free, bytearray_free
    };
    return &api;
}

#ifdef __cplusplus
}
#endif
