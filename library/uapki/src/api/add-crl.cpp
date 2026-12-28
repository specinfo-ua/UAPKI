/*
 * Copyright (c) 2021, The UAPKI Project Authors.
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

#define FILE_MARKER "uapki/api/add-crl.cpp"

#include "api-json-internal.h"
#include "cert-validator.h"
#include "parson-helper.h"
#include "uapki-errors.h"
#include "uapki-ns.h"


using namespace UapkiNS;


int uapki_add_crl (Context& context, JSON_Object* joParams, JSON_Object* joResult)
{
    CertValidator::CertValidator cert_validator;
    if (!cert_validator.init(context.config(), context.cerStore(), context.crlStore())) return RET_UAPKI_GENERAL_ERROR;

    int ret = RET_OK;
    LibraryConfig* lib_config = context.config();
    Crl::CrlStore* crl_store = context.sessionCrlStore();
    Crl::CrlItem* crl_item = nullptr;
    const bool permanent = ParsonHelper::jsonObjectGetBoolean(joParams, "permanent", false);
    SmartBA sba_encoded;
    bool is_unique = false;

    if (!lib_config || !crl_store) return RET_UAPKI_GENERAL_ERROR;
    if (!lib_config->isInitialized()) return RET_UAPKI_NOT_INITIALIZED;

    if (!sba_encoded.set(json_object_get_base64(joParams, "bytes"))) {
        SET_ERROR(RET_UAPKI_INVALID_PARAMETER);
    }

    //  The same check as for a downloaded CRL: signed by its issuer
    DO(cert_validator.addCrlToStore(
        *crl_store,
        *cert_validator.getCerStore(),
        sba_encoded.get(),
        permanent,
        nullptr,
        is_unique,
        &crl_item
    ));

    DO(json_object_set_base64(joResult, "crlId", crl_item->getCrlId()));
    DO(ParsonHelper::jsonObjectSetBoolean(joResult, "isUnique", is_unique));

cleanup:
    return ret;
}
