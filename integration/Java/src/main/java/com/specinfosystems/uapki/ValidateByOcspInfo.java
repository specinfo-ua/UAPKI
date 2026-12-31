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

package com.specinfosystems.uapki;

import com.google.gson.annotations.SerializedName;

import java.time.Instant;
import java.util.List;

/**
 * Результат перевірки статусу сертифіката за OCSP
 *
 * @param requestBytes запит (DER); лише CERT_STATUS_BY_OCSP
 * @param bytes        відповідь (DER); лише CERT_STATUS_BY_OCSP
 * @param ocspNoCheck  сертифікат OCSP-відповідача з розширенням ocsp-no-check: його статус не перевіряється
 * @param revocationNotChecked чому статус не запитувався: "ocspNoCheck" або "noRevocationAvailable" (розширення
 *                     noRevAvail і validity-assured-short-term); null - запитувався
 * @param certIds      сертифікати відповіді
 * @param certId       сертифікат, яким підписано відповідь
 * @param signedBySubject відповідь підписано ключем самого сертифіката, ЦСК статусу не підтверджує; лише CERT_STATUS_BY_OCSP
 * @param certificates сертифікати відповіді (DER); лише CERT_STATUS_BY_OCSP
 * @param responderAuthorization право відповідача відповідати за видавця (RFC 6960, 4.2.2.2): "AUTHORIZED",
 *                     "NOT_AUTHORIZED"; "NOT_CHECKED" - видавець або сертифікат відповідача невідомий; лише CERT_STATUS_BY_OCSP
 * @param responderByTrustList право відповідача дає довірчий список; лише CERT_STATUS_BY_OCSP
 * @param nonceMatches nonce відповіді збігається з nonce запиту; null - запит без nonce; лише CERT_STATUS_BY_OCSP
 */
public record ValidateByOcspInfo(
        byte[] requestBytes,
        byte[] bytes,
        boolean ocspNoCheck,
        String revocationNotChecked,
        String status,
        String revocationReason,
        @SerializedName("revocationTime") String revocationTimeRaw,
        String responseStatus,
        OcspResponderIdentifier responderId,
        String statusSignature,
        @SerializedName("producedAt") String producedAtRaw,
        @SerializedName("thisUpdate") String thisUpdateRaw,
        @SerializedName("nextUpdate") String nextUpdateRaw,
        List<String> certIds,
        String certId,
        boolean signedBySubject,
        List<byte[]> certificates,
        String responderAuthorization,
        boolean responderByTrustList,
        Boolean nonceMatches) {

    public ValidateByOcspInfo {
        status = Util.str(status);
        responseStatus = Util.str(responseStatus);
        statusSignature = Util.str(statusSignature);
        producedAtRaw = Util.str(producedAtRaw);
        thisUpdateRaw = Util.str(thisUpdateRaw);
    }

    public Instant revocationTime() {
        return revocationTimeRaw != null ? Uapki.convertUtcTimeToInstant(revocationTimeRaw) : null;
    }

    public Instant producedAt() {
        return Uapki.convertUtcTimeToInstant(producedAtRaw);
    }

    public Instant thisUpdate() {
        return Uapki.convertUtcTimeToInstant(thisUpdateRaw);
    }

    public Instant nextUpdate() {
        return nextUpdateRaw != null ? Uapki.convertUtcTimeToInstant(nextUpdateRaw) : null;
    }
}
