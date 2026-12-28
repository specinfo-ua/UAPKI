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

/**
 * Статус сертифіката ланцюжка за OCSP
 *
 * @param source                 звідки відповідь: "SIGNATURE", "CACHE"...
 * @param signerCertId           сертифікат, яким підписано відповідь
 * @param responderByTrustList   відповідача визнано за довірчим списком, а не за ключем ЦСК
 * @param responderNotAuthorized відповідач не має повноважень від ЦСК сертифіката
 * @param status                 "GOOD", "REVOKED", "UNKNOWN" або "UNDEFINED"
 */
public record ChainOcspInfo(
        String source,
        String responseStatus,
        String statusSignature,
        String signerCertId,
        boolean responderByTrustList,
        boolean responderNotAuthorized,
        String status,
        String revocationReason,
        @SerializedName("producedAt") String producedAtRaw,
        @SerializedName("thisUpdate") String thisUpdateRaw,
        @SerializedName("nextUpdate") String nextUpdateRaw,
        @SerializedName("revocationTime") String revocationTimeRaw) {

    public ChainOcspInfo {
        source = Util.str(source);
        responseStatus = Util.str(responseStatus);
        statusSignature = Util.str(statusSignature);
        status = Util.str(status);
    }

    public Instant producedAt() {
        return Util.time(producedAtRaw);
    }

    public Instant thisUpdate() {
        return Util.time(thisUpdateRaw);
    }

    public Instant nextUpdate() {
        return Util.time(nextUpdateRaw);
    }

    public Instant revocationTime() {
        return Util.time(revocationTimeRaw);
    }
}
