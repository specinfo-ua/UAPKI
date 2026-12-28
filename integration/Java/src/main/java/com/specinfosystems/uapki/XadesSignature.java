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
 * XAdES-підпис: документ з підписом усередині або, якщо дані окремо, сам підпис
 *
 * @param id            номер документа в запиті
 * @param signatureId   атрибут Id підпису
 * @param warnings      зауваження, напр. СВС OCSP-відповідача не вкладено (обмеження розміру)
 * @param digestAlgoOid алгоритм гешування підпису (лише {@link Uapki#signXades})
 * @param signerCertId  сертифікат підписувача (лише {@link Uapki#signXades})
 */
public record XadesSignature(
        String id,
        byte[] bytes,
        String signatureId,
        @SerializedName("signingTime") String signingTimeRaw,
        @SerializedName("contentTimeStamp") String contentTimeStampRaw,
        @SerializedName("signatureTimeStamp") String signatureTimeStampRaw,
        @SerializedName("archiveTimeStamp") String archiveTimeStampRaw,
        List<String> warnings,
        String digestAlgoOid,
        String signerCertId) {

    public Instant signingTime() {
        return Util.time(signingTimeRaw);
    }

    public Instant contentTimeStamp() {
        return Util.time(contentTimeStampRaw);
    }

    public Instant signatureTimeStamp() {
        return Util.time(signatureTimeStampRaw);
    }

    public Instant archiveTimeStamp() {
        return Util.time(archiveTimeStampRaw);
    }

    XadesSignature withSigner(String digestAlgoOid, String signerCertId) {
        return new XadesSignature(id, bytes, signatureId, signingTimeRaw, contentTimeStampRaw, signatureTimeStampRaw, archiveTimeStampRaw,
                warnings, digestAlgoOid, signerCertId);
    }
}
