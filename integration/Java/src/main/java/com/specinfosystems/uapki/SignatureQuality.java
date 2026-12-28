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
 * Якість підпису, що пройшов валідацію: за довірчим списком (basis "trustedList", з ознакою confirmedByTrustedList
 * та послугою trustService): "QESig", "AdESig-QC", "AdESig-QC-old", "AdESig" або ті самі значення з "Seal".
 * Без списку (basis "certificate") заяви сертифіката не підтверджено: "AdESig" або "AdESeal"
 *
 * @param notConfirmedReason чому список не підтверджує якість: "NO_QUALIFIED_SERVICE", "SERVICE_WITHDRAWN", "LIST_OF_ANOTHER_COUNTRY",
 *                           "ANOTHER_PROVIDER", "SEVERAL_PROVIDERS", "LEGISLATION_OF_ANOTHER_COUNTRY", "SERVICE_NOT_UNDERSTOOD",
 *                           "CERTIFICATE_NOT_QUALIFIED" або "QUALIFICATION_NOT_DETERMINED"; null - підтверджує
 * @param warnings           зауваження до довірчих списків, у яких є ЦСК ланцюжка: "LIST_NEXT_UPDATE_PASSED", "LIST_VERSION_NOT_KNOWN"
 */
public record SignatureQuality(List<String> signatureQualityInformation, String basis, Boolean confirmedByTrustedList,
                               String notConfirmedReason, @SerializedName("notConfirmedTime") String notConfirmedTimeRaw,
                               List<String> warnings, TrustService trustService, List<String> qualifiers, List<String> qcStatements) {

    /** Час, якого стосується причина: найкращий час підпису або час видачі сертифіката */
    public Instant notConfirmedTime() {
        return (notConfirmedTimeRaw == null) ? null : Uapki.convertUtcTimeToInstant(notConfirmedTimeRaw);
    }

    public String level() {
        return (signatureQualityInformation != null && !signatureQualityInformation.isEmpty()) ? signatureQualityInformation.get(0) : null;
    }
}
