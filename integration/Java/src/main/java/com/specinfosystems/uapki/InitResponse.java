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

/**
 * Результат методу INIT: параметри, з якими працює бібліотека
 *
 * @param trustListCache присутнє, якщо задано каталог довірчих списків або їхні адреси
 * @param validationPolicy назва політики параметра {@link Config#getValidationPolicy()}; "custom" - задана значеннями
 */
public record InitResponse(
        int countCmProviders,
        CmProvidersInfo cmProviders,
        CertCacheInfo certCache,
        CrlCacheInfo crlCache,
        TrustListCacheInfo trustListCache,
        OcspParams ocsp,
        TspParams tsp,
        ProxyParams proxy,
        boolean offline,
        boolean validationByCrl,
        int timeStampOrderTolerance,
        boolean trustListOcspResponders,
        String validationPolicy) {

    public InitResponse {
        if (cmProviders == null) cmProviders = new CmProvidersInfo(0, 0, null);
        if (certCache == null) certCache = new CertCacheInfo(0, 0);
        if (crlCache == null) crlCache = new CrlCacheInfo(0, false);
    }
}
