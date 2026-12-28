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

import java.util.List;

/**
 * Довірчі списки (параметр trustListCache методу INIT)
 */
public class TrustListCacheParams {
    private String path;
    private List<String> trustListSignerCerts;
    private List<String> trustListUrls;

    /** Каталог, де зберігається остання прийнята версія кожного довірчого списку */
    public String getPath() { return path; }
    public TrustListCacheParams setPath(String path) { this.path = path; return this; }

    /** Сертифікати (Base64), якими підписано довірчі списки; у ланцюжку сертифікатів вони не є довіреними */
    public List<String> getTrustListSignerCerts() { return trustListSignerCerts; }
    public TrustListCacheParams setTrustListSignerCerts(List<String> trustListSignerCerts) { this.trustListSignerCerts = trustListSignerCerts; return this; }

    /** Адреси (http:// або https://), з яких бібліотека сама завантажує довірчі списки і тримає їх актуальними; потрібні
     *  сертифікати trustListSignerCerts */
    public List<String> getTrustListUrls() { return trustListUrls; }
    public TrustListCacheParams setTrustListUrls(List<String> trustListUrls) { this.trustListUrls = trustListUrls; return this; }
}
