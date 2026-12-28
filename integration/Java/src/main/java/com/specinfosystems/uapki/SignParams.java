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
 * Параметри методу SIGN; поле зі значенням null не передається
 */
public class SignParams {
    //  signParams of SIGN
    static final class Params {
        String signatureFormat = SignatureFormat.CADES_BES.value();
        String signAlgo;
        String digestAlgo;
        boolean detachedData = true;
        boolean includeCert = true;
        boolean includeTime = true;
        boolean includeContentTS;
        SignaturePolicy signaturePolicy;
    }

    record SignaturePolicy(String sigPolicyId) { }

    //  options of SIGN
    static final class Options {
        Boolean ignoreCertStatus;
        Boolean checkTrustedRoot;
        Integer revocationFreshness;
    }

    final Params signParams = new Params();
    final Options options = new Options();

    public SignParams(SignAlgo signAlgo) {
        signParams.signAlgo = signAlgo.oid();
    }

    /** CAdES, CMS або RAW; за замовчуванням CAdES-BES. XAdES - {@link Uapki#signXades} */
    public SignParams setSignatureFormat(SignatureFormat format) {
        if (format.value().startsWith("XAdES-"))
            throw new IllegalArgumentException("CAdES, CMS or RAW (XAdES: signXades)");
        signParams.signatureFormat = format.value();
        return this;
    }
    /** Алгоритм гешування; за замовчуванням - алгоритму підпису */
    public SignParams setDigestAlgo(HashAlgo digestAlgo) { signParams.digestAlgo = digestAlgo.oid(); return this; }
    /** Підпис без даних; за замовчуванням true */
    public SignParams setDetachedData(boolean value) { signParams.detachedData = value; return this; }
    /** Сертифікат підписувача в підписі; за замовчуванням true */
    public SignParams setIncludeCert(boolean value) { signParams.includeCert = value; return this; }
    /** Час підпису (час хосту) в підписі; за замовчуванням true */
    public SignParams setIncludeTime(boolean value) { signParams.includeTime = value; return this; }
    /** Додати позначку часу від даних */
    public SignParams setIncludeContentTs(boolean value) { signParams.includeContentTS = value; return this; }
    /** Ідентифікатор (OID) політики підпису */
    public SignParams setSigPolicyId(String oid) { signParams.signaturePolicy = new SignaturePolicy(oid); return this; }
    /** Не перевіряти статус сертифіката підписувача */
    public SignParams setIgnoreCertStatus(boolean value) { options.ignoreCertStatus = value; return this; }
    /** Ланцюжок сертифіката підписувача має закінчуватися довіреним кореневим сертифікатом (разом з перевіркою статусу) */
    public SignParams setCheckTrustedRoot(boolean value) { options.checkTrustedRoot = value; return this; }
    /** Свіжість даних про статус сертифікатів на час позначки часу підпису, отриманої у виклику (без позначки - на час
     *  виклику), секунди 0-86400; без неї свіжість не перевіряється. Не разом з setIgnoreCertStatus(true), не для підпису
     *  без сертифіката (RAW, CMS без сертифіката) */
    public SignParams setRevocationFreshness(int seconds) { options.revocationFreshness = seconds; return this; }
}
