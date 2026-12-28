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

import java.time.Instant;

/**
 * Параметри XAdES-підпису; поле зі значенням null не передається
 */
public class XadesSignParams {
    //  signParams of SIGN
    static final class SignParams {
        String signatureFormat = SignatureFormat.XADES_B_B.value();
        String signAlgo;
        String digestAlgo;
        String packaging;
        Boolean envelopedSignatureTransform;
        Boolean includeContentTS;
        SignaturePolicy signaturePolicy;
    }

    static final class SignaturePolicy {
        String sigPolicyId;
        String digestAlgo;
        byte[] digestValue;
    }

    //  options of SIGN
    static final class Options {
        Boolean ignoreCertStatus;
        Boolean checkTrustedRoot;
        Integer revocationFreshness;
    }

    //  step1 of BUILD_XADES_2PASS
    String signingTime;
    final SignParams signParams = new SignParams();
    final Options options = new Options();

    public XadesSignParams(SignAlgo signAlgo, SignatureFormat format, XadesPackaging packaging) {
        signParams.signAlgo = signAlgo.oid();
        signParams.signatureFormat = xadesFormat(format);
        signParams.packaging = packaging.name();
    }

    static String xadesFormat(SignatureFormat format) {
        if (!format.value().startsWith("XAdES-"))
            throw new IllegalArgumentException("XAdES-B-B, XAdES-B-T, XAdES-B-LT or XAdES-B-LTA");
        return format.value();
    }

    /** Алгоритм гешування даних; за замовчуванням - алгоритму підпису */
    public XadesSignParams setDigestAlgo(HashAlgo digestAlgo) { signParams.digestAlgo = digestAlgo.oid(); return this; }
    /** ENVELOPED: false - документ можуть підписати й інші особи; true - перетворення enveloped-signature, доданий пізніше
     *  підпис порушить цей; за замовчуванням false */
    public XadesSignParams setEnvelopedSignatureTransform(boolean value) { signParams.envelopedSignatureTransform = value; return this; }
    /** Додати позначку часу від даних */
    public XadesSignParams setIncludeContentTs(boolean value) { signParams.includeContentTS = value; return this; }
    /** Час підпису замість часу хосту; лише {@link Uapki#buildXadesStep1} */
    public XadesSignParams setSigningTime(Instant time) { signingTime = Util.timeString(time); return this; }
    /** Політика підпису: ідентифікатор (OID) і геш її документа */
    public XadesSignParams setSignaturePolicy(String sigPolicyId, HashAlgo digestAlgo, byte[] digestValue) {
        signParams.signaturePolicy = new SignaturePolicy();
        signParams.signaturePolicy.sigPolicyId = sigPolicyId;
        signParams.signaturePolicy.digestAlgo = digestAlgo.oid();
        signParams.signaturePolicy.digestValue = digestValue;
        return this;
    }
    /** Не перевіряти статус сертифіката підписувача (XADES_B_B і XADES_B_T) */
    public XadesSignParams setIgnoreCertStatus(boolean value) { options.ignoreCertStatus = value; return this; }
    /** Ланцюжок сертифіката підписувача має закінчуватися довіреним кореневим сертифікатом */
    public XadesSignParams setCheckTrustedRoot(boolean value) { options.checkTrustedRoot = value; return this; }
    /** Свіжість даних про статус сертифікатів на час позначки часу підпису, отриманої у виклику (XADES_B_B - на час
     *  виклику), секунди 0-86400, як у {@link com.specinfosystems.uapki.SignParams#setRevocationFreshness};
     *  {@link Uapki#signXades} і {@link Uapki#buildXadesStep2} */
    public XadesSignParams setRevocationFreshness(int seconds) { options.revocationFreshness = seconds; return this; }
}
