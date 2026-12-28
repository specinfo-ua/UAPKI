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
 * Параметри другого проходу BUILD_CMS_2PASS; поле зі значенням null не передається
 */
public class CmsStep2Params {
    private static final class Options {
        Boolean ignoreCertStatus;
        Boolean checkTrustedRoot;
        Integer revocationFreshness;
    }

    private final byte[] bytes;
    private final String signatureFormat;
    private final String signAlgo;
    private byte[] signAlgoParams;
    private final byte[] signBytes;
    private final String digestAlgo;
    private byte[] digestAlgoParams;
    private String certId;
    private String keyId;
    private byte[] contentBytes;
    private List<AttributeInfo> unsignedAttributes;
    private Boolean includeCert;
    private final Options options = new Options();

    /**
     * @param signedAttributes підписані атрибути з першого проходу
     * @param signature        значення підпису підписаних атрибутів у кодуванні алгоритму (ECDSA - DER)
     */
    public CmsStep2Params(byte[] signedAttributes, SignatureFormat signatureFormat, SignAlgo signAlgo, byte[] signature,
                          HashAlgo digestAlgo) {
        this.bytes = signedAttributes;
        this.signatureFormat = signatureFormat.value();
        this.signAlgo = signAlgo.oid();
        this.signBytes = signature;
        this.digestAlgo = digestAlgo.oid();
    }

    /** Параметри алгоритму підпису (DER) */
    public CmsStep2Params setSignAlgoParams(byte[] parameters) { this.signAlgoParams = parameters; return this; }
    /** Параметри алгоритму гешування (DER) */
    public CmsStep2Params setDigestAlgoParams(byte[] parameters) { this.digestAlgoParams = parameters; return this; }
    /** Сертифікат підписувача в кеші сертифікатів; для CAdES обов'язковий */
    public CmsStep2Params setCertId(String certId) { this.certId = certId; return this; }
    /** Ідентифікатор ключа; лише для CMS без certId */
    public CmsStep2Params setKeyId(String keyId) { this.keyId = keyId; return this; }
    /** Контент, якщо підпис не від'єднаний */
    public CmsStep2Params setContent(byte[] content) { this.contentBytes = content; return this; }
    /** Додаткові непідписані атрибути; bytes - значення в DER */
    public CmsStep2Params setUnsignedAttributes(List<AttributeInfo> attributes) { this.unsignedAttributes = attributes; return this; }
    public CmsStep2Params setIncludeCert(boolean value) { this.includeCert = value; return this; }
    public CmsStep2Params setIgnoreCertStatus(boolean value) { this.options.ignoreCertStatus = value; return this; }
    public CmsStep2Params setCheckTrustedRoot(boolean value) { this.options.checkTrustedRoot = value; return this; }
    /** Свіжість даних про статус сертифікатів на час позначки часу підпису, яку отримує другий прохід (без позначки - на
     *  час виклику), секунди 0-86400, як у {@link SignParams#setRevocationFreshness} */
    public CmsStep2Params setRevocationFreshness(int seconds) { this.options.revocationFreshness = seconds; return this; }
}
