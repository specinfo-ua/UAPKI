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
import java.util.List;

/**
 * Параметри першого проходу BUILD_CMS_2PASS; поле зі значенням null не передається
 */
public class CmsStep1Params {
    private final String digestAlgo;
    private byte[] digestAlgoParams;
    private final byte[] messageDigest;
    private String contentType;
    private Boolean includeTime;
    private String signingTime;
    private String certId;
    private Boolean includeSigningCert;
    private Boolean includeContentTS;
    private List<AttributeInfo> signedAttributes;

    /**
     * @param digestAlgo    алгоритм гешування: ним обчислено messageDigest і ним гешуються підписані атрибути
     * @param messageDigest геш повідомлення (контенту)
     */
    public CmsStep1Params(HashAlgo digestAlgo, byte[] messageDigest) {
        this.digestAlgo = digestAlgo.oid();
        this.messageDigest = messageDigest;
    }

    /** Параметри алгоритму гешування (DER) */
    public CmsStep1Params setDigestAlgoParams(byte[] parameters) { this.digestAlgoParams = parameters; return this; }
    /** Тип контенту; за замовчуванням - дані (1.2.840.113549.1.7.1) */
    public CmsStep1Params setContentType(String contentType) { this.contentType = contentType; return this; }
    /** Додати час хосту (signingTime) */
    public CmsStep1Params setIncludeTime(boolean value) { this.includeTime = value; return this; }
    /** Додати цей час підпису замість часу хосту */
    public CmsStep1Params setSigningTime(Instant time) { this.signingTime = Util.timeString(time); return this; }
    /** Сертифікат підписувача в кеші сертифікатів; для CAdES обов'язковий */
    public CmsStep1Params setCertId(String certId) { this.certId = certId; return this; }
    /** Додати атрибут signingCertificateV2 (обов'язковий для CAdES) */
    public CmsStep1Params setIncludeSigningCert(boolean value) { this.includeSigningCert = value; return this; }
    /** Додати позначку часу від даних */
    public CmsStep1Params setIncludeContentTs(boolean value) { this.includeContentTS = value; return this; }
    /** Додаткові підписані атрибути; bytes - значення в DER */
    public CmsStep1Params setSignedAttributes(List<AttributeInfo> attributes) { this.signedAttributes = attributes; return this; }
}
