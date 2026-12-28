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
 * Про який сертифікат питати OCSP-відповідача (метод CERT_STATUS_BY_OCSP): серійний номер і видавець. Видавець - issuerCertId
 * (сертифікат кешу), або issuerBytes з issuerKeyHash, або issuerNameHash з issuerKeyHash
 */
public class OcspRequestParams {
    private String url;
    private final String serialNumber;
    private String issuerCertId;
    private String hashAlgo;
    private byte[] issuerBytes;
    private String issuerNameHash;
    private String issuerKeyHash;
    private Integer nonceLen;

    public OcspRequestParams(String serialNumber) {
        this.serialNumber = serialNumber;
    }

    /** Адреса відповідача; якщо не задано - запит не надсилається, у результаті лише requestBytes */
    public OcspRequestParams setUrl(String url) { this.url = url; return this; }
    public OcspRequestParams setIssuerCertId(String certId) { this.issuerCertId = certId; return this; }
    /** Алгоритм гешування issuerNameHash і issuerKeyHash */
    public OcspRequestParams setHashAlgo(HashAlgo hashAlgo) { this.hashAlgo = hashAlgo.oid(); return this; }
    /** Ім'я видавця (DER) */
    public OcspRequestParams setIssuerBytes(byte[] name) { this.issuerBytes = name; return this; }
    /** Геш імені видавця, hex */
    public OcspRequestParams setIssuerNameHash(String hash) { this.issuerNameHash = hash; return this; }
    /** Геш відкритого ключа видавця, hex */
    public OcspRequestParams setIssuerKeyHash(String hash) { this.issuerKeyHash = hash; return this; }
    /** Довжина nonce в запиті; за замовчуванням nonce немає */
    public OcspRequestParams setNonceLen(int length) { this.nonceLen = length; return this; }
}
