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
 * Параметри першого проходу BUILD_CSR_2PASS; поле зі значенням null не передається
 */
public class CsrStep1Params {
    private record PublicKeyInfo(byte[] bytes, String algorithm, byte[] parameters, byte[] publicKey) { }

    private static final class ExtensionRequest {
        String subjectKeyIdentifier;
        List<String> extendedKeyUsage;
        byte[] pkaBytes;
        List<Extension> extensions;
    }

    private byte[] subject;
    private final PublicKeyInfo subjectPublicKeyInfo;
    private ExtensionRequest extensionRequest;
    private String digestAlgo;

    /**
     * @param algorithm  алгоритм відкритого ключа
     * @param parameters параметри алгоритму відкритого ключа (DER) або null
     * @param publicKey  значення відкритого ключа (вміст BIT STRING)
     */
    public CsrStep1Params(String algorithm, byte[] parameters, byte[] publicKey) {
        this.subjectPublicKeyInfo = new PublicKeyInfo(null, algorithm, parameters, publicKey);
    }

    /** @param subjectPublicKeyInfo відкритий ключ цілком (DER-кодований SubjectPublicKeyInfo) */
    public CsrStep1Params(byte[] subjectPublicKeyInfo) {
        this.subjectPublicKeyInfo = new PublicKeyInfo(subjectPublicKeyInfo, null, null, null);
    }

    private ExtensionRequest extensions() {
        if (extensionRequest == null)
            extensionRequest = new ExtensionRequest();
        return extensionRequest;
    }

    /** Опис власника ключа (DER-кодований Name); за замовчуванням - порожній */
    public CsrStep1Params setSubject(byte[] subject) { this.subject = subject; return this; }
    /** Ідентифікатор ключа для розширення subjectKeyIdentifier */
    public CsrStep1Params setSubjectKeyIdentifier(byte[] keyId) { extensions().subjectKeyIdentifier = Util.toHex(keyId); return this; }
    public CsrStep1Params setExtendedKeyUsage(List<String> oids) { extensions().extendedKeyUsage = oids; return this; }
    /** Атестат особистого ключа */
    public CsrStep1Params setKeyAttestation(byte[] attestation) { extensions().pkaBytes = attestation; return this; }
    /** Інші розширення: extnId, critical і extnValue (DER) */
    public CsrStep1Params setExtensions(List<Extension> list) { extensions().extensions = list; return this; }
    /** Алгоритм гешування: якщо задано, перший прохід повертає і геш даних */
    public CsrStep1Params setDigestAlgo(HashAlgo digestAlgo) { this.digestAlgo = digestAlgo.oid(); return this; }
}
