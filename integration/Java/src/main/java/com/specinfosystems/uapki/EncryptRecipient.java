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
 * Отримувач зашифрованих даних. Алгоритми (OID), яких не задано, вибирає бібліотека за ключем отримувача
 */
public class EncryptRecipient {
    private final String certId;
    private String kdfAlgo;
    private String keyWrapAlgo;
    private String keyEncryptionAlgo;
    private String digestAlgo;

    /** @param certId сертифікат отримувача в кеші */
    public EncryptRecipient(String certId) {
        this.certId = certId;
    }

    /** Функція формування ключа */
    public EncryptRecipient setKdfAlgo(String oid) { this.kdfAlgo = oid; return this; }
    /** Захист ключа шифрування даних */
    public EncryptRecipient setKeyWrapAlgo(String oid) { this.keyWrapAlgo = oid; return this; }
    /** RSA: RSAES-OAEP або RSAES-PKCS1-v1_5 */
    public EncryptRecipient setKeyEncryptionAlgo(String oid) { this.keyEncryptionAlgo = oid; return this; }
    /** RSAES-OAEP: алгоритм гешування; за замовчуванням - SHA-256 */
    public EncryptRecipient setDigestAlgo(HashAlgo digestAlgo) { this.digestAlgo = digestAlgo.oid(); return this; }
}
