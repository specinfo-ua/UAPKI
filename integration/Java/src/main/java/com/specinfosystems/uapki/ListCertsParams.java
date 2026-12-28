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
 * Які сертифікати перелічити (метод LIST_CERTS); поле зі значенням null не передається
 */
public class ListCertsParams {
    private Boolean storage;
    private Boolean showCertInfos;
    private Integer offset;
    private Integer pageSize;
    private List<String> subjectKeyIdentifiers;
    private byte[] publicKeyBytes;

    /** Сертифікати відкритого сховища ключів, а не кешу */
    public ListCertsParams setStorage(boolean value) { this.storage = value; return this; }
    /** З відомостями про кожний сертифікат, а не лише ідентифікатори */
    public ListCertsParams setShowCertInfos(boolean value) { this.showCertInfos = value; return this; }
    /** Починаючи з цього номера, перший - 0 */
    public ListCertsParams setOffset(int offset) { this.offset = offset; return this; }
    /** Не більше стількох; null - усі */
    public ListCertsParams setPageSize(Integer pageSize) { this.pageSize = pageSize; return this; }
    /** Лише сертифікати ключів з цими ідентифікаторами */
    public ListCertsParams setSubjectKeyIdentifiers(List<String> keyIds) { this.subjectKeyIdentifiers = keyIds; return this; }
    /** Лише сертифікати цього відкритого ключа */
    public ListCertsParams setPublicKeyBytes(byte[] publicKey) { this.publicKeyBytes = publicKey; return this; }
}
