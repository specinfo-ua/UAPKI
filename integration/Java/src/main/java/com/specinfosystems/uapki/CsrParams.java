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
 * Параметри запиту на сертифікат (метод GET_CSR); поле зі значенням null не передається - вирішує бібліотека
 */
public class CsrParams {
    private String signAlgo;
    private byte[] signAlgoParams;
    private byte[] subject;
    private byte[] attributes;
    private Boolean ignoreProviderGetCsr;

    public CsrParams setSignAlgo(SignAlgo signAlgo) { this.signAlgo = signAlgo.oid(); return this; }
    /** Параметри алгоритму підпису (DER) */
    public CsrParams setSignAlgoParams(byte[] parameters) { this.signAlgoParams = parameters; return this; }
    /** Опис власника ключа (DER-кодований Name); за замовчуванням - порожній */
    public CsrParams setSubject(byte[] subject) { this.subject = subject; return this; }
    /** Розширення, які запитуються для сертифіката (DER-кодовані Extensions) */
    public CsrParams setExtensions(byte[] extensions) { this.attributes = extensions; return this; }
    /** Запит формує бібліотека, навіть якщо сховище ключів уміє сформувати його саме */
    public CsrParams setIgnoreProviderGetCsr(boolean value) { this.ignoreProviderGetCsr = value; return this; }
}
