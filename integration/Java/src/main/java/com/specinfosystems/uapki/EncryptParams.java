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
 * Параметри методу ENCRYPT
 */
public class EncryptParams {
    private final ContentToEncrypt content;
    private final List<EncryptRecipient> recipientInfos;
    private List<String> originatorCertIds;
    private List<AttributeInfo> unprotectedAttrs;
    private DataOutput output;

    public EncryptParams(ContentToEncrypt content, List<EncryptRecipient> recipients) {
        this.content = content;
        this.recipientInfos = recipients;
    }

    /** Сертифікати відправника в кеші, які додаються до зашифрованих даних */
    public EncryptParams setOriginatorCertIds(List<String> certIds) { this.originatorCertIds = certIds; return this; }
    /** Незахищені атрибути; bytes - значення в DER */
    public EncryptParams setUnprotectedAttrs(List<AttributeInfo> attributes) { this.unprotectedAttrs = attributes; return this; }
    /** Куди записати результат; за замовчуванням він у полі bytes */
    public EncryptParams setOutput(DataOutput output) { this.output = output; return this; }
}
