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

import com.google.gson.annotations.SerializedName;

import java.time.Instant;
import java.util.List;

/**
 * Результат методів AUGMENT_CMS і AUGMENT_XADES: розширений підпис (null, якщо не розширено) і результат перевірки
 * розширюваних підписів (для форматів B-LT і B-LTA)
 *
 * @param signatureTimeStampRaw додана позначка часу від підпису
 * @param archiveTimeStampRaw   додана архівна позначка часу
 * @param warnings              зауваження, напр. СВС OCSP-відповідача не вкладено (обмеження розміру)
 * @param errorCode             код помилки бібліотеки (NOT_ALLOWED, якщо перевірка не дала TOTAL-VALID)
 */
public record AugmentResult(
        byte[] bytes,
        List<SignatureData> signatureInfos,
        @SerializedName("signatureTimeStamp") String signatureTimeStampRaw,
        @SerializedName("archiveTimeStamp") String archiveTimeStampRaw,
        List<String> warnings,
        int errorCode) {

    public Instant signatureTimeStamp() {
        return Util.time(signatureTimeStampRaw);
    }

    public Instant archiveTimeStamp() {
        return Util.time(archiveTimeStampRaw);
    }

    AugmentResult withErrorCode(int code) {
        return new AugmentResult(bytes, signatureInfos, signatureTimeStampRaw, archiveTimeStampRaw, warnings, code);
    }
}
