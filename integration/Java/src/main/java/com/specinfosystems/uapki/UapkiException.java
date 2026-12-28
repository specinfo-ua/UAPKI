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
 * Помилка бібліотеки UAPKI або обгортки. Текстів для користувача тут немає: повідомлення - назва і код помилки,
 * напр. "CERT_NOT_FOUND (0x1041)", а текст за кодом добирає застосунок
 */
public class UapkiException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    private final int errorCode;
    private final String errorName;
    private final transient ErrorDetails details;

    /**
     * @param errorCode код помилки
     * @param errorName її назва або null
     */
    public UapkiException(int errorCode, String errorName) {
        this(errorCode, errorName, null, null);
    }

    UapkiException(int errorCode, String errorName, ErrorDetails details, Throwable cause) {
        super((errorName == null || errorName.isEmpty()) ? String.format("0x%04X", errorCode) : String.format("%s (0x%04X)", errorName, errorCode), cause);
        this.errorCode = errorCode;
        this.errorName = Util.str(errorName);
        this.details = details;
    }

    /** Відповідь бібліотеки не така, як очікувалося */
    static UapkiException unexpectedResponse(Throwable cause) {
        return new UapkiException(0x2001, "INTERNAL_ERROR", null, cause);
    }

    /** Код помилки, напр. 0x1041 */
    public int getErrorCode() {
        return errorCode;
    }

    /** Назва помилки, напр. "CERT_NOT_FOUND"; порожня, якщо бібліотека її не подала */
    public String getErrorName() {
        return errorName;
    }

    /** Що ще бібліотека повідомила про помилку, напр. яких сертифікатів бракує; null, якщо нічого */
    public ErrorDetails getDetails() {
        return details;
    }
}
