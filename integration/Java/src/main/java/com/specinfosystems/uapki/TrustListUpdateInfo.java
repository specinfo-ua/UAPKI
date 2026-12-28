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

/**
 * Адреса довірчого списку (trustListCache.trustListUrls методу INIT) і останній запит до неї
 *
 * @param state     наслідок останнього запиту: "UPDATED" - список завантажено і прийнято, "NOT_MODIFIED" - на сервері
 *                  той список, який прийнято, "FAILED" - відповіді немає або список з відповіді не прийнято; null, доки
 *                  адресу не запитували
 * @param errorCode код помилки для "FAILED": CONNECTION_ERROR, HTTP_STATUS_NOT_OK або помилка методу ADD_TRUST_LIST
 * @param error     назва помилки для "FAILED"
 * @param listId    ідентифікатор довірчого списку, прийнятого з цієї адреси; null, доки жодного не прийнято
 */
public record TrustListUpdateInfo(
        String url,
        @SerializedName("checkTime") String checkTimeRaw,
        String state,
        int errorCode,
        String error,
        String listId) {

    /** Час останнього запиту до адреси; null, доки адресу не запитували */
    public Instant checkTime() {
        return Util.time(checkTimeRaw);
    }
}
