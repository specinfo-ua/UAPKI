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

import com.google.gson.JsonElement;
import com.google.gson.JsonPrimitive;

/**
 * Елемент ASN.1: його тип (tag) і значення - одне з полів value, text, bool, integer відповідно до типу
 *
 * @param tag     "BOOLEAN", "INTEGER", "BIT_STRING", "OCTET_STRING", "NULL", "OID", "ENUMERATED", "UTF8_STRING",
 *                "PRINTABLE_STRING", "IA5_STRING", "BMP_STRING", "UTC_TIME", "GENERALIZED_TIME", "SEQUENCE", "SET"; інший -
 *                десяткове число
 * @param value   INTEGER, BIT_STRING, OCTET_STRING: октети значення
 * @param text    OID, рядки, час ("yyyy-MM-dd HH:mm:ss", UTC)
 * @param bool    BOOLEAN
 * @param integer ENUMERATED, невеликі INTEGER і BIT_STRING; час - мілісекунди від 1970-01-01
 * @param bytes   рядки: октети без перекодування; лише в результаті
 * @param error   елемент не розкодовано
 */
public record Asn1Item(String tag, byte[] value, String text, Boolean bool, Long integer, byte[] bytes, boolean error) {

    /** Елемент ASN1_DECODE і ASN1_ENCODE в JSON: value - рядок (текст або Base64), число або логічне значення */
    record Raw(String id, JsonElement tag, JsonElement value, Long integer, byte[] bytes, boolean error) { }

    public static Asn1Item ofOctets(String tag, byte[] value) {
        return new Asn1Item(tag, value, null, null, null, null, false);
    }

    public static Asn1Item ofText(String tag, String text) {
        return new Asn1Item(tag, null, text, null, null, null, false);
    }

    public static Asn1Item ofBoolean(boolean value) {
        return new Asn1Item("BOOLEAN", null, null, value, null, null, false);
    }

    public static Asn1Item ofInteger(long value) {
        return new Asn1Item("INTEGER", null, null, null, value, null, false);
    }

    public static Asn1Item ofNull() {
        return new Asn1Item("NULL", null, null, null, null, null, false);
    }

    static Asn1Item fromJson(Raw json) {
        String tag = json.tag == null ? "" : json.tag.getAsString();
        JsonPrimitive value = json.value == null ? null : json.value.getAsJsonPrimitive();
        boolean isString = value != null && value.isString();
        boolean isOctets = tag.equals("INTEGER") || tag.equals("BIT_STRING") || tag.equals("OCTET_STRING");
        return new Asn1Item(tag,
                isString && isOctets ? Util.fromBase64(value.getAsString()) : null,
                isString && !isOctets ? value.getAsString() : null,
                value != null && value.isBoolean() ? value.getAsBoolean() : null,
                value != null && value.isNumber() ? Long.valueOf(value.getAsLong()) : json.integer,
                json.bytes, json.error);
    }

    Raw toJson() {
        JsonElement jsonValue = value != null ? new JsonPrimitive(Util.toBase64(value))
                : text != null ? new JsonPrimitive(text)
                : bool != null ? new JsonPrimitive(bool) : null;
        return new Raw(null, new JsonPrimitive(tag), jsonValue, integer, null, false);
    }
}
