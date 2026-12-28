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

import com.sun.jna.Pointer;

import java.nio.ByteBuffer;
import java.util.List;

/**
 * Дані для підпису
 */
public class SignSource extends DataSource {
    Boolean isDigest;
    private String type;
    private List<AttributeInfo> signedAttributes;
    private List<AttributeInfo> unsignedAttributes;

    private SignSource(byte[] bytes) { super(bytes); }
    private SignSource(String file) { super(file); }
    private SignSource(Pointer ptr, long size) { super(ptr, size); }

    public static SignSource ofBytes(byte[] bytes) {
        return new SignSource(bytes);
    }

    public static SignSource ofFile(String file) {
        return new SignSource(file);
    }

    public static SignSource ofMemory(Pointer ptr, long size) {
        return new SignSource(ptr, size);
    }

    /** Дані від position до limit прямого буфера; буфер має лишатися досяжним до кінця виклику */
    public static SignSource ofBuffer(ByteBuffer buffer) {
        return new SignSource(Util.address(buffer), buffer.remaining());
    }

    /** Геш даних */
    public static SignSource ofDigest(byte[] digest) {
        SignSource data = new SignSource(digest);
        data.isDigest = true;
        return data;
    }

    /** Тип даних (OID); за замовчуванням - дані (1.2.840.113549.1.7.1) */
    public SignSource setContentType(String oid) { this.type = oid; return this; }
    /** Додаткові підписані атрибути; bytes - значення в DER */
    public SignSource setSignedAttributes(List<AttributeInfo> attributes) { this.signedAttributes = attributes; return this; }
    /** Додаткові непідписані атрибути; bytes - значення в DER */
    public SignSource setUnsignedAttributes(List<AttributeInfo> attributes) { this.unsignedAttributes = attributes; return this; }
}
