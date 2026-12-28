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

/**
 * Дані XAdES-підпису: що підписати або дані підпису, які зберігаються окремо від нього
 */
public class XadesData extends DataSource {
    private Boolean isDigest;
    private String digestAlgo;
    private String uri;
    private String mimeType;

    private XadesData(byte[] bytes) { super(bytes); }
    private XadesData(String file) { super(file); }
    private XadesData(Pointer ptr, long size) { super(ptr, size); }

    public static XadesData ofBytes(byte[] bytes) {
        return new XadesData(bytes);
    }

    public static XadesData ofFile(String file) {
        return new XadesData(file);
    }

    public static XadesData ofMemory(Pointer ptr, long size) {
        return new XadesData(ptr, size);
    }

    /** Дані від position до limit прямого буфера; буфер має лишатися досяжним до кінця виклику */
    public static XadesData ofBuffer(ByteBuffer buffer) {
        return new XadesData(Util.address(buffer), buffer.remaining());
    }

    /** Геш даних; лише для даних окремо від підпису */
    public static XadesData ofDigest(byte[] digest) {
        XadesData data = new XadesData(digest);
        data.isDigest = true;
        return data;
    }

    /** Геш даних для перевірки підпису з алгоритмом гешу; без нього алгоритм визначається за довжиною гешу */
    public static XadesData ofDigest(byte[] digest, HashAlgo digestAlgo) {
        XadesData data = ofDigest(digest);
        data.digestAlgo = digestAlgo.oid();
        return data;
    }

    /** URI даних у підписі; можна не задавати, якщо дані одні */
    public XadesData setUri(String uri) { this.uri = uri; return this; }
    public XadesData setMimeType(String mimeType) { this.mimeType = mimeType; return this; }
}
