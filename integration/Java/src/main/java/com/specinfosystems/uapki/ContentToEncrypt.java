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
 * Що зашифрувати
 */
public class ContentToEncrypt extends DataSource {
    private String type;
    private String encryptionAlgo;
    private byte[] encryptionAlgoParams;
    private byte[] dataEncryptionKey;

    private ContentToEncrypt(byte[] bytes) { super(bytes); }
    private ContentToEncrypt(String file) { super(file); }
    private ContentToEncrypt(Pointer ptr, long size) { super(ptr, size); }

    public static ContentToEncrypt ofBytes(byte[] bytes) {
        return new ContentToEncrypt(bytes);
    }

    public static ContentToEncrypt ofFile(String file) {
        return new ContentToEncrypt(file);
    }

    public static ContentToEncrypt ofMemory(Pointer ptr, long size) {
        return new ContentToEncrypt(ptr, size);
    }

    /** Дані від position до limit прямого буфера; буфер має лишатися досяжним до кінця виклику */
    public static ContentToEncrypt ofBuffer(ByteBuffer buffer) {
        return new ContentToEncrypt(Util.address(buffer), buffer.remaining());
    }

    /** Тип даних (OID); за замовчуванням - дані (1.2.840.113549.1.7.1) */
    public ContentToEncrypt setType(String oid) { this.type = oid; return this; }
    /** Алгоритм шифрування (OID); за замовчуванням вибирає бібліотека за ключем першого отримувача */
    public ContentToEncrypt setEncryptionAlgo(String oid) { this.encryptionAlgo = oid; return this; }
    /** Параметри алгоритму шифрування (DER); за замовчуванням - випадкові значення */
    public ContentToEncrypt setEncryptionAlgoParams(byte[] parameters) { this.encryptionAlgoParams = parameters; return this; }
    /** Ключ шифрування даних; за замовчуванням - випадковий */
    public ContentToEncrypt setDataEncryptionKey(byte[] key) { this.dataEncryptionKey = key; return this; }
}
