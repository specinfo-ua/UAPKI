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
import java.util.Objects;

/**
 * Дані для методу бібліотеки: байти, файл (бібліотека читає його блоками) або пам'ять процесу (бібліотека бере дані на
 * місці, без копій і Base64); пам'ять має бути доступна до кінця виклику
 */
public class DataSource {
    final byte[] bytes;
    final String file;
    final String ptr;
    final Long size;

    DataSource(byte[] bytes) {
        this.bytes = Objects.requireNonNull(bytes);
        this.file = null;
        this.ptr = null;
        this.size = null;
    }

    DataSource(String file) {
        this.bytes = null;
        this.file = Objects.requireNonNull(file);
        this.ptr = null;
        this.size = null;
    }

    DataSource(Pointer ptr, long size) {
        if (size < 0)
            throw new IllegalArgumentException("size < 0");
        this.bytes = null;
        this.file = null;
        this.ptr = Util.hexAddress(Objects.requireNonNull(ptr));
        this.size = size;
    }

    public static DataSource ofBytes(byte[] bytes) {
        return new DataSource(bytes);
    }

    public static DataSource ofFile(String file) {
        return new DataSource(file);
    }

    /** Дані в пам'яті процесу, наприклад з {@code MemorySegment.address()} або JNA {@code Memory} */
    public static DataSource ofMemory(Pointer ptr, long size) {
        return new DataSource(ptr, size);
    }

    /**
     * Дані від position до limit прямого буфера, наприклад {@code FileChannel.map(...)}.
     * Буфер має лишатися досяжним до кінця виклику
     */
    public static DataSource ofBuffer(ByteBuffer buffer) {
        return new DataSource(Util.address(buffer), buffer.remaining());
    }
}
