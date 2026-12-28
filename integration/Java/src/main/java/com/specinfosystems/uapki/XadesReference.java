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

/**
 * Що підписано XAdES-підписом (метод VERIFY)
 *
 * @param scope   "DOCUMENT" - увесь документ, "ELEMENT" - його елемент, "EXTERNAL" - дані окремо від підпису, "NONE" - перетворення не
 *                лишають від документа нічого, його не підписано
 * @param element назва підписаного елемента (ELEMENT)
 * @param inManifest дані перелічено в підписаному ds:Manifest, а не в самому підписі
 * @param bytes   підписані байти після перетворень (крім EXTERNAL)
 * @param sameDataAs замість bytes: індекс (від 0) елемента references з тими самими даними
 */
public record XadesReference(String uri, String scope, String element, String type, String mimeType, String description,
                             @SerializedName("digestAlgo") String digestAlgoOid, byte[] digestValue, String status, boolean inManifest,
                             byte[] bytes, Integer sameDataAs) {
}
