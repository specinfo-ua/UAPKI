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
 * Конфігурація провайдера сховищ ключів
 */
public class CmProviderConfig {
    private PfxConfig createPfx;
    private List<Pkcs11ModuleConfig> modules;
    private Boolean subjectKeyId;

    /** PKCS12: як шифруються нові файли */
    public PfxConfig getCreatePfx() { return createPfx; }
    public CmProviderConfig setCreatePfx(PfxConfig createPfx) { this.createPfx = createPfx; return this; }

    /** PKCS11: які модулі завантажити */
    public List<Pkcs11ModuleConfig> getModules() { return modules; }
    public CmProviderConfig setModules(List<Pkcs11ModuleConfig> modules) { this.modules = modules; return this; }

    /** PKCS11: додавати до запиту на сертифікат розширення subjectKeyIdentifier */
    public Boolean getSubjectKeyId() { return subjectKeyId; }
    public CmProviderConfig setSubjectKeyId(Boolean subjectKeyId) { this.subjectKeyId = subjectKeyId; return this; }
}
