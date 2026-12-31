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
 * Параметри методів AUGMENT_CMS і AUGMENT_XADES (параметр options); поле зі значенням null не передається
 */
public class AugmentOptions {
    private Integer revocationFreshness;
    private Boolean onlyCrl;
    private Boolean checkCriticalExtensions;
    private Boolean caRemovesExpiredCerts;

    /** Свіжість даних про скасування, секунди 0-86400 (0 - завжди нові дані); за замовчуванням дані кешів використовуються як є */
    public Integer getRevocationFreshness() { return revocationFreshness; }
    public AugmentOptions setRevocationFreshness(Integer revocationFreshness) { this.revocationFreshness = revocationFreshness; return this; }
    /** Використовувати виключно СВС (за замовчуванням як "validationByCrl" при ініціалізації) */
    public Boolean getOnlyCrl() { return onlyCrl; }
    public AugmentOptions setOnlyCrl(Boolean onlyCrl) { this.onlyCrl = onlyCrl; return this; }
    /** Як у VERIFY: сертифікат з невідомим критичним розширенням непридатний; за замовчуванням false */
    public Boolean getCheckCriticalExtensions() { return checkCriticalExtensions; }
    public AugmentOptions setCheckCriticalExtensions(Boolean checkCriticalExtensions) { this.checkCriticalExtensions = checkCriticalExtensions; return this; }
    /** Як у VERIFY: ЦСК вилучають сертифікати, строк дії яких закінчився, з даних про скасування; за замовчуванням false */
    public Boolean getCaRemovesExpiredCerts() { return caRemovesExpiredCerts; }
    public AugmentOptions setCaRemovesExpiredCerts(Boolean caRemovesExpiredCerts) { this.caRemovesExpiredCerts = caRemovesExpiredCerts; return this; }
}
