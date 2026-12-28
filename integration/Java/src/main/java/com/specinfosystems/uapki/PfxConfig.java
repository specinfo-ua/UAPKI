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
 * Параметри створення PKCS#12-сховища (cmProviders.allowedProviders[].config.createPfx, openParams.createPfx методу OPEN)
 */
public class PfxConfig {
    //  The library takes either all of the values or none; these are its own defaults:
    //  AES-256-CBC, PBKDF2 with HMAC-SHA-512, SHA-512
    private String bagCipher = "2.16.840.1.101.3.4.1.42";
    private String bagKdf = "1.2.840.113549.2.11";
    private String macAlgo = "2.16.840.1.101.3.4.2.3";
    private int iterations = 10000;

    public String getBagCipher() { return bagCipher; }
    public PfxConfig setBagCipher(String bagCipher) { this.bagCipher = bagCipher; return this; }

    public String getBagKdf() { return bagKdf; }
    public PfxConfig setBagKdf(String bagKdf) { this.bagKdf = bagKdf; return this; }

    public String getMacAlgo() { return macAlgo; }
    public PfxConfig setMacAlgo(String macAlgo) { this.macAlgo = macAlgo; return this; }

    public int getIterations() { return iterations; }
    public PfxConfig setIterations(int iterations) { this.iterations = iterations; return this; }
}
