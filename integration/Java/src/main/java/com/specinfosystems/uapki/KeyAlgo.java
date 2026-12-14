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
 * Алгоритм ключа
 */
public enum KeyAlgo {
    DSTU4145("1.2.804.2.1.1.1.1.3.1"),
    ECDSA("1.2.840.10045.2.1"),
    RSA("1.2.840.113549.1.1.1"),
    UNSUPPORTED(null);

    private final String oid;

    KeyAlgo(String oid) {
        this.oid = oid;
    }

    /**
     * @return OID алгоритму
     * @throws UapkiException для {@link #UNSUPPORTED}
     */
    public String oid() {
        if (oid == null)
            throw new UapkiException("Непідтримуваний алгоритм ключа");
        return oid;
    }

    private static final String[] DSTU4145_BRANCHES = {
        "1.2.804.2.1.1.1.1.3.1",    //  with GOST 34.311
        "1.2.804.2.1.1.1.1.3.6.1",  //  with Kupyna 256
        "1.2.804.2.1.1.1.1.3.6.2",  //  with Kupyna 384
        "1.2.804.2.1.1.1.1.3.6.3"   //  with Kupyna 512
    };

    /**
     * @param oid OID алгоритму ключа
     * @return алгоритм або {@link #UNSUPPORTED}
     */
    public static KeyAlgo fromOid(String oid) {
        if (oid == null) return UNSUPPORTED;
        //  DSTU 4145 by its four branches - one for each hash (GOST 34.311, Kupyna 256, 384, 512); the basis and the
        //  byte order below them are not told apart. Another branch of 1.2.804.2.1.1.1.1.3 is not DSTU 4145
        for (String branch : DSTU4145_BRANCHES) {
            if (oid.equals(branch) || oid.startsWith(branch + ".")) return DSTU4145;
        }
        switch (oid) {
            case "1.2.840.10045.2.1": return ECDSA;
            case "1.2.840.113549.1.1.1": return RSA;
            default: return UNSUPPORTED;
        }
    }

    /**
     * @return назва для відображення (з ресурсів UapkiResources)
     */
    public String displayName() {
        return UapkiResources.displayName(this);
    }
}
