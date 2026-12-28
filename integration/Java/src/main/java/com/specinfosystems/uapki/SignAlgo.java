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
 * Алгоритм підпису
 */
public enum SignAlgo {
    DSTU4145_GOST34311("1.2.804.2.1.1.1.1.3.1.1"),
    DSTU4145_KUPYNA256("1.2.804.2.1.1.1.1.3.6.1.1"),
    DSTU4145_KUPYNA384("1.2.804.2.1.1.1.1.3.6.2.1"),
    DSTU4145_KUPYNA512("1.2.804.2.1.1.1.1.3.6.3.1"),
    ECDSA_SHA("1.2.840.10045.4.1"),
    ECDSA_SHA224("1.2.840.10045.4.3.1"),
    ECDSA_SHA256("1.2.840.10045.4.3.2"),
    ECDSA_SHA384("1.2.840.10045.4.3.3"),
    ECDSA_SHA512("1.2.840.10045.4.3.4"),
    RSA_PKCS_SHA("1.2.840.113549.1.1.5"),
    RSA_PKCS_SHA224("1.2.840.113549.1.1.14"),
    RSA_PKCS_SHA256("1.2.840.113549.1.1.11"),
    RSA_PKCS_SHA384("1.2.840.113549.1.1.12"),
    RSA_PKCS_SHA512("1.2.840.113549.1.1.13"),
    RSA_PSS("1.2.840.113549.1.1.10"),
    //  ML-DSA (RFC 9881): the identifier of the signature is that of the key
    ML_DSA_44("2.16.840.1.101.3.4.3.17"),
    ML_DSA_65("2.16.840.1.101.3.4.3.18"),
    ML_DSA_87("2.16.840.1.101.3.4.3.19"),
    //  SLH-DSA (RFC 9909): the same
    SLH_DSA_SHA2_128S("2.16.840.1.101.3.4.3.20"),
    SLH_DSA_SHA2_128F("2.16.840.1.101.3.4.3.21"),
    SLH_DSA_SHA2_192S("2.16.840.1.101.3.4.3.22"),
    SLH_DSA_SHA2_192F("2.16.840.1.101.3.4.3.23"),
    SLH_DSA_SHA2_256S("2.16.840.1.101.3.4.3.24"),
    SLH_DSA_SHA2_256F("2.16.840.1.101.3.4.3.25"),
    SLH_DSA_SHAKE_128S("2.16.840.1.101.3.4.3.26"),
    SLH_DSA_SHAKE_128F("2.16.840.1.101.3.4.3.27"),
    SLH_DSA_SHAKE_192S("2.16.840.1.101.3.4.3.28"),
    SLH_DSA_SHAKE_192F("2.16.840.1.101.3.4.3.29"),
    SLH_DSA_SHAKE_256S("2.16.840.1.101.3.4.3.30"),
    SLH_DSA_SHAKE_256F("2.16.840.1.101.3.4.3.31"),
    ECDSA_SHA3_224("2.16.840.1.101.3.4.3.9"),
    ECDSA_SHA3_256("2.16.840.1.101.3.4.3.10"),
    ECDSA_SHA3_384("2.16.840.1.101.3.4.3.11"),
    ECDSA_SHA3_512("2.16.840.1.101.3.4.3.12"),
    RSA_PKCS_SHA512_224("1.2.840.113549.1.1.15"),
    RSA_PKCS_SHA512_256("1.2.840.113549.1.1.16"),
    RSA_PKCS_SHA3_224("2.16.840.1.101.3.4.3.13"),
    RSA_PKCS_SHA3_256("2.16.840.1.101.3.4.3.14"),
    RSA_PKCS_SHA3_384("2.16.840.1.101.3.4.3.15"),
    RSA_PKCS_SHA3_512("2.16.840.1.101.3.4.3.16"),
    RSA_PKCS_SM3("1.2.156.10197.1.504"),
    SM2_SM3("1.2.156.10197.1.501"),
    ED25519("1.3.101.112"),
    ED448("1.3.101.113"),
    DSTU9212_128_64("1.2.804.2.1.1.1.1.3.9.1"),
    DSTU9212_256_128("1.2.804.2.1.1.1.1.3.9.2"),
    DSTU9212_384_192("1.2.804.2.1.1.1.1.3.9.3"),
    DSTU9212_512_256("1.2.804.2.1.1.1.1.3.9.4"),
    UNSUPPORTED(null);

    private final String oid;

    SignAlgo(String oid) {
        this.oid = oid;
    }

    /**
     * @return OID алгоритму підпису
     * @throws UapkiException для {@link #UNSUPPORTED}
     */
    public String oid() {
        if (oid == null)
            throw new UapkiException(0x100E, "UNSUPPORTED_ALG");
        return oid;
    }

    /**
     * @param oid OID алгоритму підпису
     * @return алгоритм або {@link #UNSUPPORTED}
     */
    public static SignAlgo fromOid(String oid) {
        if (oid == null) return UNSUPPORTED;
        if (oid.startsWith("1.2.804.2.1.1.1.1.3.6.1")) return DSTU4145_KUPYNA256;
        if (oid.startsWith("1.2.804.2.1.1.1.1.3.6.2")) return DSTU4145_KUPYNA384;
        if (oid.startsWith("1.2.804.2.1.1.1.1.3.6.3")) return DSTU4145_KUPYNA512;
        for (SignAlgo a : values()) {
            if (a.oid != null && a.oid.equals(oid))
                return a;
        }
        return UNSUPPORTED;
    }

    /**
     * @return true для алгоритму, що підписує самі дані, а не їх геш. ML-DSA і ДСТУ 9212: значення, яке займає
     *         місце гешу (представлення повідомлення), залежить від відкритого ключа підписувача. SLH-DSA і EdDSA:
     *         такого значення немає, підписуються лише самі дані
     */
    public boolean signsMessage() {
        return this == ML_DSA_44 || this == ML_DSA_65 || this == ML_DSA_87 || isSlhDsa()
            || this == ED25519 || this == ED448
            || (compareTo(DSTU9212_128_64) >= 0 && compareTo(DSTU9212_512_256) <= 0);
    }

    /**
     * @return true для SLH-DSA (усіх наборів параметрів)
     */
    public boolean isSlhDsa() {
        return compareTo(SLH_DSA_SHA2_128S) >= 0 && compareTo(SLH_DSA_SHAKE_256F) <= 0;
    }

    /**
     * @return назва для відображення (з ресурсів UapkiResources)
     */
    public String displayName() {
        return UapkiResources.displayName(this);
    }
}
