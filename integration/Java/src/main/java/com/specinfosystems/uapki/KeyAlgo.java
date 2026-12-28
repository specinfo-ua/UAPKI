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
    //  ML-DSA (FIPS 204): the parameter set is a part of the algorithm, the key has no parameter
    ML_DSA_44("2.16.840.1.101.3.4.3.17"),
    ML_DSA_65("2.16.840.1.101.3.4.3.18"),
    ML_DSA_87("2.16.840.1.101.3.4.3.19"),
    //  SLH-DSA (FIPS 205): the same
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
    //  The key of SM2 is on its own curve, KeyParameter.SM2
    SM2("1.0.14888.3.0.14"),
    //  EdDSA (RFC 8410), DSTU 9212 "Vershyna": signature keys, without a parameter
    ED25519("1.3.101.112"),
    ED448("1.3.101.113"),
    DSTU9212_128_64("1.2.804.2.1.1.1.1.3.9.1"),
    DSTU9212_256_128("1.2.804.2.1.1.1.1.3.9.2"),
    DSTU9212_384_192("1.2.804.2.1.1.1.1.3.9.3"),
    DSTU9212_512_256("1.2.804.2.1.1.1.1.3.9.4"),
    //  X25519, X448 (RFC 8410): key agreement; ML-KEM (FIPS 203), DSTU 8961 "Skelya": key encapsulation
    X25519("1.3.101.110"),
    X448("1.3.101.111"),
    ML_KEM_512("2.16.840.1.101.3.4.4.1"),
    ML_KEM_768("2.16.840.1.101.3.4.4.2"),
    ML_KEM_1024("2.16.840.1.101.3.4.4.3"),
    DSTU8961_256_128("1.2.804.2.1.1.1.1.3.10.1"),
    DSTU8961_384_192("1.2.804.2.1.1.1.1.3.10.2"),
    DSTU8961_512_256("1.2.804.2.1.1.1.1.3.10.3"),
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
            throw new UapkiException(0x100E, "UNSUPPORTED_ALG");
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
            case "2.16.840.1.101.3.4.3.17": return ML_DSA_44;
            case "2.16.840.1.101.3.4.3.18": return ML_DSA_65;
            case "2.16.840.1.101.3.4.3.19": return ML_DSA_87;
            case "2.16.840.1.101.3.4.3.20": return SLH_DSA_SHA2_128S;
            case "2.16.840.1.101.3.4.3.21": return SLH_DSA_SHA2_128F;
            case "2.16.840.1.101.3.4.3.22": return SLH_DSA_SHA2_192S;
            case "2.16.840.1.101.3.4.3.23": return SLH_DSA_SHA2_192F;
            case "2.16.840.1.101.3.4.3.24": return SLH_DSA_SHA2_256S;
            case "2.16.840.1.101.3.4.3.25": return SLH_DSA_SHA2_256F;
            case "2.16.840.1.101.3.4.3.26": return SLH_DSA_SHAKE_128S;
            case "2.16.840.1.101.3.4.3.27": return SLH_DSA_SHAKE_128F;
            case "2.16.840.1.101.3.4.3.28": return SLH_DSA_SHAKE_192S;
            case "2.16.840.1.101.3.4.3.29": return SLH_DSA_SHAKE_192F;
            case "2.16.840.1.101.3.4.3.30": return SLH_DSA_SHAKE_256S;
            case "2.16.840.1.101.3.4.3.31": return SLH_DSA_SHAKE_256F;
            case "1.0.14888.3.0.14": return SM2;
            case "1.3.101.112": return ED25519;
            case "1.3.101.113": return ED448;
            case "1.3.101.110": return X25519;
            case "1.3.101.111": return X448;
            case "1.2.804.2.1.1.1.1.3.9.1": return DSTU9212_128_64;
            case "1.2.804.2.1.1.1.1.3.9.2": return DSTU9212_256_128;
            case "1.2.804.2.1.1.1.1.3.9.3": return DSTU9212_384_192;
            case "1.2.804.2.1.1.1.1.3.9.4": return DSTU9212_512_256;
            case "2.16.840.1.101.3.4.4.1": return ML_KEM_512;
            case "2.16.840.1.101.3.4.4.2": return ML_KEM_768;
            case "2.16.840.1.101.3.4.4.3": return ML_KEM_1024;
            case "1.2.804.2.1.1.1.1.3.10.1": return DSTU8961_256_128;
            case "1.2.804.2.1.1.1.1.3.10.2": return DSTU8961_384_192;
            case "1.2.804.2.1.1.1.1.3.10.3": return DSTU8961_512_256;
            default: return UNSUPPORTED;
        }
    }

    /**
     * @return true для ML-DSA (усіх наборів параметрів)
     */
    public boolean isMlDsa() {
        return this == ML_DSA_44 || this == ML_DSA_65 || this == ML_DSA_87;
    }

    /**
     * @return true для SLH-DSA (усіх наборів параметрів)
     */
    public boolean isSlhDsa() {
        return compareTo(SLH_DSA_SHA2_128S) >= 0 && compareTo(SLH_DSA_SHAKE_256F) <= 0;
    }

    /**
     * @return true для ключа інкапсуляції: ML-KEM, ДСТУ 8961
     */
    public boolean isKem() {
        return compareTo(ML_KEM_512) >= 0 && compareTo(DSTU8961_512_256) <= 0;
    }

    /**
     * @return назва для відображення (з ресурсів UapkiResources)
     */
    public String displayName() {
        return UapkiResources.displayName(this);
    }
}
