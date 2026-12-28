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

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * The status of the certificate: nothing is signed with a certificate that is not good, and VERIFY tells it
 */
class UapkiStatusTest {
    private static final List<byte[]> DATA = List.of("The quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.US_ASCII));

    private static TestEnv env;
    private static Uapki uapki;

    @BeforeAll
    static void setUp() throws Exception {
        env = TestEnv.create("status");
        uapki = new Uapki();
        uapki.init(env.trustingConfig(env.certDir("certs")));
    }

    @AfterAll
    static void tearDown() {
        if (uapki != null) {
            uapki.deinit();
            uapki.close();
        }
        if (env != null)
            env.deleteWork();
    }

    private static byte[] sign(String name) {
        env.selectKey(uapki, name);
        try {
            SignAlgo algo = switch (uapki.getSelectedKey().key().keyAlgo()) {
                case RSA -> SignAlgo.RSA_PKCS_SHA256;
                case DSTU4145 -> SignAlgo.DSTU4145_KUPYNA256;
                default -> SignAlgo.ECDSA_SHA256;
            };
            return uapki.sign(DATA, algo, SignatureFormat.CADES_BES, false).get(0);
        } finally {
            uapki.closeKeyStorage();
        }
    }

    @Test
    void goodCertificates() {
        for (String name : List.of("dstu4145-m257", "ecdsa-p256", "rsa-2048", "full"))
            assertEquals("TOTAL-VALID", uapki.verify(sign(name), null, "FULL").signatureInfos().get(0).status(), name);
    }

    @Test
    void signingIsRefused() {
        Map<String, String> errors = Map.of("dstu4145-m257-revoked", "CERT_STATUS_REVOKED", "ecdsa-p256-revoked", "CERT_STATUS_REVOKED",
                "rsa-2048-revoked", "CERT_STATUS_REVOKED", "full-revoked", "CERT_STATUS_REVOKED", "on-hold", "CERT_STATUS_REVOKED",
                "issuer-revoked", "CERT_STATUS_REVOKED", "expired", "CERT_VALIDITY_NOT_AFTER_ERROR",
                "not-yet-valid", "CERT_VALIDITY_NOT_BEFORE_ERROR", "no-crl", "CRL_NOT_FOUND");
        errors.forEach((name, error) -> assertEquals(error, assertThrows(UapkiException.class, () -> sign(name), name).getErrorName(), name));
    }

    @Test
    void sampleSignatures() throws Exception {
        for (JsonElement it : env.signatures()) {
            JsonObject sample = it.getAsJsonObject();
            String file = sample.get("file").getAsString();
            byte[] content = sample.has("content") ? Files.readAllBytes(env.pki.resolve(sample.get("content").getAsString())) : null;
            ValidationResult result = uapki.verify(Files.readAllBytes(env.pki.resolve(file)), content, "FULL");
            assertEquals(sample.get("status").getAsString(), result.signatureInfos().get(0).status(), file);
        }
    }
}
