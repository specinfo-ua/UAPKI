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

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * JSON names, adapters, requests, enums and messages (without the native library)
 */
class JsonTest {
    @Test
    void requestsAreEscaped() {
        String req = Json.request("CHANGE_PASSWORD", p -> p.name("newPassword").value("a\"b\\c</ї>"));
        assertEquals("{\"method\":\"CHANGE_PASSWORD\",\"parameters\":{\"newPassword\":\"a\\\"b\\\\c</ї>\"}}", req);
        assertEquals("{\"method\":\"VERSION\"}", Json.request("VERSION"));
        assertEquals("{\"method\":\"LIST_CRLS\",\"parameters\":{\"pageSize\":null}}",
                Json.request("LIST_CRLS", p -> p.name("pageSize").value((Integer) null)));
    }

    @Test
    void configNamesAndNulls() {
        Config config = new Config()
                .setCmProviders(new CmProvidersParams().setDir("C:\\dir\\").setAllowedProviders(List.of(new CmProviderParams("cm-pkcs12"))))
                .setTsp(new TspParams().setUrl(List.of("http://tsp")))
                .setOffline(true);
        assertEquals("{\"method\":\"INIT\",\"parameters\":{\"cmProviders\":{\"dir\":\"C:\\\\dir\\\\\",\"allowedProviders\":[{\"lib\":\"cm-pkcs12\"}]},"
                + "\"tsp\":{\"url\":\"http://tsp\"},\"offline\":true}}", Json.requestObject("INIT", config));

        Config parsed = Json.fromJson("{\"tsp\":{\"url\":[\"a\",\"b\"]},\"validationByCrl\":false}", Config.class);
        assertEquals(List.of("a", "b"), parsed.getTsp().getUrl());
        assertEquals(Boolean.FALSE, parsed.getValidationByCrl());
        assertTrue(Json.gson.toJson(parsed.getTsp()).contains("\"url\":[\"a\",\"b\"]"));
    }

    @Test
    void trustListAddresses() {
        Config config = new Config().setTrustListCache(new TrustListCacheParams().setTrustListSignerCerts(List.of("AQID"))
                .setTrustListUrls(List.of("https://tl/a.xml")));
        assertEquals("{\"method\":\"INIT\",\"parameters\":{\"trustListCache\":{\"trustListSignerCerts\":[\"AQID\"],\"trustListUrls\":[\"https://tl/a.xml\"]}}}",
                Json.requestObject("INIT", config));

        TrustListCacheInfo info = Json.fromJson("{\"updates\":[{\"url\":\"https://tl/a.xml\",\"checkTime\":\"2026-10-02 08:15:00\",\"state\":\"UPDATED\","
                + "\"listId\":\"https://tl/a.xml\"},{\"url\":\"https://tl/b.xml\",\"checkTime\":\"2026-10-02 08:15:05\",\"state\":\"FAILED\","
                + "\"errorCode\":4133,\"error\":\"HTTP_STATUS_NOT_OK\"}]}", TrustListCacheInfo.class);
        assertEquals(0, info.countLists());
        TrustListUpdateInfo updated = info.updates().get(0), failed = info.updates().get(1);
        assertEquals(List.of("https://tl/a.xml", Instant.parse("2026-10-02T08:15:00Z"), "UPDATED", 0, "https://tl/a.xml"),
                List.of(updated.url(), updated.checkTime(), updated.state(), updated.errorCode(), updated.listId()));
        assertEquals(List.of("FAILED", 0x1025, "HTTP_STATUS_NOT_OK"), List.of(failed.state(), failed.errorCode(), failed.error()));
        assertNull(failed.listId());
    }

    @Test
    void bytesAreBase64() {
        String json = Json.gson.toJson(new AddSignature().setBytes(new byte[] { 1, 2, 3 }).setIsSignerInfo(true));
        assertEquals("{\"bytes\":\"AQID\",\"isSignerInfo\":true}", json);
        assertArrayEquals(new byte[] { 1, 2, 3 }, Json.fromJson(json, AddSignature.class).getBytes());
    }

    @Test
    void responses() {
        Json.Response response = Json.parseResponse(
                "{\"errorCode\":0,\"method\":\"X\",\"result\":{\"CN\":\"Name\",\"expired\":true,\"validity\":{\"notBefore\":\"2024-01-02 03:04:05\",\"notAfter\":\"2025-01-02 03:04\"}}}");
        CertChainInfo info = response.result(CertChainInfo.class);
        assertEquals("Name", info.cn());
        assertTrue(info.expired());
        assertEquals("", info.subjectCertId());
        assertEquals(Instant.parse("2024-01-02T03:04:05Z"), info.validity().notBefore());
        assertEquals(Instant.parse("2025-01-02T03:04:00Z"), info.validity().notAfter());

        DistinguishedName dn = Json.fromJson("{\"C\":\"UA\",\"SERIALNUMBER\":\"TINUA-1\",\"CN\":\"Test\"}", DistinguishedName.class);
        assertEquals("CN=Test; SERIALNUMBER=TINUA-1; C=UA", dn.asString());

        ValidateByOcspInfo byKeyId = Json.fromJson("{\"responderId\":\"0102\",\"nextUpdate\":\"2024-01-01 00:00:00\"}", ValidateByOcspInfo.class);
        assertEquals("0102", byKeyId.responderId().idByKeyId());
        assertEquals(Instant.parse("2024-01-01T00:00:00Z"), byKeyId.nextUpdate());
        ValidateByOcspInfo byName = Json.fromJson("{\"responderId\":{\"CN\":\"OCSP\"}}", ValidateByOcspInfo.class);
        assertEquals("OCSP", byName.responderId().idByName().cn());
        assertNull(byName.responderId().idByKeyId());
        assertEquals("{\"CN\":\"OCSP\"}", Json.gson.toJson(byName.responderId()));

        //  Відповідь без підпису: bytes() - порожній масив, а не null (buildCmsStep2 дає на це UapkiException)
        assertEquals(0, Json.fromJson("{}", SignedDocument.class).bytes().length);

        UapkiException e = assertThrows(UapkiException.class, () -> Json.parseResponse("not json{"));
        assertEquals(0x2001, e.getErrorCode());
    }

    @Test
    void enums() {
        assertEquals("1.2.804.2.1.1.1.1.3.1.1", SignAlgo.DSTU4145_GOST34311.oid());
        assertEquals(SignAlgo.DSTU4145_KUPYNA256, SignAlgo.fromOid("1.2.804.2.1.1.1.1.3.6.1.1"));
        assertEquals(SignAlgo.UNSUPPORTED, SignAlgo.fromOid("1.2.3"));
        assertEquals(KeyAlgo.DSTU4145, KeyAlgo.fromOid("1.2.804.2.1.1.1.1.3.1.1"));
        assertEquals(KeyParameter.M257_PB, KeyParameter.fromOid("1.2.804.2.1.1.1.1.3.1.1.2.6"));
        assertEquals(KeyParameter.M257_PB, KeyParameter.fromDer(Util.fromHex("060D2A862402010101010301010206"), KeyAlgo.DSTU4145));
        assertEquals(KeyParameter.P256, KeyParameter.fromDer(Util.fromHex("06082A8648CE3D030107"), KeyAlgo.ECDSA));
        assertEquals(HashAlgo.SHA3_256, HashAlgo.fromOid("2.16.840.1.101.3.4.2.8"));
        assertThrows(UapkiException.class, () -> KeyParameter.fromOid("1.2.3"));
        assertThrows(UapkiException.class, SignAlgo.UNSUPPORTED::oid);
        assertEquals("CAdES-BES", SignatureFormat.CADES_BES.value());
        assertEquals("CAdES-XL", SignatureFormat.CADES_LT.value());
        assertEquals("[[CADES_LT]]", SignatureFormat.CADES_LT.displayName());
        assertTrue(SignAlgo.DSTU4145_GOST34311.displayName().contains("34.311"));
        assertEquals("", KeyUsage.ANY.displayName());
    }

    @Test
    void exceptions() {
        UapkiException e = assertThrows(UapkiException.class, () -> Json.parseResponse(
                "{\"errorCode\":4179,\"method\":\"VERIFY_CERT\",\"result\":{\"expectedCrls\":[{\"url\":\"http://crl\"}]},\"error\":\"CRL_NOT_FOUND\"}")
                .throwOnError());
        assertEquals(0x1053, e.getErrorCode());
        assertEquals("CRL_NOT_FOUND", e.getErrorName());
        assertEquals("CRL_NOT_FOUND (0x1053)", e.getMessage());
        assertEquals("http://crl", e.getDetails().expectedCrls().get(0).url());

        e = assertThrows(UapkiException.class, () -> Json.parseResponse("{\"errorCode\":4779,\"method\":\"X\",\"result\":{}}").throwOnError());
        assertEquals("", e.getErrorName());
        assertEquals("0x12AB", e.getMessage());
    }

    @Test
    void keysOfATokenWithAButtonAndPiv() {
        Key key = Json.gson.fromJson("{\"id\":\"AB\",\"presence\":\"BUTTON_EACH\",\"pivSlot\":\"9C\"}", Key.class);
        assertEquals(KeyPresence.BUTTON_EACH, key.presence());
        assertTrue(key.needsButton());
        assertEquals("9C", key.pivSlot());
        key = Json.gson.fromJson("{\"id\":\"AB\"}", Key.class);
        assertEquals(KeyPresence.NONE, key.presence());
        assertFalse(key.needsButton());

        assertTrue(Json.gson.fromJson("{\"mechanisms\":[],\"piv\":true}", KeyStorageInfo.class).piv());
        KeyState state = Json.gson.fromJson("{\"presence\":\"BUTTON\",\"buttonPressed\":false,\"ready\":false}", KeyState.class);
        assertEquals(KeyPresence.BUTTON, state.presence());
        assertFalse(state.buttonPressed() || state.ready());
        assertTrue(Json.gson.fromJson("{}", KeyState.class).ready());
    }

    @Test
    void certKeyUsage() {
        CertKeyUsage ku = CertKeyUsage.fromInt(0x3);
        assertTrue(ku.digitalSignature() && ku.contentCommitment());
        assertEquals(3, ku.asInt());
        assertEquals("", CertKeyUsage.NONE.asString());
    }

    @Test
    void mlDsa() {
        assertEquals(KeyAlgo.ML_DSA_65, KeyAlgo.fromOid("2.16.840.1.101.3.4.3.18"));
        assertEquals(SignAlgo.ML_DSA_65, SignAlgo.fromOid("2.16.840.1.101.3.4.3.18"));
        assertEquals("2.16.840.1.101.3.4.3.19", SignAlgo.ML_DSA_87.oid());
        assertTrue(SignAlgo.ML_DSA_44.signsMessage());
        assertFalse(SignAlgo.ECDSA_SHA256.signsMessage());
        assertTrue(KeyAlgo.ML_DSA_44.isMlDsa());
        assertEquals(KeyParameter.NONE, KeyParameter.fromOid(""));
        assertEquals(HashAlgo.SHAKE256.oid(), "2.16.840.1.101.3.4.2.12");
        assertEquals(1952 * 8, new SubjectPublicKeyInfo(null, "2.16.840.1.101.3.4.3.18", null, new byte[1952]).publicKeyBits());
    }

    @Test
    void slhDsa() {
        assertEquals(KeyAlgo.SLH_DSA_SHA2_128S, KeyAlgo.fromOid("2.16.840.1.101.3.4.3.20"));
        assertEquals(SignAlgo.SLH_DSA_SHAKE_256F, SignAlgo.fromOid("2.16.840.1.101.3.4.3.31"));
        assertEquals("SLH-DSA-SHAKE-192s", KeyAlgo.SLH_DSA_SHAKE_192S.displayName());
        assertTrue(KeyAlgo.SLH_DSA_SHAKE_256F.isSlhDsa());
        assertFalse(KeyAlgo.ML_DSA_87.isSlhDsa());
        assertFalse(KeyAlgo.UNSUPPORTED.isSlhDsa());
        assertTrue(SignAlgo.SLH_DSA_SHA2_128F.signsMessage());
        assertEquals(256, new SubjectPublicKeyInfo(null, "2.16.840.1.101.3.4.3.20", null, new byte[32]).publicKeyBits());
    }

    @Test
    void everyAlgorithmHasItsIdentifierAndName() {
        for (KeyAlgo a : KeyAlgo.values())
            if (a != KeyAlgo.UNSUPPORTED) {
                assertEquals(a, KeyAlgo.fromOid(a.oid()));
                assertFalse(a.displayName().startsWith("[["), a.name());
            }
        for (SignAlgo a : SignAlgo.values())
            if (a != SignAlgo.UNSUPPORTED) {
                assertEquals(a, SignAlgo.fromOid(a.oid()));
                assertFalse(a.displayName().startsWith("[["), a.name());
            }
        assertEquals("", KeyParameter.NONE.displayName());
        assertTrue(SignAlgo.ED25519.signsMessage() && SignAlgo.DSTU9212_128_64.signsMessage() && SignAlgo.DSTU9212_512_256.signsMessage());
        assertFalse(SignAlgo.SM2_SM3.signsMessage() || SignAlgo.UNSUPPORTED.signsMessage());
        assertTrue(KeyAlgo.ML_KEM_512.isKem() && KeyAlgo.DSTU8961_512_256.isKem());
        assertFalse(KeyAlgo.X448.isKem() || KeyAlgo.UNSUPPORTED.isKem());
    }

    @Test
    void sm2IsToldByItsCurve() {
        SubjectPublicKeyInfo sm2 = new SubjectPublicKeyInfo(null, "1.2.840.10045.2.1", Util.fromHex("06082A811CCF5501822D"), new byte[33]);
        assertEquals(KeyAlgo.SM2, sm2.algorithm());
        assertEquals(KeyParameter.SM2, sm2.parameters());
        assertEquals(256, sm2.publicKeyBits());
    }

    @Test
    void dstu4145ByItsBranches() {
        assertEquals(KeyAlgo.DSTU4145, KeyAlgo.fromOid("1.2.804.2.1.1.1.1.3.1"));
        assertEquals(KeyAlgo.DSTU4145, KeyAlgo.fromOid("1.2.804.2.1.1.1.1.3.1.1"));
        assertEquals(KeyAlgo.DSTU4145, KeyAlgo.fromOid("1.2.804.2.1.1.1.1.3.6.3.1"));
        assertEquals(KeyAlgo.UNSUPPORTED, KeyAlgo.fromOid("1.2.804.2.1.1.1.1.3.7"));
        assertEquals(KeyAlgo.UNSUPPORTED, KeyAlgo.fromOid("1.2.804.2.1.1.1.1.3.10"));

        MechanismInfo mechanism = Json.fromJson("{\"id\":\"1.2.804.2.1.1.1.1.3.1\",\"signAlgo\":[\"1.2.804.2.1.1.1.1.3.1.1\",\"1.2.3\"]}", MechanismInfo.class);
        assertEquals(List.of(SignAlgo.DSTU4145_GOST34311), mechanism.signAlgos());
    }

    @Test
    void publicKeyBits() {
        byte[] rsa = new byte[4 + 4 + 257 + 5];
        rsa[0] = 0x30; rsa[1] = (byte) 0x82; rsa[2] = 0x01; rsa[3] = 0x0A;
        rsa[4] = 0x02; rsa[5] = (byte) 0x82; rsa[6] = 0x01; rsa[7] = 0x01;
        rsa[9] = (byte) 0x80;
        assertEquals(2048, new SubjectPublicKeyInfo(null, "1.2.840.113549.1.1.1", null, rsa).publicKeyBits());
        assertEquals(0, new SubjectPublicKeyInfo(null, "1.2.840.113549.1.1.1", null, new byte[] { 0x30, (byte) 0x82 }).publicKeyBits());
        assertEquals(0, new SubjectPublicKeyInfo(null, "1.2.840.113549.1.1.1", null, null).publicKeyBits());
        assertEquals(0, new SubjectPublicKeyInfo(null, "1.2.840.10045.2.1", null, null).publicKeyBits());
        byte[] ec = new byte[65];
        ec[0] = 0x04;
        assertEquals(256, new SubjectPublicKeyInfo(null, "1.2.840.10045.2.1", null, ec).publicKeyBits());
    }

    @Test
    void keyGeneratedTime() {
        assertEquals(Instant.parse("2026-12-14T15:07:00Z"), Json.fromJson("{\"id\":\"01\",\"label\":\"SIG:2026-12-14 15:07\"}", Key.class).generatedTime());
        assertNull(Json.fromJson("{\"id\":\"01\",\"label\":\"SIG:yesterday\"}", Key.class).generatedTime());
        assertNull(Json.fromJson("{\"id\":\"01\",\"label\":\"SIGN-1\"}", Key.class).generatedTime());
        assertTrue(Json.fromJson("{\"id\":\"01\",\"label\":\"KEP:2026-12-14 15:07\"}", Key.class).name().endsWith("2026-12-14 15:07 UTC"));

        KeyStorageInfo info = Json.fromJson("{\"mechanisms\":[],\"certsNotRead\":2}", KeyStorageInfo.class);
        assertEquals(2, info.certsNotRead());
        assertNull(Json.fromJson("{\"mechanisms\":[]}", KeyStorageInfo.class).certsNotRead());
    }
}
