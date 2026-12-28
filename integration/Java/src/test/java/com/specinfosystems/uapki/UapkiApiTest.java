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

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The other methods of a session: certificates, keys, digest, CSR, CRLs, encryption
 */
class UapkiApiTest {
    private static final byte[] DATA = "The quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.US_ASCII);

    private static TestEnv env;
    private static Uapki uapki;

    @BeforeAll
    static void setUp() throws Exception {
        env = TestEnv.create("api");
        uapki = new Uapki();
        uapki.init(env.config(env.certDir("certs"), true));
        //  A key whose certificate has all the extensions of a qualified one
        uapki.openKeyStorage(env.keyFile("full"), TestEnv.P12_PASSWORD, KeyStorageOpenMode.RO);
    }

    @AfterAll
    static void tearDown() {
        if (uapki != null) {
            if (uapki.getOpenedKeyStorage() != null)
                uapki.closeKeyStorage();
            if (uapki.getUapkiInfo() != null)
                uapki.deinit();
            uapki.close();
        }
        if (env != null)
            env.deleteWork();
    }

    private static Key key() {
        return uapki.getOpenedKeyStorage().storage().keys().get(0);
    }

    @Test
    void storageAndKeys() {
        OpenedKeyStorageInfo storage = uapki.getOpenedKeyStorage();
        assertEquals(KeyStorageOpenMode.RO, storage.mode());
        assertEquals("PKCS12", storage.storage().providerId());
        assertFalse(storage.storageInfo().mechanisms().isEmpty());
        assertTrue(storage.storageInfo().mechanisms().get(0).keyParams().size() > 0);
        assertFalse(storage.storage().keys().isEmpty());

        Key key = key();
        assertEquals(KeyAlgo.DSTU4145, key.keyAlgo());
        assertFalse(key.name().isEmpty());
        assertNotNull(key.dateTime());
        assertFalse(key.keyAlgoAndParamDisplay().isEmpty());

        assertThrows(UapkiException.class, () -> uapki.changePassword("new"), "the storage is read-only");
        assertEquals(1, uapki.getUapkiInfo().providers().size());
        assertTrue(uapki.getKeyStorages().isEmpty(), "PKCS12 does not list storages");
    }

    @Test
    void certificates() {
        Key key = key();
        uapki.selectKey(key);
        Certificate cert = uapki.getSelectedKey().cert();
        assertNotNull(cert);
        assertEquals(uapki.getSelectedKey().key().certId(), cert.id());
        assertEquals(key.id(), uapki.getSelectedKey().key().id());
        assertFalse(cert.subject().asString().isEmpty());
        assertTrue(cert.keyUsage().digitalSignature());
        assertFalse(cert.isCa());
        assertFalse(cert.subjectKeyIdentifier().isEmpty());
        assertEquals(KeyAlgo.DSTU4145, cert.subjectPublicKeyInfo().algorithm());
        assertNotNull(cert.subjectPublicKeyInfo().parameters());
        assertTrue(cert.notAfter().isAfter(cert.notBefore()));
        //  derived from the extensions
        assertTrue(cert.isQualified());
        assertTrue(cert.isQscd());
        assertEquals("http://pki.uapki-test.invalid/pds", cert.qualifiedStatementInfo());
        assertEquals(List.of("0000000000", "00000000", "000000", "TEST", "00000000-00000"),
                List.of(cert.drfo(), cert.edrpou(), cert.nbu(), cert.spfm(), cert.eddr()));
        assertFalse(cert.freshestCrl().isEmpty());
        assertFalse(cert.timeStamping().isEmpty());
        assertFalse(cert.ocsp().isEmpty());
        assertFalse(cert.crlDistributionPoints().isEmpty());
        assertFalse(cert.certificatePolicies().isEmpty());
        byte[] der = uapki.getCert(cert.id());
        assertTrue(der.length > 0);

        List<CertificateShortInfo> infos = uapki.getCertsShortInfoList();
        assertFalse(infos.isEmpty());
        assertEquals(infos.size(), uapki.getCerts().size());
        assertEquals(1, uapki.getCertsShortInfoList(false, 0, 1, null).size());

        CertValidation validation = uapki.verifyCert(cert.id());
        assertEquals(cert.id(), validation.subjectCertId());
        assertNotNull(validation.validateTime());

        AddedCert added = uapki.importCert(der, false, false);
        assertNotNull(added);
        assertEquals(cert.id(), added.certId());
        assertFalse(added.isUnique());

        assertEquals(7, uapki.getAllCrls().size());
    }

    @Test
    void digestRandomCsr() {
        assertEquals(32, uapki.getDigest(DATA, HashAlgo.GOST34311).length);
        assertEquals(64, uapki.getDigest(DATA, null, SignAlgo.DSTU4145_KUPYNA512).length);
        assertEquals(16, uapki.getRandomBytes(16).length);

        uapki.selectKey(key());
        byte[] csr = uapki.getCsr();
        VerifyCsrInfo info = uapki.verifyCsr(csr);
        assertEquals("VALID", info.statusSignature());
        assertEquals(KeyAlgo.DSTU4145, info.subjectPublicKeyInfo().algorithm());
    }

    @Test
    void encryptDecrypt() throws Exception {
        //  Without a KDF the library chooses it by the key of each recipient, so one envelope serves different keys
        List<String> names = List.of("dstu4145-encryption", "dstu8961-1", "ecdh-p256", "x25519", "rsa-2048-encryption", "ml-kem-768");
        try (Uapki session = new Uapki()) {
            session.init(env.config(env.certDir("recipients"), true));
            byte[] encrypted = session.encrypt(DATA, names.stream().map(env::certId).toList());
            for (String name : names) {
                env.selectKey(session, name);
                DecryptedData decrypted = session.decrypt(encrypted);
                assertArrayEquals(DATA, decrypted.content().bytes(), name);
                session.closeKeyStorage();
            }
            session.deinit();
        }
    }

    @Test
    void algorithmsOfTheStorage() {
        for (MechanismInfo mechanism : uapki.getOpenedKeyStorage().storageInfo().mechanisms()) {
            if (mechanism.name().contains("WRAP"))
                continue;
            assertNotEquals(KeyAlgo.UNSUPPORTED, mechanism.algo(), mechanism.name());
            assertEquals(mechanism.keyParamRaw().size(), mechanism.keyParams().size(), mechanism.name());
            assertEquals(mechanism.signAlgoRaw().size(), mechanism.signAlgos().size(), mechanism.name());
        }
        for (HashAlgo hash : HashAlgo.values())
            if (hash != HashAlgo.UNSUPPORTED)
                assertTrue(uapki.getDigest(DATA, hash).length >= 20, hash.name());
    }

    @Test
    void keysOfNewAlgorithms() throws Exception {
        try (Uapki session = new Uapki()) {
            session.init(env.config(env.certDir("new-certs"), true));
            session.openKeyStorage(env.dir("new-keys") + "keys.p12", TestEnv.P12_PASSWORD, KeyStorageOpenMode.CREATE);
            for (KeyAlgo algo : List.of(KeyAlgo.SM2, KeyAlgo.ED25519, KeyAlgo.ED448, KeyAlgo.DSTU9212_128_64, KeyAlgo.X25519, KeyAlgo.ML_KEM_512, KeyAlgo.DSTU8961_256_128)) {
                KeyParameter parameter = algo == KeyAlgo.SM2 ? KeyParameter.SM2 : KeyParameter.NONE;
                String id = session.generateKey(algo.name(), "", algo.oid(), parameter.oid(), false);
                session.updateKeysInOpenedStorage();
                Key key = session.getOpenedKeyStorage().storage().keys().stream().filter(k -> k.id().equals(id)).findFirst().orElseThrow();
                assertEquals(algo, key.keyAlgo());
                assertEquals(parameter, key.keyParam());
                //  A key without a parameter: the name of the algorithm alone
                if (parameter == KeyParameter.NONE)
                    assertEquals(algo.displayName(), key.keyAlgoAndParamDisplay());
                if (algo.isKem() || algo == KeyAlgo.X25519)
                    continue;
                session.selectKey(id);
                VerifyCsrInfo csr = session.verifyCsr(session.getCsr());
                assertEquals("VALID", csr.statusSignature());
                assertEquals(algo, csr.subjectPublicKeyInfo().algorithm());
                assertNotEquals(SignAlgo.UNSUPPORTED, csr.signatureInfo().signAlgo());
            }
            session.closeKeyStorage();
            session.deinit();
        }
    }

    @Test
    void keyIsCarriedToAnotherStorage() throws Exception {
        try (Uapki session = new Uapki()) {
            session.init(env.config(env.certDir("carried-certs"), true));
            String dir = env.dir("carried-keys");
            session.openKeyStorage(dir + "first.p12", TestEnv.P12_PASSWORD, KeyStorageOpenMode.CREATE);
            String id = session.generateKey("SIG", "", KeyAlgo.ECDSA.oid(), KeyParameter.P256.oid(), false);
            session.selectKey(id);
            KeyState state = session.getKeyState();
            assertTrue(state.ready());
            assertEquals(KeyPresence.NONE, state.presence());
            byte[] exported = session.exportKey();
            session.closeKeyStorage();

            session.openKeyStorage(dir + "second.p12", TestEnv.P12_PASSWORD, KeyStorageOpenMode.CREATE);
            assertEquals(id, session.importKey(exported, "SIG", false));
            assertEquals("VALID", session.verifyCsr(session.getCsr()).statusSignature());
            session.closeKeyStorage();
            session.deinit();
        }
    }

    @Test
    void requestInTwoPasses() {
        uapki.selectKey(key());
        VerifyCsrInfo info = uapki.verifyCsr(uapki.getCsr());
        SubjectPublicKeyInfo publicKey = info.subjectPublicKeyInfo();
        TwoPassTbs step1 = uapki.buildCsrStep1(new CsrStep1Params(publicKey.algorithmRaw(), publicKey.parametersRaw(), publicKey.publicKeyRaw())
                .setSubjectKeyIdentifier(new byte[32]).setExtendedKeyUsage(List.of("1.3.6.1.5.5.7.3.4")).setDigestAlgo(HashAlgo.GOST34311));
        assertArrayEquals(uapki.getDigest(step1.bytes(), HashAlgo.GOST34311), step1.digestBytes());
        byte[] value = uapki.sign(List.of(step1.bytes()), SignAlgo.DSTU4145_GOST34311, SignatureFormat.RAW, true).get(0);
        VerifyCsrInfo twoPass = uapki.verifyCsr(uapki.buildCsrStep2(step1.bytes(), SignAlgo.DSTU4145_GOST34311, value));
        assertEquals("VALID", twoPass.statusSignature());
        assertEquals("1.3.6.1.5.5.7.3.4", twoPass.extensionRequest().extendedKeyUsage().get(0));
    }
}
