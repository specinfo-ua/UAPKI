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

import com.sun.jna.Memory;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static com.specinfosystems.uapki.TestEnv.P12_PASSWORD;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The methods of the library and their parameters that the other tests do not use
 */
class UapkiMethodsTest {
    private static final String OID_DATA = "1.2.840.113549.1.7.1";
    //  Values of the attributes complete-certificate-references and complete-revocation-references (EN 319 122-1, A.1.1, A.1.2):
    //  the certificate 05 of "Test CA" with the hash DD..DD; its CRL 1234 with the hash AA..AA and the OCSP response of the key
    //  BB..BB with the hash CC..CC
    private static final String CERTIFICATE_REFS = "MFAwTjAvMAsGCWCGSAFlAwQCAQQg3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d0wGzAWpBQwEjEQMA4GA1UEAwwHVGVzdCBDQQIBBQ==";
    private static final String REVOCATION_REFS = "MIHJMIHGoGAwXjBcMFowLzALBglghkgBZQMEAgEEIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqMCcwEjEQMA4GA1UE"
            + "AwwHVGVzdCBDQRcNMjMwNjAxMTAyMDMwWgICEjShYjBgMF4wXDApohYEFLu7u7u7u7u7u7u7u7u7u7u7u7u7GA8yMDIzMDYwMTEw"
            + "MjAzMFowLzALBglghkgBZQMEAgEEIMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM";
    //  Name: CN=Test
    private static final byte[] SUBJECT = Util.fromHex("300F310D300B06035504030C0454657374");
    //  Extensions: keyUsage digitalSignature, critical
    private static final byte[] KEY_USAGE = Util.fromHex("3010300E0603551D0F0101FF040403020780");

    private TestEnv env;
    private Uapki u;
    private byte[] data;
    private Path foxFile;

    @BeforeEach
    void init() throws Exception {
        env = TestEnv.create("methods");
        data = "The quick brown fox jumps over the lazy dog".getBytes(StandardCharsets.US_ASCII);
        foxFile = env.testData.resolve("test-fox.txt");
        u = new Uapki();
        fails(0x1009, "NOT_INITIALIZED", () -> u.getCerts());
        //  Without CRLs: the tests of the methods add them
        u.init(env.config(env.certDir("certs"), true).setCrlCache(new CrlCacheParams().setPath(env.dir("no-crls"))));
    }

    @AfterEach
    void deinit() {
        if (u != null) {
            u.deinit();
            u.close();
        }
        if (env != null)
            env.deleteWork();
    }

    private static UapkiException fails(int errorCode, String errorName, Executable action) {
        UapkiException e = assertThrows(UapkiException.class, action);
        assertEquals(errorName, e.getErrorName());
        assertEquals(errorCode, e.getErrorCode());
        assertEquals(String.format("%s (0x%04X)", errorName, errorCode), e.getMessage());
        return e;
    }

    private static byte[] sha256(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    private static boolean has(List<AttributeInfo> attributes, String type) {
        return attributes.stream().anyMatch(it -> it.type().equals(type));
    }

    private static boolean hasExtension(VerifyCsrInfo request, String oid) {
        return request.extensionRequest().extensions().stream().anyMatch(it -> it.extnId().equals(oid));
    }

    private String openTestKey() throws Exception {
        u.openKeyStorageInMemory(Files.readAllBytes(Path.of(env.keyFile("dstu4145-m257"))), P12_PASSWORD);
        u.selectKey(u.getOpenedKeyStorage().storage().keys().get(0));
        assertEquals(env.certId("dstu4145-m257"), u.getSelectedKey().cert().id());
        return u.getSelectedKey().cert().id();
    }

    private byte[] signOne(SignSource source, SignParams parameters) {
        return u.sign(List.of(source), parameters).signatures().get(0).bytes();
    }

    private static SignParams dstu() {
        return new SignParams(SignAlgo.DSTU4145_KUPYNA256).setIgnoreCertStatus(true);
    }

    private byte[] utf8Item(String text) {
        return u.asn1Encode(List.of(Asn1Item.ofText("UTF8_STRING", text))).get(0);
    }

    @Test
    void library() throws Exception {
        VersionInfo version = u.getVersionInfo();
        assertEquals(version.version(), u.getVersion());
        assertFalse(version.name().isEmpty() || version.uapkicVersion().isEmpty() || version.uapkifVersion().isEmpty());

        SelfTestResult selfTest = u.selfTest();
        assertTrue(selfTest.passed() && selfTest.algorithms().size() > 10);
        assertTrue(selfTest.algorithms().stream().allMatch(it -> it.state().equals("PASSED")));
        assertEquals(selfTest.algorithms().size(), u.selfTest(false).algorithms().size());

        assertNotNull(u.getKeyStorages());
        assertEquals(32, u.getRandomBytes(32).length);

        assertArrayEquals(sha256(data), u.getDigest(data, HashAlgo.SHA256));
        assertArrayEquals(sha256(Files.readAllBytes(foxFile)), u.getFileDigest(foxFile.toString(), HashAlgo.SHA256));
        try (Memory memory = new Memory(data.length)) {
            memory.write(0, data, 0, data.length);
            DigestInfo digest = u.digest(DataSource.ofMemory(memory, data.length), null, SignAlgo.ECDSA_SHA256, null);
            assertArrayEquals(sha256(data), digest.bytes());
            assertEquals(HashAlgo.SHA256.oid(), digest.hashAlgoOid());
            assertFalse(digest.messageRepresentative());
        }
    }

    @Test
    void asn1() {
        List<Asn1Item> items = List.of(Asn1Item.ofBoolean(true), Asn1Item.ofInteger(5), Asn1Item.ofOctets("INTEGER", new byte[] { 1, 2, 3, 4, 5 }),
                Asn1Item.ofOctets("OCTET_STRING", data), Asn1Item.ofNull(), Asn1Item.ofText("OID", OID_DATA),
                Asn1Item.ofText("UTF8_STRING", "Її \"тест\""), Asn1Item.ofText("UTC_TIME", "2026-12-29 10:20:30"));
        List<byte[]> encoded = u.asn1Encode(items);
        assertFalse(encoded.contains(null));
        assertArrayEquals(new byte[] { 2, 1, 5 }, encoded.get(1));

        List<Asn1Item> decoded = u.asn1Decode(encoded);
        assertEquals(items.stream().map(Asn1Item::tag).toList(), decoded.stream().map(Asn1Item::tag).toList());
        assertEquals(true, decoded.get(0).bool());
        assertEquals(5, decoded.get(1).integer());
        assertArrayEquals(items.get(2).value(), decoded.get(2).value());
        assertArrayEquals(data, decoded.get(3).value());
        for (int i = 5; i < 8; i++)
            assertEquals(items.get(i).text(), decoded.get(i).text());

        decoded = u.asn1Decode(List.of(new byte[] { 0x0A, 1, 7 }, new byte[] { 2, 5, 1 }));
        assertEquals("ENUMERATED", decoded.get(0).tag());
        assertEquals(7, decoded.get(0).integer());
        assertTrue(decoded.get(1).error());
        fails(0x0064, "ASN1_ERROR", () -> u.asn1Encode(List.of(Asn1Item.ofText("OID", "text"))));
    }

    @Test
    void keysAndRequests() throws Exception {
        fails(0x1019, "STORAGE_NOT_OPEN", () -> u.getCsr());
        fails(0x040B, "INVALID_MAC", () -> u.openKeyStorage(env.keyFile("dstu4145-m257"), "wrong", KeyStorageOpenMode.RO));
        openTestKey();
        assertEquals(1, u.getOpenedKeyStorage().storage().keys().size());
        u.updateKeysInOpenedStorage(true, true);
        assertTrue(u.getOpenedKeyStorage().storage().keys().stream().allMatch(k -> k.publicKey().length > 0));
        fails(0x0412, "READONLY_SESSION", () -> u.generateKey("k", "", KeyAlgo.ECDSA.oid(), KeyParameter.P256.oid(), false));
        assertTrue(u.getKeyState().ready());
        u.closeKeyStorage();

        String storage = env.work.resolve("methods.p12").toString();
        u.openKeyStorage(new KeyStorage(storage, "PKCS12"), P12_PASSWORD, KeyStorageOpenMode.CREATE, null,
                new OpenKeyStorageExtParams().setCreatePfx(new PfxConfig().setIterations(2000)));
        String ecId = u.generateKey("ec", "", KeyAlgo.ECDSA.oid(), KeyParameter.P256.oid(), false);
        u.generateKey("dstu", "", KeyAlgo.DSTU4145.oid(), KeyParameter.M257_PB.oid(), false);
        u.selectKey(ecId);
        assertTrue(u.exportKey().length > 0);
        ExportedKey exported = u.exportKey(P12_PASSWORD, null, null, 3000);
        assertEquals(3000, exported.iterations());
        assertFalse(exported.cipher().isEmpty() || exported.kdf().isEmpty());
        u.updateKeysInOpenedStorage(true);
        u.deleteKey(u.getOpenedKeyStorage().storage().keys().stream().filter(k -> k.id().equals(ecId)).findFirst().orElseThrow());
        u.updateKeysInOpenedStorage(true);
        assertTrue(u.getOpenedKeyStorage().storage().keys().stream().noneMatch(k -> k.id().equals(ecId)));
        assertEquals(ecId, u.importKey(exported.bytes(), "ec", false, P12_PASSWORD));
        u.changePassword("other password");
        u.closeKeyStorage();
        u.openKeyStorage(storage, "other password", KeyStorageOpenMode.RW);
        assertEquals(2, u.getOpenedKeyStorage().storage().keys().size());
        u.selectKey(ecId);
        fails(0x1016, "NOT_SUPPORTED", () -> u.initKeyUsage(null));

        //  GET_CSR, BUILD_CSR_2PASS, VERIFY_CSR
        VerifyCsrInfo request = u.verifyCsr(u.getCsr(new CsrParams().setSignAlgo(SignAlgo.ECDSA_SHA384).setSubject(SUBJECT).setExtensions(KEY_USAGE)));
        assertEquals("VALID", request.statusSignature());
        assertEquals("Test", request.subject().cn());
        assertEquals(SignAlgo.ECDSA_SHA384, request.signatureInfo().signAlgo());
        assertTrue(hasExtension(request, "2.5.29.15"));

        byte[] spki = request.subjectPublicKeyInfo().bytes();
        TwoPassTbs csrInfo = u.buildCsrStep1(new CsrStep1Params(spki).setSubject(SUBJECT).setDigestAlgo(HashAlgo.SHA256)
                .setExtendedKeyUsage(List.of("1.3.6.1.5.5.7.3.2"))
                .setExtensions(List.of(new Extension("2.5.29.15", true, new byte[] { 3, 2, 7, (byte) 0x80 }, null))));
        SignParams raw = new SignParams(SignAlgo.ECDSA_SHA256).setSignatureFormat(SignatureFormat.RAW);
        request = u.verifyCsr(u.buildCsrStep2(csrInfo.bytes(), SignAlgo.ECDSA_SHA256, signOne(SignSource.ofDigest(csrInfo.digestBytes()), raw)));
        assertEquals("VALID", request.statusSignature());
        assertEquals(1, request.extensionRequest().extendedKeyUsage().size());
        assertTrue(hasExtension(request, "2.5.29.15"));

        //  SIGN and VERIFY: RAW
        SignerPublicKey ecKey = SignerPublicKey.ofSpki(spki);
        try (Memory memory = new Memory(data.length)) {
            memory.write(0, data, 0, data.length);
            SignSource inMemory = SignSource.ofMemory(memory, data.length);
            byte[] signature = signOne(inMemory, raw);
            assertEquals("VALID", u.verifyRaw(inMemory, signature, SignAlgo.ECDSA_SHA256, ecKey, null));
            assertEquals("VALID", u.verifyRaw(SignSource.ofDigest(sha256(data)), signature, SignAlgo.ECDSA_SHA256, ecKey, null));
            assertNotEquals("VALID", u.verifyRaw(SignSource.ofFile(foxFile.toString()), signature, SignAlgo.ECDSA_SHA384, ecKey, null));
        }
    }

    @Test
    void signatures() throws Exception {
        String certId = openTestKey();
        ValidationOptions structure = new ValidationOptions("STRUCT");
        byte[] attribute = utf8Item("value");
        byte[] kupyna = u.getDigest(data, HashAlgo.KUPYNA256);

        SignResult signed = u.sign(List.of(
                SignSource.ofBytes(data).setContentType("1.2.3.4").setSignedAttributes(List.of(new AttributeInfo("1.2.3.5", attribute)))
                        .setUnsignedAttributes(List.of(new AttributeInfo("1.2.3.6", attribute))),
                SignSource.ofBytes(kupyna)), dstu().setDetachedData(false));
        SignedDocument first = signed.signatures().get(0);
        assertEquals(2, signed.signatures().size());
        assertEquals(HashAlgo.KUPYNA256.oid(), signed.digestAlgoOid());
        assertEquals(certId, signed.signerCertId());
        assertEquals("1.2.3.4", first.contentType());
        assertArrayEquals(kupyna, first.messageDigest());
        assertNotNull(first.signingTime());

        ValidationResult verified = u.verify(first.bytes(), null, structure);
        SignatureData signature = verified.signatureInfos().get(0);
        assertEquals("1.2.3.4", verified.content().type());
        assertArrayEquals(data, verified.content().bytes());
        assertTrue(has(signature.signedAttributes(), "1.2.3.5") && has(signature.unsignedAttributes(), "1.2.3.6"));
        ContentInfo content = u.verify(first.bytes(), null, structure, false, false).content();
        assertTrue(content == null || content.bytes() == null || content.bytes().length == 0);

        //  The references to the certificates and the revocation data
        byte[] withRefs = signOne(SignSource.ofBytes(data).setUnsignedAttributes(List.of(
                new AttributeInfo("1.2.840.113549.1.9.16.2.21", Base64.getDecoder().decode(CERTIFICATE_REFS)),
                new AttributeInfo("1.2.840.113549.1.9.16.2.22", Base64.getDecoder().decode(REVOCATION_REFS)))), dstu().setDetachedData(false));
        signature = u.verify(withRefs, null, new ValidationOptions("CHAIN")).signatureInfos().get(0);
        CertRefInfo certRef = signature.certificateRefs().get(0);
        assertEquals("05", certRef.serialNumber());
        assertEquals("Test CA", certRef.issuer().cn());
        assertEquals((byte) 0xDD, certRef.certHash().hashValue()[0]);
        CrlId crlRef = signature.revocationRefs().get(0).crlIds().get(0);
        assertEquals((byte) 0xAA, crlRef.crlHash().hashValue()[0]);
        assertEquals("Test CA", crlRef.crlIdentifier().crlIssuer().cn());
        assertEquals(Instant.parse("2023-06-01T10:20:30Z"), crlRef.crlIdentifier().crlIssuedTime());
        assertEquals(BigInteger.valueOf(0x1234), crlRef.crlIdentifier().crlNumber());
        OcspId ocspRef = signature.revocationRefs().get(0).ocspIds().get(0);
        assertEquals("BB".repeat(20), ocspRef.ocspIdentifier().responderId().idByKeyId());
        assertEquals((byte) 0xCC, ocspRef.ocspHash().hashValue()[0]);

        fails(0x1018, "OFFLINE_MODE", () -> signOne(SignSource.ofBytes(data), dstu().setSignatureFormat(SignatureFormat.CADES_T)));

        //  A detached signature by a hash; MODIFY_CMS
        byte[] detached = signOne(SignSource.ofDigest(kupyna), dstu());
        assertEquals("VALID", u.verify(detached, kupyna, structure, true, null).signatureInfos().get(0).statusMessageDigest());
        assertEquals("VALID", u.verify(detached, kupyna, structure, true, null, HashAlgo.KUPYNA256).signatureInfos().get(0).statusMessageDigest());
        assertEquals("INDETERMINATE", u.verify(detached, sha256(data), structure, true, null, HashAlgo.SHA256).signatureInfos().get(0).statusMessageDigest());
        assertEquals("VALID", u.verify(detached, data, structure).signatureInfos().get(0).statusMessageDigest());
        ModifyCmsResult modified = u.modifyCms(detached, null, List.of(u.getCert(certId)), true, true, true, true);
        assertEquals(1, modified.signatureInfos().size());
        assertTrue(modified.bytes().length > 0 && !modified.certificates().isEmpty());
        fails(0x1018, "OFFLINE_MODE", () -> u.augmentCms(detached, data, SignatureFormat.CADES_T));

        //  BUILD_CMS_2PASS
        TwoPassTbs step1 = u.buildCmsStep1(new CmsStep1Params(HashAlgo.KUPYNA256, kupyna).setSigningTime(Instant.parse("2023-06-01T10:20:30Z"))
                .setCertId(certId).setIncludeSigningCert(true).setSignedAttributes(List.of(new AttributeInfo("1.2.3.5", attribute))));
        byte[] raw = signOne(SignSource.ofDigest(step1.digestBytes()), new SignParams(SignAlgo.DSTU4145_KUPYNA256).setSignatureFormat(SignatureFormat.RAW));
        byte[] twoPass = u.buildCmsStep2(new CmsStep2Params(step1.bytes(), SignatureFormat.CADES_BES, SignAlgo.DSTU4145_KUPYNA256, raw, HashAlgo.KUPYNA256)
                .setCertId(certId).setContent(data).setIncludeCert(true).setIgnoreCertStatus(true)
                .setUnsignedAttributes(List.of(new AttributeInfo("1.2.3.6", attribute)))).bytes();
        signature = u.verify(twoPass, null, structure).signatureInfos().get(0);
        assertEquals(OID_DATA, step1.contentType());
        assertEquals(Instant.parse("2023-06-01T10:20:30Z"), signature.signingTime());
        assertTrue(signature.validSignatures() && signature.validDigests());
        assertTrue(has(signature.signedAttributes(), "1.2.3.5") && has(signature.unsignedAttributes(), "1.2.3.6"));

        //  A signature with archive time-stamps
        signature = u.verify(Files.readAllBytes(env.testData.resolve("atsv2-attached.p7s")), null, new ValidationOptions("CHAIN")).signatureInfos().get(0);
        assertNotNull(signature.bestSignatureTime());
        assertNotNull(signature.archiveTs());
        assertFalse(signature.certificateChain().isEmpty());
    }

    @Test
    void encryption() throws Exception {
        String signCertId = openTestKey();
        String kepCertId = env.certId("dstu4145-encryption");
        Path encryptedFile = env.work.resolve("methods.p7e");
        Path decryptedFile = env.work.resolve("methods.txt");

        ContentToEncrypt content = ContentToEncrypt.ofFile(foxFile.toString()).setType("1.2.3.4").setEncryptionAlgo("1.2.804.2.1.1.1.1.1.3.3.2");
        EncryptResult encrypted = u.encrypt(new EncryptParams(content, List.of(new EncryptRecipient(kepCertId).setKdfAlgo("1.2.804.2.1.1.1.1.3.7")))
                .setOriginatorCertIds(List.of(signCertId))
                .setUnprotectedAttrs(List.of(new AttributeInfo("1.2.3.6", utf8Item("value"))))
                .setOutput(DataOutput.toFile(encryptedFile.toString())));
        assertNull(encrypted.bytes());
        assertEquals(Files.size(encryptedFile), encrypted.size());

        u.closeKeyStorage();
        u.openKeyStorage(env.keyFile("dstu4145-encryption"), P12_PASSWORD, KeyStorageOpenMode.RO);
        u.selectKeyByCert(kepCertId);
        DecryptedData decrypted = u.decrypt(DataSource.ofFile(encryptedFile.toString()),
                new DecryptOptions().setReturnEncryptedContent(true).setReturnEncryptionKey(true), DataOutput.toFile(decryptedFile.toString()));
        assertArrayEquals(Files.readAllBytes(foxFile), Files.readAllBytes(decryptedFile));
        assertEquals("1.2.3.4", decrypted.content().type());
        assertNull(decrypted.content().bytes());
        assertEquals(32, decrypted.encryptedContent().dataEncryptionKey().length);
        assertTrue(has(decrypted.unprotectedAttrs(), "1.2.3.6"));
        assertEquals(1, decrypted.recipientKeys().size());

        u.closeKeyStorage();
        DecryptedData recipients = u.decrypt(DataSource.ofFile(encryptedFile.toString()), new DecryptOptions().setNoDecrypt(true), null);
        assertNull(recipients.content().bytes());
        assertEquals(1, recipients.recipientKeys().size());
    }

    private static byte[] der(int tag, byte[]... values) {
        ByteArrayOutputStream value = new ByteArrayOutputStream();
        for (byte[] it : values)
            value.writeBytes(it);
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        result.writeBytes(new byte[] { (byte) tag, (byte) 0x82, (byte) (value.size() >> 8), (byte) value.size() });
        result.writeBytes(value.toByteArray());
        return result.toByteArray();
    }

    @Test
    void searchOfCertificates() throws Exception {
        byte[] cert = env.cert("rsa-2048");
        Certificate info = u.getCertInfo(cert);
        byte[] bundle = u.generateCertBundle(List.of(cert), null);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte status = (byte) (exchange.getRequestURI().getPath().equals("/found") ? 1 : 9);
            byte[] body = der(0x30, Util.fromHex("06092A864886F70D010701"),
                    der(0xA0, der(4, new byte[] { 13, 0, 0, 0, status, 0, 0, 0 }, bundle)));
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        String address = "http://127.0.0.1:" + server.getAddress().getPort(), dead = "http://127.0.0.1:1/";
        List<String> keyIds = List.of(info.subjectKeyIdentifier());
        try (Uapki online = new Uapki()) {
            online.init(new Config());
            FoundCerts found = online.searchCerts(List.of(address + "/other", dead, address + "/found"), keyIds, false);
            assertEquals(address + "/found", found.url());
            assertEquals(1, found.added().size());
            assertTrue(found.added().get(0).isUnique());
            assertArrayEquals(cert, online.getCert(found.added().get(0).certId()));
            found = online.searchCerts(List.of(address + "/other", dead), keyIds, false);
            assertEquals(new FoundCerts(List.of(), null, List.of(dead)), found);
            fails(0x1002, "CONNECTION_ERROR", () -> online.searchCerts(List.of(dead), keyIds, false));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void certificatesAndCrls() throws Exception {
        String signCertId = openTestKey();
        u.closeKeyStorage();
        byte[] caCert = env.cert("ca-dstu");
        byte[] crl = Files.readAllBytes(env.pki.resolve("crls/ca-dstu.crl"));
        byte[] signCert = u.getCert(signCertId);
        String serialNumber = u.getCertInfo(signCertId).serialNumber();

        CertsList part = u.listCerts(new ListCertsParams().setShowCertInfos(true).setOffset(1).setPageSize(2));
        assertEquals(List.of(1, 2, 2), List.of(part.offset(), part.pageSize(), part.certInfos().size()));
        assertEquals(u.getCerts().size(), part.count());

        List<AddedCert> added = u.importCertsOfBundle(u.generateCertBundle(List.of(caCert, signCert), List.of(crl)), false, false);
        assertEquals(2, added.size());
        assertTrue(added.stream().allMatch(it -> it.errorCode() == 0 && !it.isUnique()));
        u.removeCert(signCert, false, true);
        fails(0x1041, "CERT_NOT_FOUND", () -> u.getCert(signCertId));
        assertTrue(u.importCert(signCert).isUnique());
        byte[] notCert = { 0x30, 0 };
        added = u.importCerts(List.of(signCert, notCert), false, false);
        assertEquals(0, added.get(0).errorCode());
        assertNotEquals(0, added.get(1).errorCode());
        assertEquals(added.get(1).errorCode(), assertThrows(UapkiException.class, () -> u.importCert(notCert)).getErrorCode());
        u.removeTemporaryCerts();
        u.removeTemporaryCrls();

        //  VERIFY_CERT, CERT_STATUS_BY_OCSP
        assertEquals("VALID", u.verifyCert(signCertId).statusSignature());
        UapkiException e = fails(0x1053, "CRL_NOT_FOUND", () -> u.verifyCert(signCertId, false, true, null));
        assertFalse(e.getDetails().expectedCrls().isEmpty());
        String caSerial = u.getCertInfo(caCert).serialNumber();
        String caId = u.getCertsShortInfoList().stream().filter(c -> c.serialNumber().equals(caSerial)).findFirst().orElseThrow().certId();
        ValidateByOcspInfo ocsp = u.getCertStatusByOcsp(new OcspRequestParams(serialNumber).setIssuerCertId(caId).setNonceLen(16));
        assertTrue(ocsp.requestBytes().length > 0 && ocsp.bytes() == null);
        assertTrue(u.getCertStatusByOcsp(new OcspRequestParams(serialNumber).setHashAlgo(HashAlgo.SHA256)
                .setIssuerNameHash("A".repeat(64)).setIssuerKeyHash("B".repeat(64))).requestBytes().length > 0);

        //  ADD_CRL, CRL_INFO, LIST_CRLS, REMOVE_CRL
        AddedCrl addedCrl = u.importCrl(crl);
        assertTrue(addedCrl.isUnique());
        assertTrue(u.getCrlInfo(crl).crlNumber().signum() > 0);
        assertEquals(u.getCrlInfo(crl).crlNumber(), u.getCrlInfo(crl, false).crlNumber());
        CrlsList crls = u.listCrls(false, 0, null);
        assertEquals(List.of(addedCrl.crlId()), crls.crlIds());
        assertEquals(1, crls.count());
        assertEquals(1, u.getAllCrls().size());

        //  VERIFY_CERT by CRL: a good certificate and a revoked one
        String rootCrlId = u.importCrl(Files.readAllBytes(env.pki.resolve("crls/root.crl"))).crlId();
        assertEquals("GOOD", u.verifyCert(signCertId, false, true, null).validateByCrl().status());
        ValidateByCrlInfo revoked = u.verifyCert(env.certId("dstu4145-m257-revoked"), false, true, null).validateByCrl();
        assertEquals("REVOKED", revoked.status());
        assertFalse(revoked.revocationReason().isEmpty());
        assertEquals(Instant.parse("2026-07-01T00:00:00Z"), revoked.revocationTime());
        u.removeCrl(addedCrl.crlId(), true);
        assertEquals(List.of(rootCrlId), u.listCrls(false, 0, null).crlIds());
        u.removeCrl(rootCrlId, true);
        assertEquals(0, u.listCrls(false, 0, null).count());
    }
}
