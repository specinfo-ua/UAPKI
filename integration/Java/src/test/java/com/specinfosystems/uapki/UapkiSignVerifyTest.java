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
import org.junit.jupiter.api.function.Executable;

import java.nio.ByteBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Detached signing of files and data in memory, verification by a content file and by a pointer to memory
 */
class UapkiSignVerifyTest {
    private static TestEnv env;
    private static Uapki uapki;
    private static Path file;
    private static Path other;

    @BeforeAll
    static void setUp() throws Exception {
        env = TestEnv.create("sign-verify");
        uapki = new Uapki();
        uapki.init(env.config(env.certDir("certs"), true));
        env.selectKey(uapki, "dstu4145-m257");

        file = env.work.resolve("document.txt");
        Files.writeString(file, "The quick brown fox jumps over the lazy dog".repeat(1000), StandardCharsets.US_ASCII);
        other = env.work.resolve("other.txt");
        Files.writeString(other, "Another document", StandardCharsets.US_ASCII);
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

    private static void assertDigestValid(ValidationResult result) {
        assertFalse(result.signatureInfos().isEmpty());
        for (SignatureData signature : result.signatureInfos()) {
            assertEquals("VALID", signature.statusMessageDigest());
            assertEquals("VALID", signature.statusSignature());
        }
        //  The content is never returned
        assertTrue(result.content() == null || result.content().bytes() == null || result.content().bytes().length == 0);
    }

    @Test
    void signFilesDetachedAndVerifyByFile() throws Exception {
        List<byte[]> signatures = uapki.signFilesDetached(new String[] { file.toString(), other.toString() },
                SignAlgo.DSTU4145_GOST34311, SignatureFormat.CADES_BES, true, false);
        assertEquals(2, signatures.size());

        assertDigestValid(uapki.verifyDetached(signatures.get(0), file.toString(), "STRUCT"));
        assertDigestValid(uapki.verifyDetached(signatures.get(1), other.toString(), "STRUCT"));
        //  Nothing is written next to the files
        assertFalse(Files.exists(Path.of(file + ".p7s")));

        ValidationResult wrong = uapki.verifyDetached(signatures.get(0), other.toString(), "STRUCT");
        assertEquals("INVALID", wrong.signatureInfos().get(0).statusMessageDigest());
    }

    @Test
    void signAndVerifyByPointer() throws Exception {
        try (FileChannel channel = FileChannel.open(file, StandardOpenOption.READ)) {
            MappedByteBuffer mapped = channel.map(FileChannel.MapMode.READ_ONLY, 0, channel.size());

            ByteBuffer direct = ByteBuffer.allocateDirect(16);
            direct.put("Another document".getBytes(StandardCharsets.US_ASCII)).flip();

            List<byte[]> signatures = uapki.signDetached(List.of(SignSource.ofBuffer(mapped), SignSource.ofBuffer(direct)),
                    SignAlgo.DSTU4145_GOST34311, SignatureFormat.CADES_BES, true, false);

            //  A signature of data in memory and of the same file are interchangeable
            assertDigestValid(uapki.verifyDetached(signatures.get(0), mapped, "STRUCT"));
            assertDigestValid(uapki.verifyDetached(signatures.get(0), file.toString(), "STRUCT"));
            assertDigestValid(uapki.verifyDetached(signatures.get(1), direct, "STRUCT"));
            assertDigestValid(uapki.verifyDetached(signatures.get(1), other.toString(), "STRUCT"));

            //  position..limit: a part of the buffer is a different content
            ByteBuffer part = mapped.duplicate().position(1);
            assertEquals("INVALID", uapki.verifyDetached(signatures.get(0), part, "STRUCT").signatureInfos().get(0).statusMessageDigest());
        }
    }

    private static void assertStatus(String status, ValidationResult result) {
        assertEquals(1, result.signatureInfos().size());
        assertEquals(status, result.signatureInfos().get(0).status());
    }

    @Test
    void xadesEnveloped() {
        ValidationOptions structure = new ValidationOptions("STRUCT");
        String xml = "<doc><b>text</b></doc>";
        XadesSignature signature = uapki.signXades(List.of(XadesData.ofBytes(xml.getBytes(StandardCharsets.UTF_8))),
                new XadesSignParams(SignAlgo.DSTU4145_GOST34311, SignatureFormat.XADES_B_B, XadesPackaging.ENVELOPED));

        ValidationResult result = uapki.verifyXades(signature.bytes(), null, structure);
        assertStatus("TOTAL-VALID", result);
        SignatureData info = result.signatureInfos().get(0);
        assertEquals("XAdES-B-B", info.signatureFormat());
        assertEquals("DOCUMENT", info.references().get(0).scope());
        assertEquals("VALID", info.references().get(0).status());

        String changed = new String(signature.bytes(), StandardCharsets.UTF_8).replace("text</b>", "texT</b>");
        assertStatus("TOTAL-FAILED", uapki.verifyXades(changed.getBytes(StandardCharsets.UTF_8), null, structure));

        //  Offline: no time-stamp
        UapkiException offline = assertThrows(UapkiException.class,
                () -> uapki.augmentXades(signature.bytes(), null, SignatureFormat.XADES_B_T, null, null));
        assertEquals(0x1018, offline.getErrorCode());
        assertThrows(IllegalArgumentException.class,
                () -> uapki.augmentXades(signature.bytes(), null, SignatureFormat.CADES_T, null, null));
    }

    //  The signature value of a two-pass method is made apart: here by the same key
    private static byte[] signRaw(byte[] bytes) {
        return uapki.sign(List.of(bytes), SignAlgo.DSTU4145_GOST34311, SignatureFormat.RAW, true).get(0);
    }

    @Test
    void cmsInTwoPasses() {
        byte[] content = "The quick brown fox".getBytes(StandardCharsets.US_ASCII);
        String certId = uapki.getSelectedKey().key().certId();
        TwoPassTbs step1 = uapki.buildCmsStep1(new CmsStep1Params(HashAlgo.GOST34311, uapki.getDigest(content, HashAlgo.GOST34311))
                .setCertId(certId).setIncludeSigningCert(true).setIncludeTime(true));
        byte[] signature = uapki.buildCmsStep2(new CmsStep2Params(step1.bytes(), SignatureFormat.CADES_BES, SignAlgo.DSTU4145_GOST34311,
                signRaw(step1.bytes()), HashAlgo.GOST34311).setCertId(certId).setContent(content).setIncludeCert(true)).bytes();
        ValidationResult result = uapki.verify(signature, null, "STRUCT");
        assertStatus("TOTAL-VALID", result);
        assertEquals("CAdES-BES", result.signatureInfos().get(0).signatureFormat());
    }

    private static int errorCode(Executable action) {
        return assertThrows(UapkiException.class, action).getErrorCode();
    }

    @Test
    void revocationFreshness() {
        byte[] content = "The quick brown fox".getBytes(StandardCharsets.US_ASCII);
        String certId = uapki.getSelectedKey().key().certId();
        TwoPassTbs step1 = uapki.buildCmsStep1(new CmsStep1Params(HashAlgo.GOST34311, uapki.getDigest(content, HashAlgo.GOST34311))
                .setCertId(certId).setIncludeSigningCert(true));
        byte[] value = signRaw(step1.bytes());
        List<SignSource> sources = List.of(SignSource.ofBytes(content));
        List<XadesData> document = List.of(XadesData.ofBytes("<doc/>".getBytes(StandardCharsets.UTF_8)));
        Supplier<SignParams> cades = () -> new SignParams(SignAlgo.DSTU4145_GOST34311);
        Supplier<CmsStep2Params> step2 = () -> new CmsStep2Params(step1.bytes(), SignatureFormat.CADES_BES, SignAlgo.DSTU4145_GOST34311,
                value, HashAlgo.GOST34311).setCertId(certId);
        Supplier<XadesSignParams> xades = () -> new XadesSignParams(SignAlgo.DSTU4145_GOST34311, SignatureFormat.XADES_B_B, XadesPackaging.ENVELOPED);

        assertEquals(1, uapki.sign(sources, cades.get()).signatures().size());
        assertEquals(0x1005, errorCode(() -> uapki.sign(sources, cades.get().setRevocationFreshness(86401))));
        assertEquals(0x1005, errorCode(() -> uapki.sign(sources, cades.get().setRevocationFreshness(0).setIgnoreCertStatus(true))));

        assertTrue(uapki.buildCmsStep2(step2.get()).bytes().length > 0);
        assertEquals(0x1005, errorCode(() -> uapki.buildCmsStep2(step2.get().setRevocationFreshness(86401))));
        assertEquals(0x1005, errorCode(() -> uapki.buildCmsStep2(step2.get().setRevocationFreshness(0).setIgnoreCertStatus(true))));

        assertTrue(uapki.signXades(document, xades.get()).bytes().length > 0);
        assertEquals(0x1005, errorCode(() -> uapki.signXades(document, xades.get().setRevocationFreshness(86401))));
    }

    @Test
    void revocationFreshnessOfXadesInTwoPasses() {
        List<XadesData> data = List.of(XadesData.ofBytes("<doc/>".getBytes(StandardCharsets.UTF_8)));
        Supplier<XadesSignParams> parameters = () -> new XadesSignParams(SignAlgo.DSTU4145_GOST34311, SignatureFormat.XADES_B_B, XadesPackaging.ENVELOPED);
        XadesStep1 step1 = uapki.buildXadesStep1(uapki.getSelectedKey().key().certId(), data, parameters.get());
        byte[] value = signRaw(step1.signedInfo());

        assertTrue(uapki.buildXadesStep2(step1, value, data, parameters.get()).bytes().length > 0);
        assertEquals(0x1005, errorCode(() -> uapki.buildXadesStep2(step1, value, data, parameters.get().setRevocationFreshness(86401))));
        assertEquals(0x1005, errorCode(() -> uapki.buildXadesStep2(step1, value, data, parameters.get().setRevocationFreshness(0).setIgnoreCertStatus(true))));
    }

    @Test
    void xadesInTwoPasses() {
        for (XadesPackaging packaging : XadesPackaging.values()) {
            List<XadesData> data = List.of(XadesData.ofBytes("<doc/>".getBytes(StandardCharsets.UTF_8)));
            XadesSignParams parameters = new XadesSignParams(SignAlgo.DSTU4145_GOST34311, SignatureFormat.XADES_B_B, packaging)
                    .setDigestAlgo(HashAlgo.SHA256);
            XadesStep1 step1 = uapki.buildXadesStep1(uapki.getSelectedKey().key().certId(), data, parameters);
            assertEquals(HashAlgo.GOST34311.oid(), step1.digestAlgoOid());
            assertArrayEquals(uapki.getDigest(step1.signedInfo(), HashAlgo.GOST34311), step1.digestBytes());
            XadesSignature signature = uapki.buildXadesStep2(step1, signRaw(step1.signedInfo()), data, parameters);
            assertStatus("TOTAL-VALID", uapki.verifyXades(signature.bytes(), packaging == XadesPackaging.DETACHED ? data : null,
                    new ValidationOptions("STRUCT")));
        }
    }

    @Test
    void xadesDetachedFiles() {
        ValidationOptions structure = new ValidationOptions("STRUCT");
        ByteBuffer direct = ByteBuffer.allocateDirect(16);
        direct.put("Another document".getBytes(StandardCharsets.US_ASCII)).flip();
        XadesData first = XadesData.ofFile(file.toString()).setUri("document.txt").setMimeType("text/plain");
        XadesSignature signature = uapki.signXades(List.of(first, XadesData.ofBuffer(direct).setUri("other.txt")),
                new XadesSignParams(SignAlgo.DSTU4145_GOST34311, SignatureFormat.XADES_B_B, XadesPackaging.DETACHED));

        ValidationResult result = uapki.verifyXades(signature.bytes(),
                List.of(first, XadesData.ofFile(other.toString()).setUri("other.txt")), structure);
        assertStatus("TOTAL-VALID", result);
        List<XadesReference> references = result.signatureInfos().get(0).references();
        assertEquals(2, references.size());
        assertEquals("document.txt", references.get(0).uri());
        assertEquals("text/plain", references.get(0).mimeType());

        assertStatus("TOTAL-FAILED", uapki.verifyXades(signature.bytes(),
                List.of(first, XadesData.ofFile(file.toString()).setUri("other.txt")), structure));

        //  The hash of a file is compared only with a hash of the same algorithm
        byte[] hash = uapki.digest(DataSource.ofFile(file.toString()), HashAlgo.GOST34311, null, null).bytes();
        for (HashAlgo algo : List.of(HashAlgo.GOST34311, HashAlgo.SHA256)) {
            references = uapki.verifyXades(signature.bytes(), List.of(XadesData.ofDigest(hash, algo).setUri("document.txt"),
                    XadesData.ofFile(other.toString()).setUri("other.txt")), structure).signatureInfos().get(0).references();
            assertEquals(List.of(algo == HashAlgo.GOST34311 ? "VALID" : "INDETERMINATE", "VALID"), references.stream().map(XadesReference::status).toList());
        }

        //  FULL-ETSI: the references, a warning about the data the signature does not name
        SignatureValidationReport report = uapki.verifyXadesEtsi(signature.bytes(), List.of(first, XadesData.ofFile(other.toString()).setUri("other.txt"),
                XadesData.ofFile(file.toString()).setUri("third.txt")), (String) null, null).signatureValidationReports().get(0);
        assertEquals(List.of("VALID", "VALID"), report.references().stream().map(XadesReference::status).toList());
        assertFalse(report.warnings().isEmpty());
        report = uapki.verifyXadesEtsi(signature.bytes(), null, new ValidationPolicy(), null).signatureValidationReports().get(0);
        assertTrue(report.signatureValidationStatus().subIndications().contains("SIGNED_DATA_NOT_FOUND"));
    }

    @Test
    void sourceArguments() {
        assertThrows(IllegalArgumentException.class, () -> SignSource.ofBuffer(ByteBuffer.allocate(4)), "heap buffer");
    }
}
