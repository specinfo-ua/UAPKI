import eu.europa.esig.dss.diagnostic.DiagnosticData;
import eu.europa.esig.dss.diagnostic.SignatureWrapper;
import eu.europa.esig.dss.diagnostic.TimestampWrapper;
import eu.europa.esig.dss.diagnostic.jaxb.XmlDigestMatcher;
import eu.europa.esig.dss.enumerations.CommitmentTypeEnum;
import eu.europa.esig.dss.enumerations.DigestAlgorithm;
import eu.europa.esig.dss.enumerations.EncryptionAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureAlgorithm;
import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.enumerations.SignaturePackaging;
import eu.europa.esig.dss.jaxb.object.Message;
import eu.europa.esig.dss.model.BLevelParameters;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.InMemoryDocument;
import eu.europa.esig.dss.model.Policy;
import eu.europa.esig.dss.model.SignatureValue;
import eu.europa.esig.dss.model.SignerLocation;
import eu.europa.esig.dss.model.ToBeSigned;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.service.crl.OnlineCRLSource;
import eu.europa.esig.dss.service.http.commons.CommonsDataLoader;
import eu.europa.esig.dss.service.http.commons.OCSPDataLoader;
import eu.europa.esig.dss.service.http.commons.TimestampDataLoader;
import eu.europa.esig.dss.service.ocsp.OnlineOCSPSource;
import eu.europa.esig.dss.service.tsp.OnlineTSPSource;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.validation.CertificateVerifier;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.aia.DefaultAIASource;
import eu.europa.esig.dss.token.DSSPrivateKeyEntry;
import eu.europa.esig.dss.token.KeyStoreSignatureTokenConnection;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.reports.Reports;
import eu.europa.esig.dss.xades.XAdESSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESCounterSignatureParameters;
import eu.europa.esig.dss.xades.signature.XAdESService;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Звірка XAdES з EU DSS (crosscheck-xades.py): створює підписи засобами DSS і перевіряє ними підписи бібліотеки.
 *
 * <pre>
 * DssCheck pki      [каталог] [порт]           - ключі й сертифікати
 * DssCheck run      [каталог] [порт]           - служби і команди зі стандартного входу, відповідь - рядок "= " і JSON:
 *     sign     [каталог для підписів]          - набір підписів DSS, рядок на кожен: файл, дані, рівень, упаковка
 *     validate [файл] [назва=файл даних]...    - результат перевірки DSS
 *     issue    [файл SubjectPublicKeyInfo] [ідентифікатор ключа] [назва] [файл сертифіката]
 *     extend   [файл] [результат] [рівень] [назва=файл даних]... - доповнення чужого підпису до рівня
 * </pre>
 */
public final class DssCheck {
    private static Path dir;
    private static int port;

    // ---- JSON ----
    private static String quote(String text) {
        if (text == null) return "null";
        StringBuilder sb = new StringBuilder("\"");
        for (char c : text.toCharArray()) {
            if (c == '"' || c == '\\') sb.append('\\').append(c);
            else if (c < 0x20) sb.append(' ');
            else sb.append(c);
        }
        return sb.append('"').toString();
    }

    private static String list(List<String> items) {
        List<String> quoted = new ArrayList<>();
        for (String item : items) quoted.add(quote(item));
        return "[" + String.join(",", quoted) + "]";
    }

    private static List<String> texts(List<Message> messages) {
        List<String> rv = new ArrayList<>();
        for (Message message : messages) rv.add(message.getValue());
        return rv;
    }

    // ---- DSS ----
    private static CertificateVerifier verifier(boolean online) throws Exception {
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(new CertificateToken((java.security.cert.X509Certificate) java.security.cert.CertificateFactory
            .getInstance("X.509").generateCertificate(Files.newInputStream(dir.resolve("root.cer")))));
        CommonCertificateVerifier verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(trusted);
        if (online) {
            verifier.setOcspSource(new OnlineOCSPSource(new OCSPDataLoader()));
            verifier.setCrlSource(new OnlineCRLSource(new CommonsDataLoader()));
            verifier.setAIASource(new DefaultAIASource(new CommonsDataLoader()));
        } else {
            verifier.setAIASource(null);
        }
        return verifier;
    }

    private static XAdESService service;

    /** Один на всі підписи: кожен новий лишає за собою потоки. */
    private static XAdESService service() throws Exception {
        if (service != null) return service;
        service = new XAdESService(verifier(true));
        OnlineTSPSource tsp = new OnlineTSPSource("http://127.0.0.1:" + port + "/tsa");
        tsp.setDataLoader(new TimestampDataLoader());
        service.setTspSource(tsp);
        return service;
    }

    private static final class Signer implements AutoCloseable {
        final KeyStoreSignatureTokenConnection token;
        final DSSPrivateKeyEntry key;

        Signer(String name) throws Exception {
            token = new KeyStoreSignatureTokenConnection(dir.resolve(name + ".p12").toFile(), "PKCS12", new KeyStore.PasswordProtection(TestPki.PASSWORD));
            key = token.getKeys().get(0);
        }

        @Override
        public void close() {
            token.close();
        }
    }

    private interface Setup {
        void apply(XAdESSignatureParameters parameters, DSSDocument document, XAdESService service) throws Exception;
    }

    private static DSSDocument sign(DSSDocument document, String signerName, EncryptionAlgorithm encryption, DigestAlgorithm digest,
            SignatureLevel level, SignaturePackaging packaging, Setup setup) throws Exception {
        XAdESService service = service();
        try (Signer signer = new Signer(signerName)) {
            XAdESSignatureParameters parameters = new XAdESSignatureParameters();
            parameters.setSignatureLevel(level);
            parameters.setSignaturePackaging(packaging);
            parameters.setDigestAlgorithm(digest);
            parameters.setSigningCertificate(signer.key.getCertificate());
            parameters.setCertificateChain(signer.key.getCertificateChain());
            if (encryption != null) parameters.setEncryptionAlgorithm(encryption);
            if (setup != null) setup.apply(parameters, document, service);
            ToBeSigned toBeSigned = service.getDataToSign(document, parameters);
            SignatureValue value = signer.token.sign(toBeSigned, parameters.getSignatureAlgorithm(), signer.key);
            return service.signDocument(document, parameters, value);
        }
    }

    // ---- набір підписів ----
    private static void save(Path out, List<String> rows, String name, DSSDocument signed, Path data, SignatureLevel level, SignaturePackaging packaging, int count) throws Exception {
        Path file = out.resolve(name + ".xml");
        signed.save(file.toString());
        rows.add("{\"name\":" + quote(name) + ",\"file\":" + quote(file.toString()) + ",\"data\":" + (data == null ? "null" : quote(data.toString()))
            + ",\"level\":" + quote(level.toString()) + ",\"packaging\":" + quote(packaging.toString()) + ",\"count\":" + count + "}");
    }

    private static String signAll(Path out) throws Exception {
        Files.createDirectories(out);
        List<String> rows = new ArrayList<>();
        Path xmlFile = out.resolve("data.xml"), binaryFile = out.resolve("data.bin");
        Files.write(xmlFile, ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- before --><a:root xmlns:a=\"urn:a\" xmlns=\"urn:d\" b=\"2\" a:a='1 &amp; \"2\"'>\n"
            + "  <item Id=\"i1\" xml:lang=\"uk\">Текст &lt; <![CDATA[<cdata> & ]]></item>\r\n  <!-- c --><empty/><?pi some data?>\n</a:root>\n").getBytes(StandardCharsets.UTF_8));
        // Підпис поруч з даними в одному документі посилається на них за Id
        Path idFile = out.resolve("data-id.xml");
        Files.write(idFile, "<root xmlns=\"urn:d\" Id=\"content\"><item>Текст</item></root>".getBytes(StandardCharsets.UTF_8));
        byte[] binary = new byte[4096];
        for (int i = 0; i < binary.length; i++) binary[i] = (byte) (i * 7);
        Files.write(binaryFile, binary);
        DSSDocument xml = new FileDocument(xmlFile.toFile()), bin = new FileDocument(binaryFile.toFile()), xmlId = new FileDocument(idFile.toFile());

        SignatureLevel[] levels = { SignatureLevel.XAdES_BASELINE_B, SignatureLevel.XAdES_BASELINE_T, SignatureLevel.XAdES_BASELINE_LT, SignatureLevel.XAdES_BASELINE_LTA };
        SignaturePackaging[] packagings = { SignaturePackaging.ENVELOPED, SignaturePackaging.ENVELOPING, SignaturePackaging.DETACHED, SignaturePackaging.INTERNALLY_DETACHED };
        Object[][] algorithms = {
            { "rsa2048", EncryptionAlgorithm.RSA, DigestAlgorithm.SHA256 }, { "rsa3072", EncryptionAlgorithm.RSA, DigestAlgorithm.SHA512 },
            { "rsa2048", EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA256 }, { "rsa3072", EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA384 },
            { "rsa3072", EncryptionAlgorithm.RSASSA_PSS, DigestAlgorithm.SHA3_256 },
            { "p256", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA256 }, { "p384", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA384 },
            { "p521", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA512 }, { "p256", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA3_256 },
            { "ed25519", null, DigestAlgorithm.SHA512 }, { "ed448", null, DigestAlgorithm.SHAKE256_512 },
        };
        for (Object[] algorithm : algorithms) {
            for (SignaturePackaging packaging : packagings) {
                for (SignatureLevel level : levels) {
                    String name = algorithm[0] + "-" + (algorithm[1] == EncryptionAlgorithm.RSASSA_PSS ? "pss-" : "") + algorithm[2] + "-" + packaging + "-" + level;
                    try {
                        boolean isData = packaging == SignaturePackaging.DETACHED;
                        save(out, rows, name, sign(isData ? bin : packaging == SignaturePackaging.INTERNALLY_DETACHED ? xmlId : xml, (String) algorithm[0], (EncryptionAlgorithm) algorithm[1], (DigestAlgorithm) algorithm[2], level, packaging,
                            algorithm[0].equals("ed448") ? (p, d, s) -> p.setReferenceDigestAlgorithm(DigestAlgorithm.SHA512) : null),
                            isData ? binaryFile : null, level, packaging, 1);
                    } catch (Exception e) {
                        rows.add("{\"name\":" + quote(name) + ",\"skip\":" + quote(String.valueOf(e)) + "}");
                    }
                }
            }
        }

        // Властивості, яких немає в наборі вище
        String c14n = "http://www.w3.org/2001/10/xml-exc-c14n#", c14n10 = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315", c14n11 = "http://www.w3.org/2006/12/xml-c14n11";
        Object[][] variants = {
            { "content-timestamp", (Setup) (p, d, s) -> p.setContentTimestamps(Collections.singletonList(s.getContentTimestamp(d, p))) },
            { "certificate-v1", (Setup) (p, d, s) -> p.setEn319132(false) },
            { "policy", (Setup) (p, d, s) -> {
                Policy policy = new Policy();
                policy.setId("urn:oid:1.2.3.4.5");
                policy.setDigestAlgorithm(DigestAlgorithm.SHA256);
                policy.setDigestValue(new byte[32]);
                p.bLevel().setSignaturePolicy(policy);
            } },
            { "properties", (Setup) (p, d, s) -> {
                BLevelParameters b = p.bLevel();
                SignerLocation location = new SignerLocation();
                location.setCountry("UA");
                location.setLocality("Київ");
                b.setSignerLocation(location);
                b.setClaimedSignerRoles(Collections.singletonList("Директор"));
                b.setCommitmentTypeIndications(Collections.singletonList(CommitmentTypeEnum.ProofOfOrigin));
            } },
            { "pretty", (Setup) (p, d, s) -> p.setPrettyPrint(true) },
            { "c14n10", (Setup) (p, d, s) -> { p.setSignedInfoCanonicalizationMethod(c14n10); p.setSignedPropertiesCanonicalizationMethod(c14n10); } },
            { "c14n11", (Setup) (p, d, s) -> { p.setSignedInfoCanonicalizationMethod(c14n11); p.setSignedPropertiesCanonicalizationMethod(c14n11); } },
            { "exclusive-comments", (Setup) (p, d, s) -> p.setSignedInfoCanonicalizationMethod(c14n + "WithComments") },
            { "sign-keyinfo", (Setup) (p, d, s) -> p.setSignKeyInfo(true) },
            { "embed-xml", (Setup) (p, d, s) -> p.setEmbedXML(true) },
            { "manifest", (Setup) (p, d, s) -> p.setManifestSignature(true) },
        };
        for (Object[] variant : variants) {
            for (SignaturePackaging packaging : packagings) {
                for (SignatureLevel level : new SignatureLevel[] { SignatureLevel.XAdES_BASELINE_B, SignatureLevel.XAdES_BASELINE_LTA }) {
                    String name = variant[0] + "-" + packaging + "-" + level;
                    try {
                        boolean isData = packaging == SignaturePackaging.DETACHED;
                        save(out, rows, name, sign(isData ? bin : packaging == SignaturePackaging.INTERNALLY_DETACHED ? xmlId : xml, "p256", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA256, level, packaging, (Setup) variant[1]),
                            isData ? binaryFile : null, level, packaging, 1);
                    } catch (Exception e) {
                        rows.add("{\"name\":" + quote(name) + ",\"skip\":" + quote(String.valueOf(e)) + "}");
                    }
                }
            }
        }
        // Засвідчувальний підпис (countersignature) усередині підпису
        DSSDocument signed = sign(xml, "p256", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA256, SignatureLevel.XAdES_BASELINE_T, SignaturePackaging.ENVELOPED, null);
        save(out, rows, "countersignature", counterSign(signed, "rsa2048"), null, SignatureLevel.XAdES_BASELINE_T, SignaturePackaging.ENVELOPED, 1);
        // Два підписи одного документа, другий рівень архівування
        for (SignatureLevel level : levels) {
            DSSDocument first = sign(xml, "p256", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA256, level, SignaturePackaging.ENVELOPED, null);
            save(out, rows, "parallel-" + level, sign(first, "rsa2048", EncryptionAlgorithm.RSA, DigestAlgorithm.SHA256, level, SignaturePackaging.ENVELOPED, null),
                null, level, SignaturePackaging.ENVELOPED, 2);
        }
        DSSDocument lta = sign(xml, "p256", EncryptionAlgorithm.ECDSA, DigestAlgorithm.SHA256, SignatureLevel.XAdES_BASELINE_LTA, SignaturePackaging.ENVELOPED, null);
        save(out, rows, "lta-twice", extend(lta, SignatureLevel.XAdES_BASELINE_LTA, null), null, SignatureLevel.XAdES_BASELINE_LTA, SignaturePackaging.ENVELOPED, 1);
        return "[" + String.join(",", rows) + "]";
    }

    private static DSSDocument counterSign(DSSDocument document, String signerName) throws Exception {
        XAdESService service = service();
        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(document);
        validator.setCertificateVerifier(verifier(true));
        try (Signer signer = new Signer(signerName)) {
            XAdESCounterSignatureParameters parameters = new XAdESCounterSignatureParameters();
            parameters.setSignatureLevel(SignatureLevel.XAdES_BASELINE_B);
            parameters.setSigningCertificate(signer.key.getCertificate());
            parameters.setCertificateChain(signer.key.getCertificateChain());
            parameters.setSignatureIdToCounterSign(validator.getSignatures().get(0).getId());
            ToBeSigned toBeSigned = service.getDataToBeCounterSigned(document, parameters);
            return service.counterSignSignature(document, parameters, signer.token.sign(toBeSigned, parameters.getSignatureAlgorithm(), signer.key));
        }
    }

    private static DSSDocument extend(DSSDocument document, SignatureLevel level, List<DSSDocument> detached) throws Exception {
        XAdESSignatureParameters parameters = new XAdESSignatureParameters();
        parameters.setSignatureLevel(level);
        if (detached != null) parameters.setDetachedContents(detached);
        return service().extendDocument(document, parameters);
    }

    // ---- перевірка ----
    private static List<DSSDocument> detached(String[] args, int from) throws Exception {
        List<DSSDocument> rv = new ArrayList<>();
        for (int i = from; i < args.length; i++) {
            int split = args[i].indexOf('=');
            rv.add(new InMemoryDocument(Files.readAllBytes(Path.of(args[i].substring(split + 1))), split > 0 ? args[i].substring(0, split) : null));
        }
        return rv;
    }

    private static String validate(String[] args) throws Exception {
        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(args[1]));
        validator.setCertificateVerifier(verifier(!args[0].equals("validate-offline")));
        List<DSSDocument> contents = detached(args, 2);
        if (!contents.isEmpty()) validator.setDetachedContents(contents);
        Reports reports = validator.validateDocument();
        DiagnosticData data = reports.getDiagnosticData();
        SimpleReport simple = reports.getSimpleReport();
        List<String> signatures = new ArrayList<>();
        for (SignatureWrapper signature : data.getSignatures()) {
            String id = signature.getId();
            List<String> digests = new ArrayList<>(), stamps = new ArrayList<>();
            for (XmlDigestMatcher matcher : signature.getDigestMatchers()) {
                digests.add("{\"type\":" + quote(String.valueOf(matcher.getType())) + ",\"found\":" + matcher.isDataFound() + ",\"intact\":" + matcher.isDataIntact() + "}");
            }
            for (TimestampWrapper stamp : signature.getTimestampList()) {
                stamps.add("{\"type\":" + quote(String.valueOf(stamp.getType())) + ",\"found\":" + stamp.isMessageImprintDataFound() + ",\"intact\":" + stamp.isMessageImprintDataIntact()
                    + ",\"signature\":" + stamp.isSignatureIntact() + "}");
            }
            signatures.add("{\"indication\":" + quote(String.valueOf(simple.getIndication(id))) + ",\"subIndication\":" + quote(String.valueOf(simple.getSubIndication(id)))
                + ",\"format\":" + quote(String.valueOf(signature.getSignatureFormat())) + ",\"intact\":" + signature.isSignatureIntact()
                + ",\"structure\":" + signature.isStructuralValidationValid() + ",\"structureMessages\":" + list(signature.getStructuralValidationMessages())
                + ",\"digests\":[" + String.join(",", digests) + "],\"timestamps\":[" + String.join(",", stamps) + "]"
                + ",\"errors\":" + list(texts(simple.getAdESValidationErrors(id))) + ",\"warnings\":" + list(texts(simple.getAdESValidationWarnings(id))) + "}");
        }
        return "{\"signatures\":[" + String.join(",", signatures) + "]}";
    }

    public static void main(String[] args) throws Exception {
        java.security.Security.addProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider());
        dir = Path.of(args[1]);
        port = Integer.parseInt(args[2]);
        TestPki pki = new TestPki(dir, port);
        if (args[0].equals("pki")) {
            pki.create();
            return;
        }
        pki.start();
        System.out.println("ready");
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        java.io.PrintStream out = new java.io.PrintStream(System.out, true, StandardCharsets.UTF_8);
        for (String line = in.readLine(); line != null; line = in.readLine()) {
            String[] command = line.split("\t");
            try {
                if (command[0].equals("sign")) {
                    out.println("= " + signAll(Path.of(command[1])));
                } else if (command[0].startsWith("validate")) {
                    out.println("= " + validate(command));
                } else if (command[0].equals("extend")) {
                    extend(new FileDocument(command[1]), SignatureLevel.valueByName(command[3]), detached(command, 4)).save(command[2]);
                    out.println("= " + "{}");
                } else if (command[0].equals("issue")) {
                    Files.write(Path.of(command[4]), pki.issue(Files.readAllBytes(Path.of(command[1])), command[3], java.util.HexFormat.of().parseHex(command[2])));
                    out.println("= " + "{}");
                }
            } catch (Throwable e) {
                out.println("= " + "{\"error\":" + quote(String.valueOf(e)) + "}");
            }
        }
        System.exit(0);
    }
}
