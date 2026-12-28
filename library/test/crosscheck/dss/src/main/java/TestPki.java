import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

/**
 * Тестова інфраструктура: кореневий ЦСК, ЦСК, відповідач OCSP, служба міток часу, підписувачі з ключами різних
 * алгоритмів - і локальний сервер HTTP зі списками скасованих сертифікатів, OCSP і мітками часу.
 */
final class TestPki {
    static final char[] PASSWORD = "testpassword".toCharArray();
    static final String[] SIGNERS = { "rsa2048", "rsa3072", "p256", "p384", "p521", "ed25519", "ed448", "revoked" };
    private static final AtomicLong SERIAL = new AtomicLong(System.currentTimeMillis() * 1000);

    private final Path dir;
    private final String url;

    TestPki(Path dir, int port) {
        this.dir = dir;
        this.url = "http://127.0.0.1:" + port;
    }

    private static KeyPair generate(String name) throws Exception {
        if (name.startsWith("rsa")) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(Integer.parseInt(name.substring(3)));
            return generator.generateKeyPair();
        }
        if (name.startsWith("ed")) {
            return KeyPairGenerator.getInstance(name.equals("ed448") ? "Ed448" : "Ed25519").generateKeyPair();
        }
        String curve = name.equals("p384") ? "secp384r1" : name.equals("p521") ? "secp521r1" : "secp256r1";
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static GeneralName uri(String value) {
        return new GeneralName(GeneralName.uniformResourceIdentifier, value);
    }

    /** kind: root, ca, ocsp, tsa або signer. Стан сертифіката ЦСК - у списку кореневого, решти - в OCSP і списку ЦСК. */
    private X509Certificate issue(String kind, String cn, KeyPair keys, X509Certificate issuer, PrivateKey issuerKey) throws Exception {
        X500Name subject = new X500Name("C=UA,O=Test,CN=" + cn);
        X500Name issuerName = issuer == null ? subject : new JcaX509CertificateHolder(issuer).getSubject();
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(issuerName, BigInteger.valueOf(SERIAL.incrementAndGet()),
            new Date(now - 86400_000L), new Date(now + 3650L * 86400_000L), subject, keys.getPublic());
        JcaX509ExtensionUtils utils = new JcaX509ExtensionUtils();
        boolean isCa = kind.equals("root") || kind.equals("ca");
        builder.addExtension(Extension.subjectKeyIdentifier, false, utils.createSubjectKeyIdentifier(keys.getPublic()));
        builder.addExtension(Extension.authorityKeyIdentifier, false, utils.createAuthorityKeyIdentifier(issuer == null ? keys.getPublic() : issuer.getPublicKey()));
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(isCa ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
        if (kind.equals("tsa")) {
            builder.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
        }
        if (kind.equals("ocsp")) {
            builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeId.id_kp_OCSPSigning));
            builder.addExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nocheck, false, DERNull.INSTANCE);
        }
        if (kind.equals("ca")) {
            builder.addExtension(Extension.cRLDistributionPoints, false, crlPoint("/root.crl"));
            builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(AccessDescription.id_ad_caIssuers, uri(url + "/root.cer")));
        }
        if (kind.equals("signer") || kind.equals("tsa")) {
            addStatusServices(builder);
        }
        return new JcaX509CertificateConverter().getCertificate(
            builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey == null ? keys.getPrivate() : issuerKey)));
    }

    /** Сертифікат підписувача для ключа, якого Java не знає (ДСТУ 4145): ідентифікатор ключа задає той, у кого ключ. */
    byte[] issue(byte[] spki, String cn, byte[] keyId) throws Exception {
        KeyStore.PrivateKeyEntry ca = entry("ca");
        X509Certificate issuer = (X509Certificate) ca.getCertificate();
        long now = System.currentTimeMillis();
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(new JcaX509CertificateHolder(issuer).getSubject(),
            BigInteger.valueOf(SERIAL.incrementAndGet()), new Date(now - 86400_000L), new Date(now + 3650L * 86400_000L),
            new X500Name("C=UA,O=Test,CN=" + cn), org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(spki));
        builder.addExtension(Extension.subjectKeyIdentifier, false, new org.bouncycastle.asn1.x509.SubjectKeyIdentifier(keyId));
        builder.addExtension(Extension.authorityKeyIdentifier, false, new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(issuer.getPublicKey()));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature | KeyUsage.nonRepudiation));
        addStatusServices(builder);
        return builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(ca.getPrivateKey())).getEncoded();
    }

    private void addStatusServices(X509v3CertificateBuilder builder) throws Exception {
        builder.addExtension(Extension.cRLDistributionPoints, false, crlPoint("/ca.crl"));
        builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(new AccessDescription[] {
            new AccessDescription(AccessDescription.id_ad_ocsp, uri(url + "/ocsp")),
            new AccessDescription(AccessDescription.id_ad_caIssuers, uri(url + "/ca.cer"))
        }));
    }

    private CRLDistPoint crlPoint(String path) {
        return new CRLDistPoint(new DistributionPoint[] {
            new DistributionPoint(new DistributionPointName(new GeneralNames(uri(url + path))), null, null)
        });
    }

    private void store(String name, KeyPair keys, X509Certificate... chain) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        keyStore.setKeyEntry(name, keys.getPrivate(), PASSWORD, chain);
        try (OutputStream out = Files.newOutputStream(dir.resolve(name + ".p12"))) {
            keyStore.store(out, PASSWORD);
        }
        Files.write(dir.resolve(name + ".cer"), chain[0].getEncoded());
    }

    void create() throws Exception {
        Files.createDirectories(dir);
        KeyPair rootKeys = generate("p384"), caKeys = generate("p256");
        X509Certificate root = issue("root", "Test Root", rootKeys, null, null);
        X509Certificate ca = issue("ca", "Test CA", caKeys, root, rootKeys.getPrivate());
        store("root", rootKeys, root);
        store("ca", caKeys, ca, root);
        KeyPair ocspKeys = generate("p256"), tsaKeys = generate("rsa2048");
        store("ocsp", ocspKeys, issue("ocsp", "Test OCSP", ocspKeys, ca, caKeys.getPrivate()), ca, root);
        store("tsa", tsaKeys, issue("tsa", "Test TSA", tsaKeys, ca, caKeys.getPrivate()), ca, root);
        for (String name : SIGNERS) {
            KeyPair keys = generate(name);
            store(name, keys, issue("signer", "Signer " + name, keys, ca, caKeys.getPrivate()), ca, root);
        }
    }

    private X509Certificate certificate(String name) throws Exception {
        try (InputStream in = Files.newInputStream(dir.resolve(name + ".cer"))) {
            return (X509Certificate) java.security.cert.CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    private KeyStore.PrivateKeyEntry entry(String name) throws Exception {
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(dir.resolve(name + ".p12"))) {
            keyStore.load(in, PASSWORD);
        }
        return (KeyStore.PrivateKeyEntry) keyStore.getEntry(name, new KeyStore.PasswordProtection(PASSWORD));
    }

    private byte[] crl(String issuerName) throws Exception {
        KeyStore.PrivateKeyEntry issuer = entry(issuerName);
        X509Certificate cert = (X509Certificate) issuer.getCertificate();
        Date now = new Date(System.currentTimeMillis() / 1000 * 1000);
        X509v2CRLBuilder builder = new X509v2CRLBuilder(new JcaX509CertificateHolder(cert).getSubject(), now);
        builder.setNextUpdate(new Date(now.getTime() + 86400_000L));
        builder.addExtension(Extension.authorityKeyIdentifier, false, new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(cert.getPublicKey()));
        builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(now.getTime() / 1000)));
        if (issuerName.equals("ca")) {
            builder.addCRLEntry(certificate("revoked").getSerialNumber(), new Date(now.getTime() - 3600_000L), 1);
        }
        return builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuer.getPrivateKey())).getEncoded();
    }

    private byte[] ocsp(byte[] request) throws Exception {
        KeyStore.PrivateKeyEntry responder = entry("ocsp");
        X509Certificate cert = (X509Certificate) responder.getCertificate();
        OCSPReq req = new OCSPReq(request);
        Date now = new Date(System.currentTimeMillis() / 1000 * 1000);
        BasicOCSPRespBuilder builder = new BasicOCSPRespBuilder(new RespID(new JcaX509CertificateHolder(cert).getSubject()));
        for (Req item : req.getRequestList()) {
            CertificateStatus status = item.getCertID().getSerialNumber().equals(certificate("revoked").getSerialNumber())
                ? new org.bouncycastle.cert.ocsp.RevokedStatus(new Date(now.getTime() - 3600_000L), 1) : CertificateStatus.GOOD;
            builder.addResponse(item.getCertID(), status, now, new Date(now.getTime() + 3600_000L));
        }
        Extension nonce = req.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
        if (nonce != null) {
            builder.setResponseExtensions(new org.bouncycastle.asn1.x509.Extensions(nonce));
        }
        return new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, builder.build(
            new JcaContentSignerBuilder("SHA256withECDSA").build(responder.getPrivateKey()),
            new JcaX509CertificateHolder[] { new JcaX509CertificateHolder(cert) }, now)).getEncoded();
    }

    private byte[] timeStamp(byte[] request) throws Exception {
        KeyStore.PrivateKeyEntry tsa = entry("tsa");
        X509Certificate cert = (X509Certificate) tsa.getCertificate();
        TimeStampTokenGenerator generator = new TimeStampTokenGenerator(
            new JcaSimpleSignerInfoGeneratorBuilder().build("SHA256withRSA", tsa.getPrivateKey(), cert),
            new JcaDigestCalculatorProviderBuilder().build().get(new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
                org.bouncycastle.asn1.nist.NISTObjectIdentifiers.id_sha256)),
            new ASN1ObjectIdentifier("1.2.3.4.1"));
        TimeStampRequest req = new TimeStampRequest(request);
        if (req.getCertReq()) {
            generator.addCertificates(new JcaCertStore(Arrays.asList(tsa.getCertificateChain())));
        }
        // Відповідь складається тут: TimeStampResponseGenerator відмовляє гешам, яких не знає (ДСТУ 7564, ГОСТ 34.311)
        return new org.bouncycastle.asn1.tsp.TimeStampResp(
            new org.bouncycastle.asn1.cmp.PKIStatusInfo(org.bouncycastle.asn1.cmp.PKIStatus.granted),
            generator.generate(req, BigInteger.valueOf(SERIAL.incrementAndGet()), new Date()).toCMSSignedData().toASN1Structure()).getEncoded();
    }

    private interface Service {
        byte[] answer(byte[] request) throws Exception;
    }

    private static void serve(HttpServer server, String path, String type, Service service) {
        server.createContext(path, (HttpExchange exchange) -> {
            byte[] answer = null;
            try {
                answer = service.answer(exchange.getRequestBody().readAllBytes());
            } catch (Exception e) {
                e.printStackTrace();
            }
            exchange.getResponseHeaders().add("Content-Type", type);
            exchange.sendResponseHeaders(answer == null ? 500 : 200, answer == null ? -1 : answer.length);
            if (answer != null) exchange.getResponseBody().write(answer);
            exchange.close();
        });
    }

    void start() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", Integer.parseInt(url.substring(url.lastIndexOf(':') + 1))), 0);
        server.setExecutor(Executors.newFixedThreadPool(8));
        serve(server, "/tsa", "application/timestamp-reply", this::timeStamp);
        serve(server, "/ocsp", "application/ocsp-response", this::ocsp);
        serve(server, "/root.crl", "application/pkix-crl", request -> crl("root"));
        serve(server, "/ca.crl", "application/pkix-crl", request -> crl("ca"));
        serve(server, "/root.cer", "application/pkix-cert", request -> certificate("root").getEncoded());
        serve(server, "/ca.cer", "application/pkix-cert", request -> certificate("ca").getEncoded());
        server.start();
    }
}
