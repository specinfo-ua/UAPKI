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

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.File;
import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Test environment: UAPKI_TEST_DATA (library/test/data). The keys, certificates and CRLs are of the test CA
 * (library/test/pki/README.md), named as in its index.json.
 * The native uapki library is found by JNA (jna.library.path, PATH, LD_LIBRARY_PATH).
 * The test data is never modified: the caches of the library work on copies in a temporary directory.
 */
final class TestEnv {
    static final String P12_PASSWORD = "testpassword";

    final Path testData;
    final Path pki;
    final Path work;
    final String crlDir;
    private final Map<String, JsonObject> certificates = new HashMap<>();

    private TestEnv(Path testData, Path work) throws IOException {
        this.testData = testData;
        this.pki = testData.resolve("pki");
        this.work = work;
        this.crlDir = copy("crls", "crls");
        JsonObject index = JsonParser.parseString(Files.readString(pki.resolve("index.json"))).getAsJsonObject();
        for (JsonElement it : index.getAsJsonArray("certificates"))
            certificates.put(it.getAsJsonObject().get("name").getAsString(), it.getAsJsonObject());
    }

    /**
     * Skips the test (assumption) if the environment variable is not set
     */
    static TestEnv create(String name) throws IOException {
        String data = System.getenv("UAPKI_TEST_DATA");
        assumeTrue(data != null && !data.isEmpty(), "UAPKI_TEST_DATA is not set");
        StrictJson.use();
        return new TestEnv(Path.of(data), Files.createTempDirectory("uapki-java-" + name + "-"));
    }

    String keyFile(String name) {
        return pki.resolve(certificates.get(name).get("key").getAsString()).toString();
    }

    byte[] cert(String name) throws IOException {
        return Files.readAllBytes(pki.resolve(certificates.get(name).get("cert").getAsString()));
    }

    String certId(String name) {
        return certificates.get(name).get("certId").getAsString();
    }

    byte[] signature(String file) throws IOException {
        return Files.readAllBytes(pki.resolve("signatures").resolve(file));
    }

    /**
     * The sample signatures with their expected status
     */
    JsonArray signatures() throws IOException {
        return JsonParser.parseString(Files.readString(pki.resolve("signatures/index.json"))).getAsJsonArray();
    }

    /**
     * Opens the storage of the key and selects the key
     */
    void selectKey(Uapki uapki, String name) {
        uapki.openKeyStorage(keyFile(name), P12_PASSWORD, KeyStorageOpenMode.RO);
        uapki.selectKey(uapki.getOpenedKeyStorage().storage().keys().get(0));
    }

    String dir(String name) throws IOException {
        Path path = work.resolve(name);
        Files.createDirectories(path);
        return path + File.separator;
    }

    private String copy(String folder, String name) throws IOException {
        String path = dir(name);
        try (DirectoryStream<Path> files = Files.newDirectoryStream(pki.resolve(folder))) {
            for (Path file : files)
                Files.copy(file, Path.of(path).resolve(file.getFileName()), StandardCopyOption.REPLACE_EXISTING);
        }
        return path;
    }

    /**
     * The certificate cache renames files, so every instance gets its own copy
     */
    String certDir(String name) throws IOException {
        return copy("certs", name);
    }

    /**
     * The configuration that trusts the root of the test CA
     */
    Config trustingConfig(String certDir) throws IOException {
        Config config = config(certDir, true);
        config.setCertCache(new CertCacheParams().setPath(certDir).setTrustedCerts(List.of(Base64.getEncoder().encodeToString(cert("root")))));
        return config;
    }

    Config config(String certDir, boolean withProviders) {
        Config config = new Config()
                .setCertCache(new CertCacheParams().setPath(certDir))
                .setCrlCache(new CrlCacheParams().setPath(crlDir))
                .setOffline(true);
        if (withProviders) {
            config.setCmProviders(new CmProvidersParams()
                    .setAllowedProviders(List.of(new CmProviderParams("cm-pkcs12"))));
        }
        return config;
    }

    void deleteWork() {
        try (Stream<Path> paths = Files.walk(work)) {
            paths.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException | RuntimeException e) {
            //  best effort
        }
    }
}
