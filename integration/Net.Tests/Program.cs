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

using UapkiNet;

//  Sessions test of the .NET integration: global instance, parallel sessions, shared memory, Dispose

string testData = RequiredEnv("UAPKI_TEST_DATA");

string pkiDir = Path.Combine(testData, "pki");
//  The certificates of the test CA by name: library/test/pki/README.md
var pki = System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(pkiDir, "index.json"))).RootElement.GetProperty("certificates")
    .EnumerateArray().ToDictionary(it => it.GetProperty("name").GetString()!);

string work = Path.Combine(Path.GetTempPath(), "uapki-net-tests-" + Environment.ProcessId);
Directory.CreateDirectory(work);
string crlDir = Copy("crls", "crls");
string emptyCertDir = Dir("empty-certs");
string keyFile = KeyFile("dstu4145-m257");
const string P12_PASSWORD = "testpassword";
byte[] data = System.Text.Encoding.ASCII.GetBytes("The quick brown fox jumps over the lazy dog");
int failed = 0;
StrictJson();

try
{
    // 1. Global instance: the process() function, as in 2.x
    Check(Uapki.Global.IsGlobal && Uapki.Global.GetVersion().Length > 0, "Global: VERSION");
    Uapki.Global.Init(Config(CertDir("global")));
    Check(Uapki.Global.UapkiInfo?.Providers.Count == 1, "Global: INIT with the cm-pkcs12 provider");

    // 2. Parallel sessions: each opens its own storage and signs; the state is per instance
    const int N = 4;
    const int SIGNS = 5;
    var sessions = new Uapki[N];
    var signatures = new List<byte[]>[N];
    try
    {
        Parallel.For(0, N, i =>
        {
            var session = new Uapki();
            sessions[i] = session;
            session.Init(Config(CertDir("session-" + i)));
            string storage = Path.Combine(work, "storage-" + i + ".p12");
            File.Copy(keyFile, storage);
            session.OpenKeyStorage(storage, P12_PASSWORD, Uapki.KeyStorageOpenMode.RO);
            session.SelectKey(session.OpenedKeyStorage!.Storage.Keys![0]);
            var list = new List<byte[]>();
            for (int k = 0; k < SIGNS; k++)
            {
                list.AddRange(session.Sign(new List<byte[]> { data }, Uapki.SignAlgo.Dstu4145_Gost34311,
                    Uapki.SignatureFormat.CAdES_BES, false));
            }
            signatures[i] = list;
        });
        Check(signatures.All(it => it?.Count == SIGNS), "sessions: " + N + " parallel sessions signed " + SIGNS + " times each");
        Check(sessions.All(it => it.OpenedKeyStorage is not null && it.SelectedKey is not null) && Uapki.Global.OpenedKeyStorage is null,
            "sessions: the storage state is per instance");
        var validation = sessions[0].Verify(signatures[N - 1][0], null);
        Check(validation.SignatureInfos?.Count == 1 && validation.SignatureInfos[0].ValidSignatures,
            "sessions: a signature made in another session is valid");
    }
    finally
    {
        foreach (var session in sessions.Where(it => it is not null))
        {
            if (session.OpenedKeyStorage is not null) session.CloseKeyStorage();
            session.Deinit();
            session.Dispose();
        }
    }

    // 3. Shared memory: a session without its own certificates sees the shared ones
    using (var shared = Uapki.CreateSharedMemory())
    {
        shared.Init(Config(CertDir("shared"), withProviders: false));
        int shared_certs = shared.GetCerts().Count;
        Check(shared.IsSharedMemory && shared_certs > 0, "shared memory: INIT with a certificate cache");

        using var session = new Uapki(shared);
        session.Init(Config(emptyCertDir));
        Check(session.GetCerts().Count == shared_certs, "shared memory: the session sees the shared certificates");
        session.Deinit();

        Expect<UapkiException>(() => shared.OpenKeyStorage(Path.Combine(work, "storage-0.p12"), P12_PASSWORD, Uapki.KeyStorageOpenMode.RO),
            "shared memory: storage methods are not allowed");
        Expect<ArgumentException>(() => new Uapki(Uapki.Global), "new Uapki(Global) is rejected");
        shared.Deinit();
    }

    // 4. Dispose
    var disposed = new Uapki();
    disposed.Dispose();
    Expect<UapkiException>(() => disposed.GetVersion(), "a disposed session rejects calls");
    var released = Uapki.CreateSharedMemory();
    using (var session = new Uapki(released))
    {
        released.Dispose();
        try
        {
            session.GetVersion();
            Check(false, "a session rejects calls after its shared memory is released");
        }
        catch (UapkiException e)
        {
            Check(e.ErrorName == "INVALID_SHARED_MEMORY", "a session rejects calls after its shared memory is released");
        }
    }
    // The status of the certificate: nothing is signed with a certificate that is not good, and VERIFY tells it
    using (var status = new Uapki())
    {
        status.Init(Config(CertDir("status"), trustedRoot: true));
        foreach (var (name, errorName) in new[] { ("dstu4145-m257", ""), ("dstu4145-m257-revoked", "CERT_STATUS_REVOKED"), ("ecdsa-p256", ""), ("ecdsa-p256-revoked", "CERT_STATUS_REVOKED"),
            ("rsa-2048", ""), ("rsa-2048-revoked", "CERT_STATUS_REVOKED"), ("full", ""), ("full-revoked", "CERT_STATUS_REVOKED"), ("on-hold", "CERT_STATUS_REVOKED"), ("issuer-revoked", "CERT_STATUS_REVOKED"),
            ("expired", "CERT_VALIDITY_NOT_AFTER_ERROR"), ("not-yet-valid", "CERT_VALIDITY_NOT_BEFORE_ERROR"), ("no-crl", "CRL_NOT_FOUND") })
        {
            status.OpenKeyStorage(KeyFile(name), P12_PASSWORD, Uapki.KeyStorageOpenMode.RO);
            status.SelectKey(pki[name].GetProperty("keyId").GetString()!);
            var signAlgo = name.StartsWith("rsa") ? Uapki.SignAlgo.RsaPkcs_Sha256 : name.StartsWith("dstu") || name.StartsWith("full") ? Uapki.SignAlgo.Dstu4145_Kupyna256 : Uapki.SignAlgo.Ecdsa_Sha256;
            string error = "";
            try
            {
                byte[] signed = status.Sign(new List<byte[]> { data }, signAlgo, Uapki.SignatureFormat.CAdES_BES, false)[0];
                Check(status.Verify(signed, null, "FULL").SignatureInfos![0].Status == "TOTAL-VALID", "status: the signature of " + name + " is TOTAL-VALID");
            }
            catch (UapkiException e) { error = e.ErrorName; }
            Check(error == errorName, "status: signing with " + name + (errorName == "" ? "" : " is refused") + ", " + error);
            status.CloseKeyStorage();
        }
        foreach (var sample in System.Text.Json.JsonDocument.Parse(File.ReadAllText(Path.Combine(pkiDir, "signatures", "index.json"))).RootElement.EnumerateArray())
        {
            string file = sample.GetProperty("file").GetString()!, expected = sample.GetProperty("status").GetString()!;
            byte[]? content = sample.TryGetProperty("content", out var contentFile) ? File.ReadAllBytes(Path.Combine(pkiDir, contentFile.GetString()!)) : null;
            string actual = status.Verify(File.ReadAllBytes(Path.Combine(pkiDir, file)), content, "FULL").SignatureInfos![0].Status;
            Check(actual == expected, "status: " + file + " is " + actual);
        }
    }

    // VERIFY with the validation type FULL-ETSI: the report and the validation policy
    using (var etsi = new Uapki())
    {
        etsi.Init(Config(CertDir("etsi"), false));
        byte[] attached = File.ReadAllBytes(Path.Combine(pkiDir, "signatures", "dstu4145-m257-cades-b-lta.p7s"));
        byte[] detached = File.ReadAllBytes(Path.Combine(pkiDir, "signatures", "dstu4145-m257-cades-bes-detached.p7s"));
        string contentFile = Path.Combine(pkiDir, "signatures", "content.txt");

        var result = etsi.VerifyEtsi(attached);
        var report = result.SignatureValidationReports.FirstOrDefault();
        Check(result.SignatureValidationReports.Count == 1 && report is not null && !report.IsTotalPassed
            && report.SignatureValidationStatus.MainIndication == "INDETERMINATE"
            && report.SignatureValidationStatus.SubIndications?.Contains("NO_CERTIFICATE_CHAIN_FOUND") == true,
            "FULL-ETSI: an intact signature with an untrusted root is INDETERMINATE / NO_CERTIFICATE_CHAIN_FOUND");
        Check(report?.ValidationConstraintsEvaluationReport?.SignatureValidationPolicy?.PolicyName == Uapki.ValidationPolicyName.UkraineDefault
            && report.SignatureValidationProcess?.SignatureValidationProcessId == "LTA"
            && report.SignatureIdentifier?.DigestAlgAndValue?.DigestValue?.Length > 0
            && report.SignatureQuality is null,
            "FULL-ETSI: the default policy, the validation process, the identifier of the signature");
        var crypto = report?.ValidationConstraintsEvaluationReport?.ValidationConstraints?.Find(c => c.ValidationConstraintIdentifier == "cryptographicVerification");
        Check(crypto is not null && crypto.IsApplied && crypto.ValidationStatus?.MainIndication == "PASSED",
            "FULL-ETSI: the constraint cryptographicVerification passed");
        Check(report?.TimeStamps?.Count > 0 && result.FindObject(report.TimeStamps[0])?.ObjectType == "timestamp"
            && report.SignerInformation is not null && result.FindObject(report.SignerInformation.SignerCertificate)?.ObjectType == "certificate"
            && report.SignatureValidationStatus.CertificateChain?.SigningCertificate == report.SignerInformation.SignerCertificate,
            "FULL-ETSI: the time-stamps and the certificates are validation objects referenced from the report");
        Check(report?.SignatureValidationStatus.AssociatedValidationReportData?.Any(d => d.SubIndication == "NO_CERTIFICATE_CHAIN_FOUND" && d.MainIndication == "INDETERMINATE") == true,
            "FULL-ETSI: the data of a reason names its sub-indication");

        var changed = etsi.VerifyEtsi(detached, detached).SignatureValidationReports[0];
        Check(changed.SignatureValidationStatus.MainIndication == "TOTAL-FAILED" && changed.SignatureValidationStatus.SubIndications?[0] == "HASH_FAILURE",
            "FULL-ETSI: another content is TOTAL-FAILED / HASH_FAILURE");
        Check(etsi.VerifyEtsiDetached(detached, contentFile).SignatureValidationReports[0].SignatureValidationStatus.SubIndications?.Contains("HASH_FAILURE") == false,
            "FULL-ETSI: a detached signature against its content file");
        Check(etsi.VerifyEtsi(detached).SignatureValidationReports[0].SignatureValidationStatus.SubIndications?.Contains("SIGNED_DATA_NOT_FOUND") == true,
            "FULL-ETSI: without the content it is SIGNED_DATA_NOT_FOUND");

        Check(etsi.VerifyEtsi(attached, null, Uapki.ValidationPolicyName.EtsiStrict).SignatureValidationReports[0]
            .ValidationConstraintsEvaluationReport?.SignatureValidationPolicy?.PolicyName == Uapki.ValidationPolicyName.EtsiStrict,
            "FULL-ETSI: the policy EtsiStrict by name");
        var custom = etsi.VerifyEtsi(attached, null, new Uapki.ValidationPolicy() { BasedOn = Uapki.ValidationPolicyName.EtsiStrict, RevocationFreshness = 3600 })
            .SignatureValidationReports[0].ValidationConstraintsEvaluationReport;
        Check(custom?.SignatureValidationPolicy?.PolicyName == Uapki.ValidationPolicyName.Custom
            && custom.SignatureValidationPolicy.BasedOn == Uapki.ValidationPolicyName.EtsiStrict
            && custom.ValidationConstraints?.Find(c => c.ValidationConstraintIdentifier == "revocationFreshnessChecker")?.ValidationConstraintParameter?.Value == "3600",
            "FULL-ETSI: a policy given by values is custom, with its values in the report");
        var old = new[] { "GOST34311", "DSTU7564-256", "SHA256" }.Select(name => new Uapki.CryptoAlgorithm() { Algorithm = name, ReliableUntil = "2000-01-01" }).ToList();
        var augmented = etsi.AugmentCms(attached, null, Uapki.SignatureFormat.CAdES_B_LTA);
        Check(augmented.Bytes is null && augmented.ErrorCode == 0x1017 && augmented.SignatureInfos?[0].Status == "INDETERMINATE", "AUGMENT_CMS: a signature that is not augmented");

        var unreliable = etsi.VerifyEtsi(attached, null, new Uapki.ValidationPolicy() { BasedOn = Uapki.ValidationPolicyName.EtsiStrict, CryptographicAlgorithms = old })
            .SignatureValidationReports[0].SignatureValidationStatus.AssociatedValidationReportData?.Find(d => d.CryptoInformation is not null)?.CryptoInformation;
        Check(unreliable is { SecureAlgorithm: false, KeySize: null } && unreliable.Algorithm.Contains(':') && unreliable.NotAfter == new DateTime(2000, 1, 1, 0, 0, 0, DateTimeKind.Utc),
            "FULL-ETSI: the algorithm that is not reliable");
        Expect<UapkiException>(() => etsi.VerifyEtsi(attached, null, "Unknown"), "FULL-ETSI: an unknown policy is refused by the library");
        Expect<UapkiException>(() => etsi.VerifyEtsi(attached, null, new Uapki.ValidationPolicy() { TsaExtendedKeyUsage = "other" }),
            "FULL-ETSI: an unknown value of a policy field is refused by the library");
        Expect<ArgumentException>(() => etsi.VerifyEtsi(attached, null, "a\"b"), "FULL-ETSI: a policy name that is not a name is refused by the wrapper");
        Check(etsi.UapkiInfo!.Init.ValidationPolicy == Uapki.ValidationPolicyName.UkraineDefault, "FULL-ETSI: the default policy of INIT");

        using var strict = new Uapki();
        strict.Init(new Uapki.Config() { Offline = true, ValidationPolicy = new Uapki.ValidationPolicy() { BasedOn = Uapki.ValidationPolicyName.EtsiStrict } });
        string? UsedPolicy(string? name) => strict.VerifyEtsi(attached, null, name).SignatureValidationReports[0].ValidationConstraintsEvaluationReport?.SignatureValidationPolicy?.PolicyName;
        Check(strict.UapkiInfo!.Init.ValidationPolicy == Uapki.ValidationPolicyName.EtsiStrict && UsedPolicy(null) == Uapki.ValidationPolicyName.EtsiStrict
            && UsedPolicy(Uapki.ValidationPolicyName.UkraineDefault) == Uapki.ValidationPolicyName.UkraineDefault,
            "FULL-ETSI: the policy of INIT is of the validations that do not set one");

        using var trusting = new Uapki();
        trusting.Init(Config(CertDir("etsi-trusted"), false, true));
        Check(trusting.VerifyEtsi(attached).SignatureValidationReports[0].IsTotalPassed, "FULL-ETSI: with the trusted root it is TOTAL-PASSED");
        report = trusting.VerifyEtsi(File.ReadAllBytes(Path.Combine(pkiDir, "signatures", "signed-after-revocation-cades-t.p7s"))).SignatureValidationReports[0];
        Check(!report.IsTotalPassed && report.SignatureValidationStatus.SubIndications?.Any(s => s.StartsWith("REVOKED")) == true,
            "FULL-ETSI: signed after the revocation: " + report.SignatureValidationStatus.MainIndication + " / " + string.Join(", ", report.SignatureValidationStatus.SubIndications ?? new()));
    }

    // Algorithms: every one of the file storage is known to the wrapper, and the keys of the newer ones work
    using (var algos = new Uapki())
    {
        algos.Init(Config(CertDir("algos")));
        algos.OpenKeyStorage(Path.Combine(work, "algos.p12"), P12_PASSWORD, Uapki.KeyStorageOpenMode.CREATE);
        var unknown = algos.OpenedKeyStorage!.StorageInfo.Mechanisms!.Where(m => !m.Name.Contains("WRAP")
            && (m.Algo == Uapki.KeyAlgo.Unsupported || m.KeyParams.Count != m.KeyParamRaw.Count || m.SignAlgos.Count != m.SignAlgoRaw.Count)).Select(m => m.Name);
        Check(!unknown.Any(), "algorithms: the keys of the file storage are known with all their parameters and signatures " + string.Join(", ", unknown));
        var names = Enum.GetValues<Uapki.KeyAlgo>().Cast<Enum>().Concat(Enum.GetValues<Uapki.SignAlgo>().Cast<Enum>()).Where(a => a.DisplayName().StartsWith("[["));
        Check(!names.Any(), "algorithms: each has a name to display " + string.Join(", ", names));
        Check(Enum.GetValues<Uapki.HashAlgo>().Where(a => a != Uapki.HashAlgo.Unsupported).All(a => algos.GetDigest(data, a).Length >= 20), "algorithms: DIGEST with every hash");

        var keys = new (Uapki.KeyAlgo Algo, Uapki.KeyParameter Parameter, Uapki.SignAlgo? SignAlgo)[]
        {
            (Uapki.KeyAlgo.Ecdsa, Uapki.KeyParameter.P384, Uapki.SignAlgo.Ecdsa_Sha3_384),
            (Uapki.KeyAlgo.Rsa, Uapki.KeyParameter.RSA2048, Uapki.SignAlgo.RsaPkcs_Sha512_256),
            (Uapki.KeyAlgo.Sm2, Uapki.KeyParameter.Sm2, Uapki.SignAlgo.Sm2_Sm3),
            (Uapki.KeyAlgo.Ed25519, Uapki.KeyParameter.None, Uapki.SignAlgo.Ed25519),
            (Uapki.KeyAlgo.Ed448, Uapki.KeyParameter.None, Uapki.SignAlgo.Ed448),
            (Uapki.KeyAlgo.Dstu9212_256_128, Uapki.KeyParameter.None, Uapki.SignAlgo.Dstu9212_256_128),
            (Uapki.KeyAlgo.X25519, Uapki.KeyParameter.None, null),
            (Uapki.KeyAlgo.MlKem768, Uapki.KeyParameter.None, null),
            (Uapki.KeyAlgo.Dstu8961_256_128, Uapki.KeyParameter.None, null)
        };
        foreach (var (algo, parameter, signAlgo) in keys)
        {
            string id = algos.GenerateKey(algo.ToString(), "", algo.Oid(), parameter.Oid(), false);
            algos.UpdateKeysInOpenedStorage();
            var key = algos.OpenedKeyStorage.Storage.Keys!.First(k => k.Id == id);
            bool ok = key.KeyAlgo == algo && key.KeyParam == parameter
                && (parameter != Uapki.KeyParameter.None || key.KeyAlgoAndParamDisplay == algo.DisplayName());
            if (signAlgo is not null)
            {
                algos.SelectKey(id);
                var csr = algos.VerifyCsr(algos.GetCsr(signAlgo));
                ok = ok && csr.StatusSignature == "VALID" && csr.SignatureInfo!.SignAlgo == signAlgo && csr.SubjectPublicKeyInfo!.Algorithm == algo;
            }
            Check(ok, "algorithms: a key " + algo + (signAlgo is null ? "" : " and a request signed with " + signAlgo));
        }
    }

    // ENCRYPT without a KDF: the library chooses it by the key of the recipient, so one envelope serves keys of
    // different algorithms
    using (var envelope = new Uapki())
    {
        envelope.Init(Config(CertDir("envelope")));
        var names = new[] { "dstu4145-encryption", "dstu8961-1", "ecdh-p256", "x25519", "rsa-2048-encryption", "ml-kem-768" };
        byte[] encrypted = envelope.Encrypt(data, names.Select(CertId).ToList());
        foreach (var name in names)
        {
            envelope.OpenKeyStorage(KeyFile(name), P12_PASSWORD, Uapki.KeyStorageOpenMode.RO);
            envelope.SelectKeyByCert(CertId(name));
            Check(envelope.Decrypt(encrypted).Content.Bytes!.SequenceEqual(data), "ENCRYPT without a KDF for six recipients: decrypted with the key " + name);
            envelope.CloseKeyStorage();
        }
    }

    // XAdES: a document signed inside, two files signed apart, a signature in two passes
    using (var xades = new Uapki())
    {
        xades.Init(Config(CertDir("xades")));
        xades.OpenKeyStorage(keyFile, P12_PASSWORD, Uapki.KeyStorageOpenMode.RO);
        xades.SelectKey(xades.OpenedKeyStorage!.Storage.Keys![0]);
        var structure = new Uapki.ValidationOptions() { ValidationType = "STRUCT" };
        var enveloped = new Uapki.XadesSignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Gost34311 };
        byte[] xml = System.Text.Encoding.UTF8.GetBytes("<doc><b>text</b></doc>");

        var signed = xades.SignXades(xml, enveloped);
        var info = xades.Verify(signed.Bytes, null, "STRUCT").SignatureInfos![0];
        Check(info.Status == "TOTAL-VALID" && info.SignatureFormat == "XAdES-B-B" && info.References is { Count: 1 }
            && info.References[0].Scope == "DOCUMENT" && info.References[0].Status == "VALID", "XAdES: an enveloped signature");
        byte[] changed = System.Text.Encoding.UTF8.GetBytes(System.Text.Encoding.UTF8.GetString(signed.Bytes).Replace("text</b>", "texT</b>"));
        Check(xades.Verify(changed, null, "STRUCT").SignatureInfos![0].Status == "TOTAL-FAILED", "XAdES: a changed document");

        string xadesFile = Path.Combine(work, "document.txt");
        File.WriteAllBytes(xadesFile, data);
        var detached = new Uapki.XadesSignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Gost34311, Packaging = Uapki.XadesPackaging.Detached };
        var files = new[] { new Uapki.XadesData() { File = xadesFile, Uri = "document.txt", MimeType = "text/plain" }, new Uapki.XadesData() { Bytes = xml, Uri = "document.xml" } };
        signed = xades.SignXades(files, detached);
        info = xades.VerifyXades(signed.Bytes, files, structure).SignatureInfos![0];
        Check(info.Status == "TOTAL-VALID" && info.References is { Count: 2 } && info.References.All(r => r.Scope == "EXTERNAL" && r.Status == "VALID")
            && info.References[0].Uri == "document.txt" && info.References[0].MimeType == "text/plain", "XAdES: a detached signature of two files");
        info = xades.VerifyXades(signed.Bytes, new[] { files[0], new Uapki.XadesData() { Bytes = data, Uri = "document.xml" } }, structure).SignatureInfos![0];
        Check(info.Status == "TOTAL-FAILED" && info.References![0].Status == "VALID" && info.References[1].Status == "INVALID", "XAdES: a detached signature, one file is changed");
        foreach (var (hashAlgo, status) in new[] { (Uapki.HashAlgo.Gost34311, "VALID"), (Uapki.HashAlgo.Sha256, "INDETERMINATE") })
        {
            var byHash = new Uapki.XadesData() { Bytes = xades.GetDigest(data, Uapki.HashAlgo.Gost34311), Uri = "document.txt", IsDigest = true, DigestAlgo = hashAlgo };
            info = xades.VerifyXades(signed.Bytes, new[] { byHash, files[1] }, structure).SignatureInfos![0];
            Check(info.References![0].Status == status && info.References[1].Status == "VALID", $"XAdES: a detached signature, the hash of a file by {hashAlgo}");
        }
        var more = new[] { files[0], files[1], new Uapki.XadesData() { Bytes = data, Uri = "other.txt" } };
        var etsiReport = xades.VerifyXadesEtsi(signed.Bytes, more).SignatureValidationReports[0];
        Check(etsiReport.References is { Count: 2 } && etsiReport.References.All(r => r.Status == "VALID") && etsiReport.Warnings is { Count: > 0 },
            "XAdES, FULL-ETSI: the references, a warning about the data the signature does not name");
        Check(xades.VerifyXadesEtsi(signed.Bytes, null, new Uapki.ValidationPolicy()).SignatureValidationReports[0].SignatureValidationStatus.SubIndications?.Contains("SIGNED_DATA_NOT_FOUND") == true,
            "XAdES, FULL-ETSI: the data are not given");

        var step1 = xades.BuildXadesStep1(info.SignerCertId, files, detached);
        Check(xades.GetDigest(step1.SignedInfo, Uapki.HashAlgo.Gost34311).SequenceEqual(step1.DigestBytes), "XAdES in two passes: the hash of what is signed");
        byte[] value = xades.Sign(new List<byte[]>() { step1.SignedInfo }, Uapki.SignAlgo.Dstu4145_Gost34311, Uapki.SignatureFormat.RAW, true)[0];
        signed = xades.BuildXadesStep2(step1, value, files, detached);
        Check(xades.VerifyXades(signed.Bytes, files, structure).SignatureInfos![0].Status == "TOTAL-VALID", "XAdES in two passes");

        ExpectCode(() => xades.AugmentXades(signed.Bytes, files, Uapki.SignatureFormat.XAdES_B_T), 0x1018, "XAdES: a time-stamp is not added offline");
        Expect<ArgumentException>(() => xades.Sign(new List<byte[]>() { xml }, Uapki.SignAlgo.Dstu4145_Gost34311, Uapki.SignatureFormat.XAdES_B_B, false), "XAdES: Sign is for CAdES");
    }

    // Trusted lists: the test lists of data/pki/trust-lists name the certificates of the test CA as trust services
    using (var lists = new Uapki())
    {
        string listDir = Path.Combine(pkiDir, "trust-lists");
        byte[] signer = File.ReadAllBytes(CertFile("trust-list-signer"));
        byte[] list = File.ReadAllBytes(Path.Combine(listDir, "trust-list.xml"));
        byte[] ca = File.ReadAllBytes(CertFile("ca-dstu"));
        string storeDir = Dir("trust-lists");
        foreach (var file in Directory.GetFiles(storeDir)) File.Delete(file);
        var config = new Uapki.Config()
        {
            Offline = true,
            TrustListCache = new Uapki.TrustListCacheParams() { Path = storeDir, TrustListSignerCerts = new List<string>() { Convert.ToBase64String(signer) } }
        };
        lists.Init(config);
        Check(lists.UapkiInfo is { TrustListsCount: 0, RefusedTrustListsCount: 0 }, "trusted lists: INIT with the directory of lists");

        Check(!lists.GetCertInfo(ca).Trusted, "trusted lists: the CA is not trusted before the list");
        var info = lists.AddTrustList(list);
        Check(info.SequenceNumber == 2 && info.CountServices == 4 && info.CountTrustedCerts == 4 && info.Stored && info.Territory == "UA"
            && info.Warnings is null, "trusted lists: the list is accepted and stored");
        var caInfo = lists.GetCertInfo(ca);
        Check(caInfo.Trusted && caInfo.TrustServices is { Count: 1 } && caInfo.TrustServices[0].Type == "National-CA/QC"
            && caInfo.TrustServices[0].ForESignatures && caInfo.TrustServices[0].Statuses is { Count: 1 }
            && caInfo.TrustServices[0].Statuses![0].Status == "granted", "trusted lists: the CA of the list is trusted, with its service");
        var signerInfo = lists.GetCertInfo(signer);
        Check(signerInfo.TrustListSigner && !signerInfo.Trusted, "trusted lists: the signer of lists has its own status");
        Check(lists.AddTrustListText(System.Text.Encoding.UTF8.GetString(list)).SequenceNumber == 2, "trusted lists: the list as text");
        var accepted = lists.ListTrustLists();
        Check(accepted.Count == 1 && accepted[0].SequenceNumber == 2 && accepted[0].ListId == info.ListId && accepted[0].SignerCertId == info.SignerCertId,
            "trusted lists: the list of the accepted lists");
        ExpectCode(() => lists.AddTrustList(File.ReadAllBytes(Path.Combine(listDir, "trust-list-old.xml"))), 0x107B, "trusted lists: an older list is refused");
        ExpectCode(() => lists.AddTrustListText(System.Text.Encoding.UTF8.GetString(list).Replace("/Svcstatus/granted", "/Svcstatus/grantee")), 0x1079,
            "trusted lists: a changed list is refused");
        Check(lists.AddTrustList(File.ReadAllBytes(Path.Combine(listDir, "trust-list-withdrawn.xml"))).CountTrustedCerts == 3
            && !lists.GetCertInfo(ca).Trusted, "trusted lists: a withdrawn service is not trusted");
        using (var next = new Uapki())
        {
            next.Init(config);
            Check(next.UapkiInfo is { TrustListsCount: 1, RefusedTrustListsCount: 0 }, "trusted lists: the next INIT applies the stored list");
            string listId = next.ListTrustLists()[0].ListId;
            next.RemoveTrustList(listId);
            Check(next.ListTrustLists().Count == 0 && Directory.GetFiles(storeDir, "*.xml").Length == 0, "trusted lists: RemoveTrustList");
            ExpectCode(() => next.RemoveTrustList(listId), 0x107D, "trusted lists: the removed list is not there");
        }
        using (var noSigner = new Uapki())
        {
            noSigner.Init(new Uapki.Config() { Offline = true });
            ExpectCode(() => noSigner.AddTrustList(list), 0x107A, "trusted lists: a list of a signer that is not given is refused");
        }
    }

    // Trusted lists by addresses: offline no address is asked
    using (var addresses = new Uapki())
    {
        var urls = new List<string>() { "http://127.0.0.1:1/trust-list.xml", "https://127.0.0.1:1/other.xml" };
        var signers = new List<string>() { Convert.ToBase64String(File.ReadAllBytes(CertFile("trust-list-signer"))) };
        addresses.Init(new Uapki.Config() { Offline = true, TrustListCache = new Uapki.TrustListCacheParams() { TrustListSignerCerts = signers, TrustListUrls = urls } });
        bool NotAsked(List<Uapki.TrustListUpdateInfo>? updates) => updates is not null && updates.Select(u => u.Url).SequenceEqual(urls)
            && updates.All(u => u.CheckTime is null && u.State is null && u.Error is null && u.ListId is null);
        Check(NotAsked(addresses.UapkiInfo!.Init.TrustListCache?.Updates), "trusted lists by addresses: INIT names the addresses");
        Check(NotAsked(addresses.ListTrustListUpdates()) && addresses.ListTrustLists().Count == 0, "trusted lists by addresses: LIST_TRUST_LISTS names the addresses");

        using var noSigner = new Uapki();
        ExpectCode(() => noSigner.Init(new Uapki.Config() { Offline = true, TrustListCache = new Uapki.TrustListCacheParams() { TrustListUrls = urls } }), 0x1005,
            "trusted lists by addresses: the addresses need the certificates that sign lists");
        noSigner.Init(new Uapki.Config() { Offline = true });
        Check(noSigner.UapkiInfo!.Init.TrustListCache is null && noSigner.ListTrustListUpdates().Count == 0, "trusted lists by addresses: no addresses");
    }

    // The freshness of the status data of SIGN and of the second pass of BUILD_CMS_2PASS and BUILD_XADES_2PASS
    using (var fresh = new Uapki())
    {
        fresh.Init(Config(CertDir("freshness")));
        fresh.OpenKeyStorage(keyFile, P12_PASSWORD, Uapki.KeyStorageOpenMode.RO);
        fresh.SelectKey(fresh.OpenedKeyStorage!.Storage.Keys![0]);
        var (algo, hash, certId) = (Uapki.SignAlgo.Dstu4145_Kupyna256, Uapki.HashAlgo.Kupyna256, CertId("dstu4145-m257"));
        var step1 = fresh.BuildCmsStep1(new Uapki.CmsStep1Params() { DigestAlgo = hash, MessageDigest = fresh.GetDigest(data, hash), CertId = certId, IncludeSigningCert = true });
        byte[] value = fresh.Sign(new[] { new Uapki.SignSource() { Bytes = step1.DigestBytes!, IsDigest = true } },
            new Uapki.SignParams() { SignAlgo = algo, SignatureFormat = Uapki.SignatureFormat.RAW }).Signatures[0].Bytes;
        var document = new[] { new Uapki.XadesData() { Bytes = System.Text.Encoding.UTF8.GetBytes("<doc/>") } };
        var xadesStep1 = fresh.BuildXadesStep1(certId, document, new Uapki.XadesSignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Gost34311 });
        byte[] xadesValue = fresh.Sign(new List<byte[]>() { xadesStep1.SignedInfo }, Uapki.SignAlgo.Dstu4145_Gost34311, Uapki.SignatureFormat.RAW, true)[0];
        var signings = new (string Name, Func<uint?, bool, bool> Sign)[]
        {
            ("SIGN", (freshness, ignoreCertStatus) => fresh.Sign(new[] { new Uapki.SignSource() { Bytes = data } },
                new Uapki.SignParams() { SignAlgo = algo, RevocationFreshness = freshness, IgnoreCertStatus = ignoreCertStatus }).Signatures.Count == 1),
            ("BUILD_CMS_2PASS", (freshness, ignoreCertStatus) => fresh.BuildCmsStep2(new Uapki.CmsStep2Params() { SignedAttributes = step1.Bytes, SignAlgo = algo,
                Signature = value, DigestAlgo = hash, CertId = certId, RevocationFreshness = freshness, IgnoreCertStatus = ignoreCertStatus }).Bytes.Length > 0),
            ("SIGN, XAdES", (freshness, ignoreCertStatus) => fresh.SignXades(System.Text.Encoding.UTF8.GetBytes("<doc/>"),
                new Uapki.XadesSignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Gost34311, RevocationFreshness = freshness, IgnoreCertStatus = ignoreCertStatus }).Bytes.Length > 0),
            ("BUILD_XADES_2PASS", (freshness, ignoreCertStatus) => fresh.BuildXadesStep2(xadesStep1, xadesValue, document,
                new Uapki.XadesSignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Gost34311, RevocationFreshness = freshness, IgnoreCertStatus = ignoreCertStatus }).Bytes.Length > 0),
        };
        foreach (var (name, sign) in signings)
        {
            Check(sign(null, false), name + ": a signature without the freshness");
            ExpectCode(() => sign(86401, false), 0x1005, name + ": the freshness is 0-86400");
            ExpectCode(() => sign(0, true), 0x1005, name + ": the freshness is not taken with IgnoreCertStatus");
        }
    }

    Methods.Run(testData, work, CertDir, KeyFile, CertFile, CertId, Check);

    Uapki.Global.Dispose();
    Check(Uapki.Global.GetVersion().Length > 0, "Global: Dispose does nothing");
    Uapki.Global.Deinit();
}
catch (Exception e)
{
    Console.WriteLine("[FAIL] unexpected exception: " + e);
    failed++;
}
finally
{
    try { Directory.Delete(work, true); } catch { /* best effort */ }
}

Console.WriteLine(failed == 0 ? "ALL PASSED" : failed + " FAILED");
return failed;


//  A field of a response that the wrapper has no property for is an error: the wrapper must not lose anything
void StrictJson()
{
    const System.Reflection.BindingFlags STATIC = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static;
    var context = typeof(Uapki).GetField("jsonCtx", STATIC)!;
    var options = new System.Text.Json.JsonSerializerOptions((System.Text.Json.JsonSerializerOptions)typeof(Uapki).GetField("jsonOpts", STATIC)!.GetValue(null)!)
    {
        TypeInfoResolver = null,
        UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
    };
    context.SetValue(null, Activator.CreateInstance(context.FieldType, options));
}

void Check(bool ok, string what)
{
    Console.WriteLine((ok ? "[PASS] " : "[FAIL] ") + what);
    if (!ok) failed++;
}

void Expect<TException>(Action action, string what) where TException : Exception
{
    try
    {
        action();
        Check(false, what + " (no exception)");
    }
    catch (TException e)
    {
        Check(true, what + " (" + e.GetType().Name + ")");
    }
}

void ExpectCode(Action action, int errorCode, string what)
{
    try
    {
        action();
        Check(false, what + " (no exception)");
    }
    catch (UapkiException e)
    {
        Check(e.ErrorCode == errorCode, what + " (0x" + e.ErrorCode.ToString("X4") + ")");
    }
}

string RequiredEnv(string name)
{
    return Environment.GetEnvironmentVariable(name) ?? throw new InvalidOperationException("Environment variable " + name + " is not set");
}

string Dir(string name)
{
    string path = Path.Combine(work, name) + Path.DirectorySeparatorChar;
    Directory.CreateDirectory(path);
    return path;
}

//  The caches rename files, so every instance gets its own copy
string Copy(string folder, string name)
{
    string path = Dir(name);
    foreach (var file in Directory.GetFiles(Path.Combine(pkiDir, folder)))
        File.Copy(file, Path.Combine(path, Path.GetFileName(file)), true);
    return path;
}

string CertDir(string name) => Copy("certs", name);
string KeyFile(string name) => Path.Combine(pkiDir, pki[name].GetProperty("key").GetString()!);
string CertFile(string name) => Path.Combine(pkiDir, pki[name].GetProperty("cert").GetString()!);
string CertId(string name) => pki[name].GetProperty("certId").GetString()!;

string Config(string certDir, bool withProviders = true, bool trustedRoot = false)
{
    static string Json(string s) => s.Replace("\\", "\\\\");
    return "{" + (withProviders ? "\"cmProviders\":{\"allowedProviders\":[{\"lib\":\"cm-pkcs12\"}]}," : "")
        + "\"certCache\":{\"path\":\"" + Json(certDir) + "\",\"trustedCerts\":[" + (trustedRoot ? "\"" + Convert.ToBase64String(File.ReadAllBytes(CertFile("root"))) + "\"" : "") + "]},\"crlCache\":{\"path\":\"" + Json(crlDir) + "\"},\"offline\":true}";
}
