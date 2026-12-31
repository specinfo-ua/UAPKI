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

using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using UapkiNet;

//  The methods of the library and their parameters that the scenarios of Program.cs do not use
static class Methods
{
    private const string PASSWORD = "testpassword";
    private const string OID_DATA = "1.2.840.113549.1.7.1";
    //  Values of the attributes complete-certificate-references and complete-revocation-references (EN 319 122-1, A.1.1, A.1.2):
    //  the certificate 05 of "Test CA" with the hash DD..DD; its CRL 1234 with the hash AA..AA and the OCSP response of the key BB..BB with the hash CC..CC
    private const string CERTIFICATE_REFS = "MFAwTjAvMAsGCWCGSAFlAwQCAQQg3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d0wGzAWpBQwEjEQMA4GA1UEAwwHVGVzdCBDQQIBBQ==";
    private const string REVOCATION_REFS = "MIHJMIHGoGAwXjBcMFowLzALBglghkgBZQMEAgEEIKqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqMCcwEjEQMA4GA1UEAwwHVGVzdCBDQRcNMjMwNjAxMTAyMDMwWgICEjShYjBgMF4wXDApohYEFLu7u7u7u7u7u7u7u7u7u7u7u7u7GA8yMDIzMDYwMTEwMjAzMFowLzALBglghkgBZQMEAgEEIMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM";

    public static void Run(string testData, string work, Func<string, string> certDir, Func<string, string> keyFile, Func<string, string> certFile, Func<string, string> certIdOf, Action<bool, string> check)
    {
        byte[] data = Encoding.ASCII.GetBytes("The quick brown fox jumps over the lazy dog");
        byte[] p12 = File.ReadAllBytes(keyFile("dstu4145-m257"));
        byte[] crl = File.ReadAllBytes(Path.Combine(testData, "pki", "crls", "ca-dstu.crl"));
        byte[] attached = File.ReadAllBytes(Path.Combine(testData, "pki", "signatures", "dstu4145-m257-cades-b-lta.p7s"));
        string foxFile = Path.Combine(testData, "test-fox.txt");
        string crlDir = Path.Combine(work, "methods-crls") + Path.DirectorySeparatorChar;
        Directory.CreateDirectory(crlDir);

        void Fails(Action action, int errorCode, string errorName, string what, Func<Uapki.ErrorDetails?, bool>? details = null)
        {
            try
            {
                action();
                check(false, what + " (no exception)");
            }
            catch (UapkiException e)
            {
                check(e.ErrorCode == errorCode && e.ErrorName == errorName && e.Message == $"{errorName} (0x{errorCode:X4})"
                    && (details is null || details(e.Details)), what + ": " + e.Message);
            }
        }

        //  SEARCH_CERTS: two servers, one has the certificate
        void SearchCerts(byte[] cert, string keyId, byte[] bundle)
        {
            static byte[] Der(byte tag, byte[] value) => new byte[] { tag, 0x82, (byte)(value.Length >> 8), (byte)value.Length }.Concat(value).ToArray();

            var free = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            free.Start();
            string address = "http://127.0.0.1:" + ((System.Net.IPEndPoint)free.LocalEndpoint).Port + "/", dead = "http://127.0.0.1:1/";
            free.Stop();
            using var server = new System.Net.HttpListener();
            server.Prefixes.Add(address);
            server.Start();
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    var context = await server.GetContextAsync();
                    byte status = (byte)(context.Request.Url!.AbsolutePath == "/found" ? 1 : 9);
                    byte[] data = new byte[] { 13, 0, 0, 0, status, 0, 0, 0 }.Concat(bundle).ToArray();
                    context.Response.OutputStream.Write(Der(0x30, Convert.FromHexString("06092A864886F70D010701").Concat(Der(0xA0, Der(4, data))).ToArray()));
                    context.Response.Close();
                }
            });

            using var u = new Uapki();
            u.Init(new Uapki.Config());
            var found = u.SearchCerts(new() { address + "other", dead, address + "found" }, new() { keyId }, false);
            check(found.Url == address + "found" && found.NotAnswered is null && found.Added is { Count: 1 } && found.Added[0].IsUnique && u.GetCert(found.Added[0].CertId)!.SequenceEqual(cert), "SEARCH_CERTS: found and added to the cache");
            found = u.SearchCerts(new() { address + "other", dead }, new() { keyId }, false);
            check(found is { Url: null, Added.Count: 0, NotAnswered.Count: 1 } && found.NotAnswered[0] == dead, "SEARCH_CERTS: not found");
            Fails(() => u.SearchCerts(new() { dead }, new() { keyId }), 0x1002, "CONNECTION_ERROR", "SEARCH_CERTS: no server answers");
            server.Stop();
        }

        using var u = new Uapki();
        Fails(() => u.GetCerts(), 0x1009, "NOT_INITIALIZED", "before INIT");
        u.Init(new Uapki.Config()
        {
            CmProviders = new Uapki.CmProvidersParams() { AllowedProviders = new() { new Uapki.CmProviderParams() { Lib = "cm-pkcs12" } } },
            CertCache = new Uapki.CertCacheParams() { Path = certDir("methods") },
            CrlCache = new Uapki.CrlCacheParams() { Path = crlDir },
            Offline = true
        });

        //  VERSION, SELF_TEST, PROVIDERS, STORAGES, RANDOM_BYTES, DIGEST
        var version = u.GetVersionInfo();
        check(version.Name.Length > 0 && version.Version == u.GetVersion() && version.UapkicVersion.Length > 0 && version.UapkifVersion.Length > 0, "VERSION: the library and its parts");
        var selfTest = u.SelfTest();
        check(selfTest.Passed && selfTest.Algorithms.Count > 10 && selfTest.Algorithms.All(a => a.State == "PASSED"), "SELF_TEST: every algorithm");
        check(u.SelfTest(false).Algorithms.Count == selfTest.Algorithms.Count, "SELF_TEST: only the state");
        check(u.UapkiInfo!.Providers is { Count: 1 } && u.UapkiInfo.Providers[0].Id == "PKCS12" && u.UapkiInfo.Providers[0].ApiVersion.Length > 0, "PROVIDERS");
        check(u.GetKeyStorages() is not null, "STORAGES");
        check(u.GetRandomBytes(32).Length == 32, "RANDOM_BYTES");
        byte[] sha256 = SHA256.HashData(data);
        check(u.GetDigest(data, Uapki.HashAlgo.Sha256).SequenceEqual(sha256) && u.GetFileDigest(foxFile, Uapki.HashAlgo.Sha256).SequenceEqual(SHA256.HashData(File.ReadAllBytes(foxFile))), "DIGEST: bytes and a file");
        var memory = GCHandle.Alloc(data, GCHandleType.Pinned);
        var inMemory = new Uapki.SignSource() { Ptr = memory.AddrOfPinnedObject(), Size = (ulong)data.Length };
        var digest = u.Digest(inMemory, null, Uapki.SignAlgo.Ecdsa_Sha256);
        check(digest.Bytes.SequenceEqual(sha256) && digest.HashAlgoOid == Uapki.HashAlgo.Sha256.Oid() && !digest.MessageRepresentative, "DIGEST: memory, the hash of a signature algorithm");

        //  ASN1_DECODE, ASN1_ENCODE
        var items = new List<Uapki.Asn1Item>()
        {
            new() { Tag = "BOOLEAN", Boolean = true }, new() { Tag = "INTEGER", Integer = 5 }, new() { Tag = "INTEGER", Value = new byte[] { 1, 2, 3, 4, 5 } },
            new() { Tag = "OCTET_STRING", Value = data }, new() { Tag = "NULL" }, new() { Tag = "OID", Text = OID_DATA },
            new() { Tag = "UTF8_STRING", Text = "Її \"тест\"" }, new() { Tag = "UTC_TIME", Text = "2026-12-29 10:20:30" }
        };
        var encoded = u.Asn1Encode(items);
        check(encoded.All(it => it is not null) && encoded[1]!.SequenceEqual(new byte[] { 2, 1, 5 }), "ASN1_ENCODE");
        var decoded = u.Asn1Decode(encoded!);
        check(decoded.Select(it => it.Tag).SequenceEqual(items.Select(it => it.Tag)) && decoded[0].Boolean == true && decoded[1].Integer == 5 && decoded[2].Value!.SequenceEqual(items[2].Value!)
            && decoded[3].Value!.SequenceEqual(data) && decoded[5].Text == OID_DATA && decoded[6].Text == items[6].Text && decoded[7].Text == items[7].Text, "ASN1_DECODE");
        check(u.Asn1Decode(new byte[] { 0x0A, 1, 7 }) is { Tag: "ENUMERATED", Integer: 7 }, "ASN1_DECODE: ENUMERATED");
        check(u.Asn1Decode(new byte[] { 2, 5, 1 }).Error, "ASN1_DECODE: an item that is not DER");
        Fails(() => u.Asn1Encode(new Uapki.Asn1Item() { Tag = "OID", Text = "text" }), 0x0064, "ASN1_ERROR", "ASN1_ENCODE: a value that is not an OID");

        //  OPEN, KEYS, SELECT_KEY, KEY_STATE, CREATE_KEY, EXPORT_KEY, IMPORT_KEY, DELETE_KEY, CHANGE_PASSWORD, INIT_KEY_USAGE
        Fails(() => u.GetCsr(), 0x1019, "STORAGE_NOT_OPEN", "GET_CSR without a storage");
        Fails(() => u.OpenKeyStorageInMemory(p12, "wrong"), 0x040B, "INVALID_MAC", "OPEN: a wrong password");
        u.OpenKeyStorageInMemory(p12, PASSWORD);
        check(u.OpenedKeyStorage!.Storage.Keys is { Count: 1 }, "OPEN: a storage in memory");
        u.UpdateKeysInOpenedStorage(true, true);
        check(u.OpenedKeyStorage.Storage.Keys!.All(k => k.PublicKey is { Length: > 0 }), "KEYS: with the public keys");
        Fails(() => u.GenerateKey("k", "", Uapki.KeyAlgo.Ecdsa.Oid(), Uapki.KeyParameter.P256.Oid(), false), 0x0412, "READONLY_SESSION", "CREATE_KEY in a storage opened for reading");
        var signKey = u.OpenedKeyStorage.Storage.Keys![0];
        u.SelectKey(signKey);
        string signCertId = u.SelectedKey!.Cert!.Id;
        check(signCertId == certIdOf("dstu4145-m257") && u.GetCertsShortInfoList(keyIds: new() { signKey.Id }) is { Count: 1 } ofKey && ofKey[0].KeyUsage.DigitalSignature, "SELECT_KEY: the certificate of the key");
        check(u.GetKeyState().Ready, "KEY_STATE");
        u.CloseKeyStorage();

        string storage = Path.Combine(work, "methods.p12");
        var pfx = new Uapki.PfxConfig() { Iterations = 2000 };
        u.OpenKeyStorage(new Uapki.KeyStorage(storage, "PKCS12"), PASSWORD, Uapki.KeyStorageOpenMode.CREATE, null, new Uapki.OpenKeyStorageExtParams() { CreatePfx = pfx });
        string ecId = u.GenerateKey("ec", "", Uapki.KeyAlgo.Ecdsa.Oid(), Uapki.KeyParameter.P256.Oid(), false);
        string dstuId = u.GenerateKey("dstu", "", Uapki.KeyAlgo.Dstu4145.Oid(), Uapki.KeyParameter.M257_PB.Oid(), false);
        u.SelectKey(ecId);
        byte[] plainKey = u.ExportKey();
        var exported = u.ExportKey(PASSWORD, iterations: 3000);
        check(plainKey.Length > 0 && exported.Iterations == 3000 && exported.Cipher.Length > 0 && exported.Kdf.Length > 0, "EXPORT_KEY: open and with a password");
        u.UpdateKeysInOpenedStorage();
        u.DeleteKey(u.OpenedKeyStorage.Storage.Keys!.First(k => k.Id == ecId));
        u.UpdateKeysInOpenedStorage();
        check(u.OpenedKeyStorage.Storage.Keys!.All(k => k.Id != ecId), "DELETE_KEY");
        check(u.ImportKey(exported.Bytes, "ec", false, PASSWORD) == ecId, "IMPORT_KEY: with a password");
        u.ChangePassword("other password");
        u.CloseKeyStorage();
        u.OpenKeyStorage(storage, "other password", Uapki.KeyStorageOpenMode.RW);
        check(u.OpenedKeyStorage!.Storage.Keys is { Count: 2 }, "CHANGE_PASSWORD");
        u.SelectKey(ecId);
        Fails(() => u.InitKeyUsage(), 0x1016, "NOT_SUPPORTED", "INIT_KEY_USAGE: not for a key in a file");

        //  GET_CSR, BUILD_CSR_2PASS, VERIFY_CSR
        byte[] subject = { 0x30, 0x0F, 0x31, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, (byte)'T', (byte)'e', (byte)'s', (byte)'t' };
        byte[] keyUsage = { 0x30, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80 };
        var request = u.VerifyCsr(u.GetCsr(new Uapki.CsrParams() { SignAlgo = Uapki.SignAlgo.Ecdsa_Sha384, Subject = subject, Extensions = keyUsage }));
        check(request.StatusSignature == "VALID" && request.Subject?.CN == "Test" && request.SignatureInfo!.SignAlgo == Uapki.SignAlgo.Ecdsa_Sha384 && request.ExtensionRequest!.Extensions!.Any(x => x.ExtnId == "2.5.29.15"),
            "GET_CSR with a subject and extensions, VERIFY_CSR");
        byte[] spki = request.SubjectPublicKeyInfo!.Bytes;
        var csrInfo = u.BuildCsrStep1(new Uapki.CsrStep1Params()
        {
            Subject = subject,
            SubjectPublicKeyInfo = spki,
            DigestAlgo = Uapki.HashAlgo.Sha256,
            ExtendedKeyUsage = new[] { "1.3.6.1.5.5.7.3.2" },
            Extensions = new() { new Uapki.Extension() { ExtnId = "2.5.29.15", Critical = true, ExtnValue = new byte[] { 3, 2, 7, 0x80 } } }
        });
        byte[] raw = u.Sign(new[] { new Uapki.SignSource() { Bytes = csrInfo.DigestBytes, IsDigest = true } }, new Uapki.SignParams() { SignAlgo = Uapki.SignAlgo.Ecdsa_Sha256, SignatureFormat = Uapki.SignatureFormat.RAW }).Signatures[0].Bytes;
        request = u.VerifyCsr(u.BuildCsrStep2(csrInfo.Bytes, Uapki.SignAlgo.Ecdsa_Sha256, raw));
        check(request.StatusSignature == "VALID" && request.ExtensionRequest?.ExtendedKeyUsage is { Length: 1 } && request.ExtensionRequest.Extensions!.Any(x => x.ExtnId == "2.5.29.15" && x.Critical == true),
            "BUILD_CSR_2PASS with a whole public key and extensions");

        //  SIGN and VERIFY: RAW
        var ecKey = new Uapki.SignerPublicKey() { Spki = spki };
        raw = u.Sign(new[] { inMemory }, new Uapki.SignParams() { SignAlgo = Uapki.SignAlgo.Ecdsa_Sha256, SignatureFormat = Uapki.SignatureFormat.RAW }).Signatures[0].Bytes;
        check(u.VerifyRaw(inMemory, raw, Uapki.SignAlgo.Ecdsa_Sha256, ecKey) == "VALID"
            && u.VerifyRaw(new Uapki.SignSource() { Bytes = sha256, IsDigest = true }, raw, Uapki.SignAlgo.Ecdsa_Sha256, ecKey) == "VALID"
            && u.VerifyRaw(new Uapki.SignSource() { File = foxFile }, raw, Uapki.SignAlgo.Ecdsa_Sha384, ecKey) != "VALID", "SIGN, VERIFY: RAW of memory, of a hash, of other data");
        u.CloseKeyStorage();

        //  SIGN: attributes, the content type, the results
        u.OpenKeyStorageInMemory(p12, PASSWORD);
        u.SelectKey(signKey.Id);
        byte[] attribute = u.Asn1Encode(new Uapki.Asn1Item() { Tag = "UTF8_STRING", Text = "value" });
        var signed = u.Sign(new[]
        {
            new Uapki.SignSource() { Bytes = data, ContentType = "1.2.3.4", SignedAttributes = new() { new Uapki.AttributeInfo() { Type = "1.2.3.5", Bytes = attribute } }, UnsignedAttributes = new() { new Uapki.AttributeInfo() { Type = "1.2.3.6", Bytes = attribute } } },
            new Uapki.SignSource() { Bytes = sha256 }
        }, new Uapki.SignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Kupyna256, DetachedData = false, IgnoreCertStatus = true });
        check(signed.Signatures.Count == 2 && signed.DigestAlgoOid == Uapki.HashAlgo.Kupyna256.Oid() && signed.SignerCertId == signCertId && signed.Signatures[0].ContentType == "1.2.3.4"
            && signed.Signatures[0].MessageDigest!.SequenceEqual(u.GetDigest(data, Uapki.HashAlgo.Kupyna256)) && signed.Signatures[0].SigningTime is not null, "SIGN: two contents and what the result tells of them");
        var structure = new Uapki.ValidationOptions() { ValidationType = "STRUCT" };
        var verified = u.Verify(signed.Signatures[0].Bytes, null, structure);
        var signature = verified.SignatureInfos![0];
        check(verified.Content!.Type == "1.2.3.4" && verified.Content.Bytes.SequenceEqual(data) && signature.SignedAttributes!.Any(a => a.Type == "1.2.3.5") && signature.UnsignedAttributes!.Any(a => a.Type == "1.2.3.6"),
            "SIGN, VERIFY: the content type and additional attributes");
        signature = u.Verify(u.Sign(new[]
        {
            new Uapki.SignSource() { Bytes = data, UnsignedAttributes = new()
            {
                new Uapki.AttributeInfo() { Type = "1.2.840.113549.1.9.16.2.21", Bytes = Convert.FromBase64String(CERTIFICATE_REFS) },
                new Uapki.AttributeInfo() { Type = "1.2.840.113549.1.9.16.2.22", Bytes = Convert.FromBase64String(REVOCATION_REFS) }
            } }
        }, new Uapki.SignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Kupyna256, DetachedData = false, IgnoreCertStatus = true }).Signatures[0].Bytes, null, new Uapki.ValidationOptions() { ValidationType = "CHAIN" }).SignatureInfos![0];
        var certRef = signature.CertificateRefs![0];
        var crlRef = signature.RevocationRefs![0].CrlIds![0];
        var ocspRef = signature.RevocationRefs[0].OcspIds![0];
        check(certRef.SerialNumber == "05" && certRef.Issuer!.CN == "Test CA" && certRef.CertHash!.HashValue![0] == 0xDD && crlRef.CrlHash!.HashValue![0] == 0xAA && crlRef.CrlIdentifier!.CrlIssuer!.CN == "Test CA"
            && crlRef.CrlIdentifier.CrlIssuedTime == new DateTime(2023, 6, 1, 10, 20, 30, DateTimeKind.Utc) && crlRef.CrlIdentifier.CrlNumber == 0x1234 && ocspRef.OcspIdentifier!.ResponderId.IdByKeyId == new string('B', 40)
            && ocspRef.OcspHash!.HashValue![0] == 0xCC, "VERIFY: the references to the certificates and the revocation data");
        check(u.Verify(signed.Signatures[0].Bytes, null, structure, returnContent: false).Content?.Bytes is null or { Length: 0 }, "VERIFY: the content is not returned");
        Fails(() => u.Sign(new[] { new Uapki.SignSource() { Bytes = data } }, new Uapki.SignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Kupyna256, SignatureFormat = Uapki.SignatureFormat.CAdES_T }), 0x1018, "OFFLINE_MODE", "SIGN: a time-stamp offline");

        //  A detached signature by a hash; MODIFY_CMS
        byte[] kupyna = u.GetDigest(data, Uapki.HashAlgo.Kupyna256);
        byte[] detached = u.Sign(new[] { new Uapki.SignSource() { Bytes = kupyna, IsDigest = true } }, new Uapki.SignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Kupyna256, IgnoreCertStatus = true }).Signatures[0].Bytes;
        check(u.Verify(detached, kupyna, structure, isDigest: true).SignatureInfos![0].StatusMessageDigest == "VALID" && u.Verify(detached, data, structure).SignatureInfos![0].StatusMessageDigest == "VALID", "SIGN, VERIFY by a hash");
        check(u.Verify(detached, kupyna, structure, isDigest: true, digestAlgo: Uapki.HashAlgo.Kupyna256).SignatureInfos![0].StatusMessageDigest == "VALID"
            && u.Verify(detached, u.GetDigest(data, Uapki.HashAlgo.Sha256), structure, isDigest: true, digestAlgo: Uapki.HashAlgo.Sha256).SignatureInfos![0].StatusMessageDigest == "INDETERMINATE",
            "VERIFY by a hash of a named algorithm");
        var modified = u.ModifyCms(detached, null, new List<byte[]>() { u.GetCert(signCertId)! }, true, true, true, true);
        check(modified.Bytes is { Length: > 0 } && modified.SignatureInfos.Count == 1 && modified.Certificates.Count > 0, "MODIFY_CMS");
        Fails(() => u.AugmentCms(detached, data, Uapki.SignatureFormat.CAdES_T), 0x1018, "OFFLINE_MODE", "AUGMENT_CMS offline");

        //  BUILD_CMS_2PASS
        var signingTime = new DateTime(2023, 6, 1, 10, 20, 30, DateTimeKind.Utc);
        var step1 = u.BuildCmsStep1(new Uapki.CmsStep1Params()
        {
            DigestAlgo = Uapki.HashAlgo.Kupyna256, MessageDigest = kupyna, SigningTime = signingTime, CertId = signCertId, IncludeSigningCert = true,
            SignedAttributes = new() { new Uapki.AttributeInfo() { Type = "1.2.3.5", Bytes = attribute } }
        });
        raw = u.Sign(new[] { new Uapki.SignSource() { Bytes = step1.DigestBytes, IsDigest = true } }, new Uapki.SignParams() { SignAlgo = Uapki.SignAlgo.Dstu4145_Kupyna256, SignatureFormat = Uapki.SignatureFormat.RAW }).Signatures[0].Bytes;
        byte[] twoPass = u.BuildCmsStep2(new Uapki.CmsStep2Params()
        {
            SignedAttributes = step1.Bytes, SignatureFormat = Uapki.SignatureFormat.CAdES_BES, SignAlgo = Uapki.SignAlgo.Dstu4145_Kupyna256, Signature = raw, DigestAlgo = Uapki.HashAlgo.Kupyna256,
            CertId = signCertId, Content = data, IncludeCert = true, IgnoreCertStatus = true, UnsignedAttributes = new() { new Uapki.AttributeInfo() { Type = "1.2.3.6", Bytes = attribute } }
        }).Bytes;
        signature = u.Verify(twoPass, null, structure).SignatureInfos![0];
        check(step1.ContentType == OID_DATA && step1.SigningTime == signature.SigningTime && signature.ValidSignatures && signature.ValidDigests && signature.SignedAttributes!.Any(a => a.Type == "1.2.3.5")
            && signature.UnsignedAttributes!.Any(a => a.Type == "1.2.3.6"), "BUILD_CMS_2PASS: a given signing time and additional attributes");

        //  ENCRYPT, DECRYPT: the parameters, a file as the output
        string kepCertId = certIdOf("dstu4145-encryption");
        string encryptedFile = Path.Combine(work, "methods.p7e"), decryptedFile = Path.Combine(work, "methods.txt");
        var encrypted = u.Encrypt(new Uapki.EncryptParams()
        {
            Content = new Uapki.ContentToEncrypt() { File = foxFile, Type = "1.2.3.4", EncryptionAlgo = "1.2.804.2.1.1.1.1.1.3.3.2" },
            Recipients = new() { new Uapki.EncryptRecipient() { CertId = kepCertId, KdfAlgo = "1.2.804.2.1.1.1.1.3.7" } },
            OriginatorCertIds = new() { signCertId },
            UnprotectedAttrs = new() { new Uapki.AttributeInfo() { Type = "1.2.3.6", Bytes = attribute } },
            Output = new Uapki.DataOutput() { File = encryptedFile }
        });
        check(encrypted.Bytes is null && encrypted.Size == (ulong)new FileInfo(encryptedFile).Length, "ENCRYPT: a file to a file");
        u.CloseKeyStorage();
        u.OpenKeyStorage(keyFile("dstu4145-encryption"), PASSWORD, Uapki.KeyStorageOpenMode.RO);
        u.SelectKeyByCert(kepCertId);
        var decrypted = u.Decrypt(new Uapki.DataSource() { File = encryptedFile }, new Uapki.DecryptOptions() { ReturnEncryptedContent = true, ReturnEncryptionKey = true }, new Uapki.DataOutput() { File = decryptedFile });
        check(File.ReadAllBytes(decryptedFile).SequenceEqual(File.ReadAllBytes(foxFile)) && decrypted.Content.Type == "1.2.3.4" && decrypted.Content.Bytes is null && decrypted.EncryptedContent!.DataEncryptionKey is { Length: 32 }
            && decrypted.UnprotectedAttrs!.Any(a => a.Type == "1.2.3.6") && decrypted.RecipientKeys is { Count: 1 }, "DECRYPT: a file to a file with everything in the result");
        var recipients = u.Decrypt(new Uapki.DataSource() { File = encryptedFile }, new Uapki.DecryptOptions() { NoDecrypt = true });
        check(recipients.Content.Bytes is null && recipients.RecipientKeys is { Count: 1 }, "DECRYPT: only the recipients");
        u.CloseKeyStorage();

        //  ADD_CERT, CERT_INFO, GET_CERT, LIST_CERTS, REMOVE_CERT, GENERATE_CERTBUNDLE
        byte[] caCert = File.ReadAllBytes(certFile("ca-dstu"));
        var ca = u.GetCertInfo(caCert);
        var part = u.ListCerts(new Uapki.ListCertsParams() { ShowCertInfos = true, Offset = 1, PageSize = 2 });
        check(part.Offset == 1 && part.PageSize == 2 && part.CertInfos is { Count: 2 } && part.Count == u.GetCerts().Count, "LIST_CERTS: a part of the list");
        byte[] bundle = u.GenerateCertBundle(new[] { caCert, u.GetCert(signCertId)! }, new[] { crl });
        check(u.ImportCertsOfBundle(bundle, false, false) is { Count: 2 } added && added.All(a => a.ErrorCode == 0 && !a.IsUnique), "GENERATE_CERTBUNDLE, ADD_CERT of a bundle");
        string signCert = u.GetCertInfo(signCertId).SerialNumber;
        byte[] signCertBytes = u.GetCert(signCertId)!;
        u.RemoveCert(signCertBytes);
        Fails(() => u.GetCert(signCertId), 0x1041, "CERT_NOT_FOUND", "REMOVE_CERT by its bytes");
        check(u.ImportCert(signCertBytes)!.IsUnique && u.GetCertInfo(signCertId).SerialNumber == signCert, "ADD_CERT again");
        var mixed = u.ImportCerts(new() { signCertBytes, new byte[] { 0x30, 0 } });
        check(mixed.Count == 2 && mixed[0].ErrorCode == 0 && mixed[1].ErrorCode != 0, "ADD_CERT: what is not a certificate has an error code");
        try { u.ImportCert(new byte[] { 0x30, 0 }); check(false, "ADD_CERT: one that is not a certificate"); }
        catch (UapkiException e) { check(e.ErrorCode == mixed[1].ErrorCode, "ADD_CERT: one that is not a certificate"); }
        u.RemoveTemporaryCerts();
        u.RemoveTemporaryCrls();

        SearchCerts(signCertBytes, u.GetCertInfo(signCertId).SubjectKeyIdentifier!, u.GenerateCertBundle(new[] { signCertBytes }));

        //  VERIFY_CERT, CERT_STATUS_BY_OCSP
        check(u.VerifyCert(signCertId).StatusSignature == "VALID", "VERIFY_CERT: the chain only");
        Fails(() => u.VerifyCert(signCertId, false, true), 0x1053, "CRL_NOT_FOUND", "VERIFY_CERT by CRL: what is expected is in the details", d => d?.ExpectedCrls is { Count: > 0 });
        var ocsp = u.GetCertStatusByOcsp(new Uapki.OcspRequestParams() { SerialNumber = signCert, IssuerCertId = u.GetCertsShortInfoList().First(c => c.SerialNumber == ca.SerialNumber).CertId, NonceLen = 16 });
        check(ocsp.RequestBytes is { Length: > 0 } && ocsp.Bytes is null, "CERT_STATUS_BY_OCSP: only the request");
        check(u.GetCertStatusByOcsp(new Uapki.OcspRequestParams() { SerialNumber = signCert, HashAlgo = Uapki.HashAlgo.Sha256, IssuerNameHash = new string('A', 64), IssuerKeyHash = new string('B', 64) }).RequestBytes is { Length: > 0 },
            "CERT_STATUS_BY_OCSP: the issuer by its hashes");

        //  ADD_CRL, CRL_INFO, LIST_CRLS, REMOVE_CRL
        var addedCrl = u.ImportCrl(crl);
        var crlInfo = u.GetCrlInfo(crl);
        check(addedCrl.IsUnique && crlInfo.CrlNumber > 0 && u.GetCrlInfo(addedCrl.CrlId, false).CrlNumberRaw == crlInfo.CrlNumberRaw, "ADD_CRL, CRL_INFO");
        check(u.ListCrls() is { Count: 1, CrlInfos: null } ids && ids.CrlIds[0] == addedCrl.CrlId && u.GetAllCrls().Count == 1, "LIST_CRLS");
        u.ImportCrl(File.ReadAllBytes(Path.Combine(testData, "pki", "crls", "root.crl")));
        var byCrl = u.VerifyCert(signCertId, false, true);
        check(byCrl.StatusSignature == "VALID" && byCrl.ValidateByCRL is { Status: "GOOD" }, "VERIFY_CERT by CRL: a good certificate");
        byCrl = u.VerifyCert(certIdOf("dstu4145-m257-revoked"), false, true);
        check(byCrl.ValidateByCRL is { Status: "REVOKED", RevocationReason.Length: > 0, RevocationTime.Year: 2026 }, "VERIFY_CERT by CRL: a revoked certificate");
        u.RemoveCrl(addedCrl.CrlId);
        check(u.ListCrls().Count == 1, "REMOVE_CRL: one of two");
        u.RemoveCrl(u.ListCrls().CrlIds[0]);
        check(u.ListCrls().Count == 0, "REMOVE_CRL");

        //  VERIFY: a signature with archive time-stamps
        signature = u.Verify(attached, null, new Uapki.ValidationOptions() { ValidationType = "CHAIN" }).SignatureInfos![0];
        check(signature.ArchiveTS is not null && signature.SignatureTS is not null && signature.CertificateChain is { Count: > 0 }, "VERIFY: the time-stamps and the chain of a long-term signature");

        memory.Free();
        u.Deinit();
    }
}
