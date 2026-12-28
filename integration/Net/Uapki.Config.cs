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

using System.Text.Json.Serialization;
using UapkiNet.JsonConverters;

namespace UapkiNet;

public partial class Uapki
{
    public class PfxConfig
    {
        //  The library takes either all of the values or none; these are its own defaults
        /// <summary>AES-256-CBC</summary>
        public string BagCipher { get; set; } = "2.16.840.1.101.3.4.1.42";
        /// <summary>PBKDF2 with HMAC-SHA-512</summary>
        public string BagKdf { get; set; } = "1.2.840.113549.2.11";
        /// <summary>SHA-512</summary>
        public string MacAlgo { get; set; } = "2.16.840.1.101.3.4.2.3";
        public int Iterations { get; set; } = 10000;
    }

    public class Pkcs11ModuleConfig
    {
        public string Name { get; set; } = string.Empty;
        public bool? EkuDevice { get; set; }
        public bool? Pka { get; set; }
    }

    public class CmProviderConfig
    {
        /// <summary>PKCS12: how new files are encrypted</summary>
        public PfxConfig? CreatePfx { get; set; }
        /// <summary>PKCS11: the modules to load</summary>
        public List<Pkcs11ModuleConfig>? Modules { get; set; }
        /// <summary>PKCS11: add the extension subjectKeyIdentifier to the certificate requests of a token</summary>
        public bool? SubjectKeyId { get; set; }
    }

    public class CmProviderParams
    {
        public string? Lib { get; set; }
        public CmProviderConfig? Config { get; set; }
    }

    public class CmProvidersParams
    {
        public string? Dir { get; set; }
        public List<CmProviderParams>? AllowedProviders { get; set; }
    }
    
    public class CertCacheParams
    {
        public string? Path { get; set; }
        public List<string>? TrustedCerts { get; set; }
    }

    public class CrlCacheParams
    {
        public string? Path { get; set; }
        public bool? UseDeltaCrl { get; set; }
    }

    public class TrustListCacheParams
    {
        /// <summary>The directory that keeps the last accepted version of every trusted list</summary>
        public string? Path { get; set; }
        /// <summary>The certificates (Base64) that sign trusted lists; they are not trusted in a certificate chain</summary>
        public List<string>? TrustListSignerCerts { get; set; }
        /// <summary>The addresses (http:// or https://) the library itself downloads trusted lists from and keeps them up to
        /// date; they need TrustListSignerCerts</summary>
        public List<string>? TrustListUrls { get; set; }
    }

    public class OcspParams
    {
        public int? NonceLen { get; set; }
        /// <summary>Seconds a response without nextUpdate is taken from the cache (default 1800)</summary>
        public uint? CacheTime { get; set; }
        /// <summary>Maximum freshness (seconds) of a response without nextUpdate for VERIFY (default 7200)</summary>
        public uint? MaxFreshness { get; set; }
        /// <summary>The largest CRL (bytes) of an OCSP responder embedded into CAdES-B-LT/B-LTA (default 10240)</summary>
        public uint? ResponderCrlEmbedMaxSize { get; set; }
    }

    public class TspParams
    {
        public bool? CertReq { get; set; }
        public bool? Forced { get; set; }
        public int? NonceLen { get; set; }
        public string? PolicyId { get; set; }
        [JsonConverter(typeof(SingleOrArrayStringConverter))]
        public List<string>? Url { get; set; }
    }

    public class ProxyParams
    {
        public string? Url { get; set; }
        public string? Credentials { get; set; }
    }

    public class Config
    {
        /// <summary>A JSON file with the parameters of INIT: all of them, except SkipSelfTest, are then taken from the file</summary>
        public string? ConfigFile { get; set; }
        /// <summary>Do not run the self-tests of the algorithms at INIT (the method SelfTest runs them later)</summary>
        public bool? SkipSelfTest { get; set; }
        public CmProvidersParams? CmProviders { get; set; }
        public CertCacheParams? CertCache { get; set; }
        public CrlCacheParams? CrlCache { get; set; }
        public TrustListCacheParams? TrustListCache { get; set; }
        public OcspParams? Ocsp { get; set; }
        public TspParams? Tsp { get; set; }
        public ProxyParams? Proxy { get; set; }
        public bool? Offline { get; set; }
        public bool? ValidationByCrl { get; set; }
        /// <summary>The accuracy (seconds) of a time-stamp token without the accuracy field when the order of the
        /// time-stamps of a signature is checked (RFC 3161, 2.4.2); null - 0</summary>
        public uint? TimeStampOrderTolerance { get; set; }
        /// <summary>An OCSP responder not certified by the key of the CA is recognized by a trusted list
        /// (RFC 6960, 4.2.2.2, 1); null - true</summary>
        public bool? TrustListOcspResponders { get; set; }
        /// <summary>The policy of the validations "FULL-ETSI" (VerifyEtsi...) that do not set one; null - "UkraineDefault"</summary>
        public ValidationPolicy? ValidationPolicy { get; set; }
    }
}
