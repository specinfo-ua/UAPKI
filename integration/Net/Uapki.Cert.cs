/*
 * 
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

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using UapkiNet.Polyfil;

namespace UapkiNet;

public partial class Uapki
{
    public class DistinguishedName
    {
        [JsonPropertyName("C")]
        public string? C { get; init; }
        [JsonPropertyName("SERIALNUMBER")]
        public string? SERIALNUMBER { get; init; }
        [JsonPropertyName("CN")]
        public string? CN { get; init; }
        [JsonPropertyName("SN")]
        public string? SN { get; init; }
        [JsonPropertyName("O")]
        public string? O { get; init; }
        [JsonPropertyName("OU")]
        public string? OU { get; init; }
        [JsonPropertyName("OI")]
        public string? OI { get; init; }
        [JsonPropertyName("L")]
        public string? L { get; init; }
        [JsonPropertyName("S")]
        public string? S { get; init; }
        [JsonPropertyName("STREET")]
        public string? STREET { get; init; }
        [JsonPropertyName("G")]
        public string? G { get; init; }
        [JsonPropertyName("H")]
        public string? H { get; init; }
        [JsonPropertyName("TITLE")]
        public string? TITLE { get; init; }

        [JsonIgnore]
        public string AsString
        {
            get
            {
                string result = "";
                string delimiter = "; ";
                if (CN is not null) result += "CN=" + CN + delimiter;
                if (O is not null) result += "O=" + O + delimiter;
                if (OU is not null) result += "OU=" + OU + delimiter;
                if (OI is not null) result += "OI=" + OI + delimiter;
                if (SERIALNUMBER is not null) result += "SERIALNUMBER=" + SERIALNUMBER + delimiter;
                if (C is not null) result += "C=" + C + delimiter;
                if (L is not null) result += "L=" + L + delimiter;
                if (S is not null) result += "S=" + S + delimiter;
                if (STREET is not null) result += "STREET=" + STREET + delimiter;
                if (TITLE is not null) result += "TITLE=" + TITLE + delimiter;
                if (G is not null) result += "G=" + G + delimiter;
                if (SN is not null) result += "SN=" + SN + delimiter;
                if (H is not null) result += "H=" + H + delimiter;
                //  A name without these attributes (an empty subject) gives an empty string
                return result.Length == 0 ? result : result.Remove(result.Length - delimiter.Length);
            }
        }
    }

    public class Validity
    {
        [JsonPropertyName("notBefore")]
        public string NotBeforeRaw { get; init; } = string.Empty;

        [JsonPropertyName("notAfter")]
        public string NotAfterRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public  DateTime NotBefore => ConvertUtcTimeToDateTime(NotBeforeRaw);

        [JsonIgnore]
        public  DateTime NotAfter => ConvertUtcTimeToDateTime(NotAfterRaw);
    }

    public class SubjectPublicKeyInfo
    {
        [JsonPropertyName("bytes")]
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        [JsonPropertyName("algorithm")]
        public string AlgorithmRaw { get; init; } = string.Empty;

        [JsonPropertyName("parameters")]
        public byte[]? ParametersRaw { get; init; }

        [JsonPropertyName("publicKey")]
        public byte[] PublicKeyRaw { get; init; } = Array.Empty<byte>();

        //[JsonIgnore]
        [JsonPropertyName("algorithmName")]
        public string AlgorithmName => Algorithm.DisplayName();

        [JsonIgnore]
        public string ParametersValue => ParametersRaw is null ? "NULL" : Hex.ToHexString(ParametersRaw);

        [JsonIgnore]
        public string PublicKey => Hex.ToHexString(PublicKeyRaw);

        [JsonIgnore]
        //  The identifier of a key of SM2 is that of ECDSA, only the curve tells them apart
        public KeyAlgo Algorithm => ParametersRaw?.DerToKeyParameter(KeyAlgo.Ecdsa) == KeyParameter.Sm2 ? KeyAlgo.Sm2 : AlgorithmRaw.ToKeyAlgo();

        [JsonIgnore]
        public KeyParameter? Parameters
        {
            get
            {
                if (Algorithm == KeyAlgo.Dstu4145)
                {
                    try { return ParametersRaw!.DerToKeyParameter(KeyAlgo.Dstu4145); } catch { return null; }
                }
                else if (Algorithm == KeyAlgo.Ecdsa || Algorithm == KeyAlgo.Sm2)
                {
                    try { return ParametersRaw!.DerToKeyParameter(KeyAlgo.Ecdsa); } catch { return null; }
                }
                else if (Algorithm == KeyAlgo.Rsa)
                {
                    if (PublicKeyBits == 1024) return KeyParameter.RSA1024;
                    if (PublicKeyBits == 1536) return KeyParameter.RSA1536;
                    if (PublicKeyBits == 2048) return KeyParameter.RSA2048;
                    if (PublicKeyBits == 3072) return KeyParameter.RSA3072;
                    if (PublicKeyBits == 4096) return KeyParameter.RSA4096;
                }
                return null;
            }
        }

        //  Length of the value of the element; offset is moved to the value. null - another tag or the value is out of the data
        private static int? ReadDerHeader(byte[] data, ref int offset, byte tag)
        {
            if (offset + 2 > data.Length || data[offset] != tag)
                return null;

            int length = data[offset + 1];
            offset += 2;
            if (length >= 0x80)
            {
                int count = length & 0x7F;
                if (count == 0 || count > 3 || offset + count > data.Length)
                    return null;
                length = 0;
                for (int i = 0; i < count; i++)
                    length = (length << 8) | data[offset++];
            }
            return length <= data.Length - offset ? length : null;
        }

        [JsonIgnore]
        public  int PublicKeyBits
        {
            get
            {
                if (Algorithm == KeyAlgo.Unsupported) return 0;
                else if (Algorithm == KeyAlgo.Ecdsa || Algorithm == KeyAlgo.Sm2)
                {
                    if (PublicKeyRaw.Length == 0)
                        return 0;

                    var pkBits = (PublicKeyRaw.Length - 1) * 8;
                    if (PublicKeyRaw[0] == 0x04)
                        pkBits >>= 1;
                    return pkBits;
                }
                else if (Algorithm == KeyAlgo.Rsa)
                {
                    //  RSAPublicKey ::= SEQUENCE { modulus INTEGER, ... }; 0 - the key is not encoded so
                    int offset = 0;
                    if (ReadDerHeader(PublicKeyRaw, ref offset, 0x30) is null ||
                        ReadDerHeader(PublicKeyRaw, ref offset, 0x02) is not int length || length == 0)
                        return 0;

                    return (PublicKeyRaw[offset] == 0 ? length - 1 : length) * 8;
                }
                return PublicKeyRaw.Length * 8;
            }
        }
    }

    public class SignatureInfo
    {
        [JsonPropertyName("algorithm")]
        public string Algorithm { get; init; } = string.Empty;
        [JsonPropertyName("parameters")]
        public byte[]? Parameters { get; init; }
        [JsonPropertyName("signature")]
        public byte[] Signature { get; init; } = Array.Empty<byte>();

        [JsonIgnore]
        public SignAlgo SignAlgo => Algorithm.ToSignAlgo();
        [JsonIgnore]
        public string AlgorithmName => SignAlgo.DisplayName();
    }

    public class Certificate
    {
        [JsonPropertyName("bytes")]
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        [JsonPropertyName("version")]
        public int Version { get; init; }
        [JsonPropertyName("serialNumber")]
        public string SerialNumber { get; init; } = string.Empty;
        [JsonPropertyName("issuer")]
        public DistinguishedName Issuer { get; init; } = new DistinguishedName();
        [JsonPropertyName("validity")]
        public Validity Validity { get; init; } = new Validity();
        [JsonPropertyName("subject")]
        public DistinguishedName Subject { get; init; } = new DistinguishedName();
        [JsonPropertyName("subjectPublicKeyInfo")]
        public SubjectPublicKeyInfo SubjectPublicKeyInfo { get; init; } = new SubjectPublicKeyInfo();
        [JsonPropertyName("spki")]
        public SubjectPublicKeyInfo spki => SubjectPublicKeyInfo;
        [JsonPropertyName("signatureInfo")]
        public SignatureInfo SignatureInfo { get; init; } = new SignatureInfo();
        [JsonPropertyName("otherStatements")]
        public List<string> OtherStatements { get; init; } = new List<string>();
        [JsonPropertyName("notBefore")]
        public DateTime NotBefore => Validity.NotBefore;
        [JsonPropertyName("notAfter")]
        public DateTime NotAfter => Validity.NotAfter;
        public List<Extension> Extensions
        {
            get { return _extensions; }
            init
            {
                //  Null - a certificate without extensions or an answer with an error: then there is no Subject either
                _extensions = value ?? new List<Extension>();

                foreach (var extension in _extensions)
                {
                    try
                    {
                        switch (extension.ExtnId)
                        {
                            case "2.5.29.15":
                                KeyUsage = new CertKeyUsage(extension);
                                break;

                            case "2.5.29.14":
                                SubjectKeyIdentifier = extension.Decoded?.Value?.KeyIdentifier ?? "";
                                break;

                            case "2.5.29.35":
                                AuthorityKeyIdentifier = extension.Decoded?.Value?.KeyIdentifier ?? "";
                                break;

                            case "2.5.29.19":
                                if (extension.Decoded?.Value is not null)
                                {
                                    IsCa = extension.Decoded?.Value?.CA ?? false;
                                    PathLenConstraint = extension.Decoded?.Value?.PathLenConstraint ?? 0;
                                }
                                break;

                            case "2.5.29.37":
                                if (extension.Decoded?.Value?.KeyPurposeId is null)
                                    break;

                                OtherEkus = new();
                                foreach (var purpose in extension.Decoded!.Value!.KeyPurposeId!)
                                {
                                    if (purpose == "1.3.6.1.5.5.7.3.8") IsTsp = true;
                                    else if (purpose == "1.3.6.1.5.5.7.3.9") IsOcsp = true;
                                    else if (purpose == "1.3.6.1.4.1.19398.1.1.8.1") IsCmp = true;
                                    else OtherEkus.Add(purpose);
                                }
                                break;

                            case "1.3.6.1.5.5.7.1.3":
                                if (extension.Decoded?.Value?.QcStatements is null)
                                    break;

                                OtherStatements = new();
                                foreach (var statement in extension.Decoded!.Value.QcStatements!)
                                {
                                    if (statement.StatementId == "0.4.0.1862.1.1") IsQualified = true;
                                    else if (statement.StatementId == "0.4.0.1862.1.4") IsQscd = true;
                                    else if (statement.StatementId == "0.4.0.1862.1.5")
                                    {
                                        var asn1Encoded = Convert.FromBase64String(statement.StatementInfo!);
                                        if ((asn1Encoded.Length > 10) && (asn1Encoded[0] == 0x30) && ((asn1Encoded[1] & 0x80) == 0) && (asn1Encoded[2] == 0x30) && (asn1Encoded[4] == 0x16))
                                            QualifiedStatementInfo = Encoding.ASCII.GetString(asn1Encoded, 6, asn1Encoded[5]);
                                        else
                                            QualifiedStatementInfo = statement.StatementInfo;
                                    }
                                    else OtherStatements.Add(statement.StatementId);
                                }
                                break;

                            case "2.5.29.17":
                                if (extension.Decoded?.Value?.GeneralNames is null)
                                    break;

                                foreach (var name in extension.Decoded!.Value.GeneralNames!)
                                {
                                    //  The first name of each kind: the other names do not erase it
                                    SubjectAltName_Dns ??= name.Dns;
                                    SubjectAltName_Email ??= name.Email;
                                }
                                break;

                            case "2.5.29.32":
                                if (extension.Decoded?.Value?.CertificatePolicies is null)
                                    break;

                                CertificatePolicies = new();
                                foreach (var policy in extension.Decoded!.Value.CertificatePolicies!)
                                {
                                    CertificatePolicies.Add(policy.PolicyIdentifier);
                                    //  The certificate policy of the certificates issued in Ukraine as qualified before
                                    //  the statements of ETSI EN 319 412-5 were used
                                    if (policy.PolicyIdentifier == "1.2.804.2.1.1.1.2.2") IsOldQualified = true;
                                }
                                break;

                            case "2.5.29.31":
                                if (extension.Decoded?.Value?.DistributionPoints is null)
                                    break;

                                CRLDistributionPoints = extension.Decoded!.Value.DistributionPoints!;
                                break;

                            case "2.5.29.46":
                                if (extension.Decoded?.Value?.DistributionPoints is null)
                                    break;

                                FreshestCRL = extension.Decoded!.Value.DistributionPoints!;
                                break;

                            case "1.3.6.1.5.5.7.1.1":
                                if (extension.Decoded?.Value?.AccessDescriptions is null)
                                    break;

                                Ocsp = new();
                                CaCerts = new();
                                foreach (var descr in extension.Decoded!.Value!.AccessDescriptions!)
                                {
                                    if (descr.Ocsp is not null) Ocsp.Add(descr.Ocsp);
                                    if (descr.CaIssuers is not null) CaCerts.Add(descr.CaIssuers);
                                }
                                break;

                            case "1.3.6.1.5.5.7.1.11":
                                if (extension.Decoded?.Value?.AccessDescriptions is null)
                                    break;

                                timeStamping = new();
                                foreach (var descr in extension.Decoded!.Value!.AccessDescriptions!)
                                {
                                    if (descr.TimeStamping is not null) timeStamping.Add(descr.TimeStamping);
                                }
                                break;

                            case "2.5.29.9":
                                if (extension.Decoded?.Value?.Attributes is null)
                                    break;

                                foreach (var attrib in extension.Decoded!.Value!.Attributes!)
                                {
                                    if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.1.1") DRFO = attrib.Value;
                                    else if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.2.1") EDRPOU = attrib.Value;
                                    else if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.3.1") NBU = attrib.Value;
                                    else if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.4.1") SPFM = attrib.Value;
                                    else if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.5.1") ORG = attrib.Value;
                                    else if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.6.1") UNIT = attrib.Value;
                                    else if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.7.1") USER = attrib.Value;
                                    else if (attrib.Type == "1.2.804.2.1.1.1.11.1.4.11.1") EDDR = attrib.Value;
                                    //  An attribute that is not known is skipped, the next ones are read
                                }
                                break;

                            default:
                                break;
                        }
                    }
                    catch { /*do nothing*/ }
                }

                if (DRFO is null && Subject?.SERIALNUMBER is not null && Subject.SERIALNUMBER.StartsWith("TINUA-"))
                    DRFO = Subject.SERIALNUMBER.Substring(6);

                if (EDRPOU is null && Subject?.OI is not null && Subject.OI.StartsWith("NTRUA-"))
                    EDRPOU = Subject.OI.Substring(6);
            }
        }

        [JsonPropertyName("selfSigned")]
        public bool SelfSigned { get; init; }

        /// <summary>Trusted: given at initialization or a certificate of a provided service of a trusted list</summary>
        [JsonPropertyName("trusted")]
        public bool Trusted { get; init; }

        /// <summary>The certificate verifies the signature of trusted lists (INIT, trustListCache.trustListSignerCerts)</summary>
        [JsonPropertyName("trustListSigner")]
        public bool TrustListSigner { get; init; }

        /// <summary>The services of trusted lists this certificate is the certificate of</summary>
        [JsonPropertyName("trustServices")]
        public List<TrustService>? TrustServices { get; init; }

        private List<Extension> _extensions { get; init; } = new List<Extension>();

        [JsonIgnore]
        public string Id { get; internal set; } = string.Empty;
        [JsonPropertyName("isCa")]
        public bool IsCa { get; private set; }
        [JsonPropertyName("isTsp")]
        public bool IsTsp { get; private set; }
        [JsonPropertyName("isOcsp")]
        public bool IsOcsp { get; private set; }
        [JsonPropertyName("isCmp")]
        public bool IsCmp { get; private set; }
        [JsonIgnore]
        public bool IsQualified { get; private set; }
        [JsonIgnore]
        public bool IsOldQualified { get; private set; }
        [JsonIgnore]
        public bool IsQscd { get; private set; }
        [JsonIgnore]
        public int PathLenConstraint { get; private set; }
        [JsonIgnore]
        public CertKeyUsage KeyUsage { get; private set; } = new CertKeyUsage();
        [JsonIgnore]
        public string SubjectKeyIdentifier { get; private set; } = string.Empty;
        [JsonIgnore]
        public string AuthorityKeyIdentifier { get; private set; } = string.Empty;
        [JsonIgnore]
        public string? SubjectAltName_Dns { get; private set; }
        [JsonIgnore]
        public string? SubjectAltName_Email { get; private set; }
        [JsonIgnore]
        public string? QualifiedStatementInfo { get; private set; }
        [JsonIgnore]
        public List<string>? OtherEkus { get; private set; }
        [JsonIgnore]
        public List<string>? CertificatePolicies { get; private set; }
        [JsonIgnore]
        public List<string>? CRLDistributionPoints { get; private set; }
        [JsonIgnore]
        public List<string>? FreshestCRL { get; private set; }
        [JsonIgnore]
        public List<string>? Ocsp { get; private set; }
        [JsonIgnore]
        public List<string>? CaCerts { get; private set; }
        [JsonIgnore]
        public List<string>? timeStamping { get; private set; }
        [JsonIgnore]
        public string? DRFO { get; private set; }
        [JsonIgnore]
        public string? EDRPOU { get; private set; }
        [JsonIgnore]
        public string? EDDR { get; private set; }
        [JsonIgnore]
        public string? NBU { get; private set; }
        /// <summary>The code of a subject of primary financial monitoring (СПФМ)</summary>
        [JsonIgnore]
        public string? SPFM { get; private set; }
        [JsonIgnore]
        public string? ORG { get; private set; }
        [JsonIgnore]
        public string? UNIT { get; private set; }
        [JsonIgnore]
        public string? USER { get; private set; }
    }

    /// <summary>
    /// The information about an encoded certificate; when the certificate is in the certificate cache, with what the
    /// library knows about its trust (Trusted, TrustListSigner, TrustServices)
    /// </summary>
    public Certificate GetCertInfo(byte[] cert)
    {
        CheckInit();

        return Call(Request("CERT_INFO", p => p.WriteBase64String("bytes", cert)), jsonCtx.Certificate);
    }

    public Certificate GetCertInfo(string certId)
    {
        CheckInit();

        var cert = Call(Request("CERT_INFO", p => p.WriteString("certId", certId)), jsonCtx.Certificate);
        cert.Id = certId;
        return cert;
    }

    /// <summary>What the library knows about the revocation status of a certificate</summary>
    public class CertStatusInfo
    {
        /// <summary>"GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"</summary>
        public string Status { get; init; } = string.Empty;

        [JsonPropertyName("validTime")]
        public string ValidTimeRaw { get; init; } = string.Empty;

        /// <summary>The status is known to be valid until this time</summary>
        [JsonIgnore]
        public DateTime ValidTime => ConvertUtcTimeToDateTime(ValidTimeRaw);
    }

    public class CertificateShortInfo
    {
        [JsonPropertyName("certId")]
        public string CertId { get; init; } = string.Empty;
        [JsonPropertyName("serialNumber")]
        public string SerialNumber { get; init; } = string.Empty;
        [JsonPropertyName("issuer")]
        public DistinguishedName Issuer { get; init; } = new DistinguishedName();
        [JsonPropertyName("subject")]
        public DistinguishedName Subject { get; init; } = new DistinguishedName();
        [JsonPropertyName("validity")]
        public Validity Validity { get; init; } = new Validity();
        [JsonPropertyName("subjectKeyIdentifier")]
        public string SubjectKeyIdentifier { get; init; } = string.Empty;
        [JsonPropertyName("authorityKeyIdentifier")]
        public string AuthorityKeyIdentifier { get; init; } = string.Empty;
        [JsonPropertyName("keyUsage")]
        public CertKeyUsage KeyUsage { get; init; } = new CertKeyUsage();
        [JsonPropertyName("extendedKeyUsage")]
        public List<string> ExtendedKeyUsage { get; init; } = new List<string>();
        [JsonPropertyName("isCa")]
        public bool? IsCa { get; init; }
        [JsonPropertyName("isTsp")]
        public bool? IsTsp { get; init; }
        [JsonPropertyName("isOcsp")]
        public bool? IsOcsp { get; init; }
        [JsonPropertyName("isCmp")]
        public bool? IsCmp { get; init; }
        /// <summary>The library gives ExtendedKeyUsage under the old name too</summary>
        [JsonInclude, JsonPropertyName("extKeyUsage")]
        internal List<string>? OldExtKeyUsage { get; init; }
        [JsonPropertyName("statusByCRL")]
        public CertStatusInfo? StatusByCrl { get; init; }
        [JsonPropertyName("statusByOCSP")]
        public CertStatusInfo? StatusByOcsp { get; init; }

        [JsonPropertyName("keyAlgo")]
        public string KeyAlgoRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public KeyAlgo KeyAlgo => KeyAlgoRaw.ToKeyAlgo();

        [JsonPropertyName("keyAlgoName")]
        public string KeyAlgoName => KeyAlgo.DisplayName();
    }

    /// <summary>A part of the list of the certificates</summary>
    public class CertsList
    {
        public List<string> CertIds { get; init; } = new List<string>();
        /// <summary>null - not asked for</summary>
        public List<CertificateShortInfo>? CertInfos { get; init; }
        /// <summary>How many certificates match the request</summary>
        public int Count { get; init; }
        public int Offset { get; init; }
        public int PageSize { get; init; }
    }

    /// <summary>
    /// What certificates to list (the method LIST_CERTS); null - the default of the library
    /// </summary>
    public class ListCertsParams
    {
        /// <summary>The certificates of the opened key storage, not of the cache</summary>
        public bool? Storage { get; init; }
        /// <summary>With the information about every certificate, not only the identifiers</summary>
        public bool? ShowCertInfos { get; init; }
        /// <summary>From this number, the first is 0</summary>
        public int? Offset { get; init; }
        /// <summary>At most so many; null - all</summary>
        public int? PageSize { get; init; }
        /// <summary>Only the certificates of the keys with these identifiers</summary>
        public List<string>? SubjectKeyIdentifiers { get; init; }
        /// <summary>Only the certificates of this public key</summary>
        public byte[]? PublicKeyBytes { get; init; }
    }

    public CertsList ListCerts(ListCertsParams parameters)
    {
        CheckInit();

        return Call(Request("LIST_CERTS", parameters, jsonCtx.ListCertsParams), jsonCtx.CertsList);
    }

    public List<CertificateShortInfo> GetCertsShortInfoList(bool storage = false, int offset = 0, int? pageSize = null, List<string>? keyIds = null)
    {
        return ListCerts(new ListCertsParams()
        {
            Storage = storage,
            ShowCertInfos = true,
            Offset = offset,
            PageSize = pageSize,
            SubjectKeyIdentifiers = keyIds
        }).CertInfos ?? new List<CertificateShortInfo>();
    }

    public List<string> GetCerts(bool storage = false, List<string>? keyIds = null)
    {
        return ListCerts(new ListCertsParams() { Storage = storage, SubjectKeyIdentifiers = keyIds }).CertIds;
    }

    private class CertRemoveParams
    {
        public string? CertId { get; init; }
        public byte[]? Bytes { get; init; }
        public bool? Storage { get; init; }
        public bool? Permanent { get; init; }
    }

    private void RemoveCertRequest(CertRemoveParams parameters)
    {
        CheckInit();

        if (parameters.Storage == true)
            CheckStorage(KeyStorageOpenMode.RW);

        Call(Request("REMOVE_CERT", parameters, jsonCtx.CertRemoveParams));
    }

    public void RemoveCert(string certId, bool storage = false, bool permanent = true)
    {
        RemoveCertRequest(new CertRemoveParams() { CertId = certId, Storage = storage, Permanent = permanent });
    }

    public void RemoveCert(byte[] cert, bool storage = false, bool permanent = true)
    {
        RemoveCertRequest(new CertRemoveParams() { Bytes = cert, Storage = storage, Permanent = permanent });
    }

    public void RemoveCert(Certificate cert, bool storage = false, bool permanent = true)
    {
        RemoveCert(cert.Id, storage, permanent);
    }

    /// <summary>
    /// Removes the certificates that verified signatures brought into the cache
    /// </summary>
    public void RemoveTemporaryCerts()
    {
        RemoveCertRequest(new CertRemoveParams());
    }

    public byte[]? GetCert(string certId)
    {
        CheckInit();

        return CallForBytes(Request("GET_CERT", p => p.WriteString("certId", certId)));
    }

    private class CertsAddParams
    {
        public List<byte[]>? Certificates { get; init; }
        public byte[]? Bundle { get; init; }
        public bool? Storage { get; init; }
        public bool? Permanent { get; init; }
    }

    public class AddedCert
    {
        /// <summary>0 - added; otherwise the certificate is not added and has no CertId</summary>
        public int ErrorCode { get; init; }
        public string CertId { get; init; } = string.Empty;
        /// <summary>The certificate was not there before</summary>
        public bool IsUnique { get; init; }
    }

    private class AddedCerts
    {
        public List<AddedCert>? Added { get; init; }
    }

    private List<AddedCert> AddCertsRequest(CertsAddParams parameters)
    {
        if (parameters.Storage == true)
            CheckStorage(KeyStorageOpenMode.RW);
        else CheckInit();

        return Call(Request("ADD_CERT", parameters, jsonCtx.CertsAddParams), jsonCtx.AddedCerts).Added ?? new List<AddedCert>();
    }

    /// <summary>
    /// Adds certificates; the result is in their order. A certificate that is not added has an ErrorCode, the others
    /// are added all the same
    /// </summary>
    public List<AddedCert> ImportCerts(List<byte[]> certs, bool storage = false, bool permanent = true)
    {
        return AddCertsRequest(new CertsAddParams() { Certificates = certs, Permanent = permanent, Storage = storage });
    }

    /// <summary>
    /// Adds one certificate; if it is not added, UapkiException
    /// </summary>
    public AddedCert? ImportCert(byte[] cert, bool storage = false, bool permanent = true)
    {
        var added = ImportCerts(new List<byte[]>() { cert }, storage, permanent).FirstOrDefault();
        if (added is not null && added.ErrorCode != 0)
            throw new UapkiException(added.ErrorCode);
        return added;
    }

    /// <summary>
    /// Adds the certificates of a bundle (PKCS #7); the result is in their order
    /// </summary>
    public List<AddedCert> ImportCertsOfBundle(byte[] bundle, bool storage = false, bool permanent = true)
    {
        return AddCertsRequest(new CertsAddParams() { Bundle = bundle, Permanent = permanent, Storage = storage });
    }

    /// <summary>
    /// Adds the certificates of a bundle (PKCS #7); the result is how many of them were not there before
    /// </summary>
    public int ImportCertBundle(byte[] bundle, bool storage = false, bool permanent = true)
    {
        return ImportCertsOfBundle(bundle, storage, permanent).Count(it => it.IsUnique);
    }

    private class CertsSearchParams
    {
        public List<string>? Urls { get; init; }
        public List<string>? KeyIds { get; init; }
        public bool? Permanent { get; init; }
    }

    public class FoundCerts
    {
        /// <summary>The certificates of the answer, they are in the certificate cache; empty - not found</summary>
        public List<AddedCert> Added { get; init; } = new();
        /// <summary>The server that has the certificate</summary>
        public string? Url { get; init; }
        /// <summary>Not found: the servers that did not answer or whose answer cannot be used</summary>
        public List<string>? NotAnswered { get; init; }
    }

    /// <summary>
    /// Finds the certificates of a key on the CMP servers of CAs and adds them to the cache (the method SEARCH_CERTS). All
    /// the servers are asked at once; if none of them answers, UapkiException (CONNECTION_ERROR)
    /// </summary>
    /// <param name="keyIds">Identifiers of one key, from 1 to 4: Key.Id and Key.KeyId2</param>
    public FoundCerts SearchCerts(List<string> urls, List<string> keyIds, bool permanent = true)
    {
        CheckInit();

        return Call(Request("SEARCH_CERTS", new CertsSearchParams() { Urls = urls, KeyIds = keyIds, Permanent = permanent }, jsonCtx.CertsSearchParams), jsonCtx.FoundCerts);
    }

    /// <summary>
    /// A bundle (PKCS #7) of certificates and CRLs (the method GENERATE_CERTBUNDLE)
    /// </summary>
    public byte[] GenerateCertBundle(IEnumerable<byte[]>? certificates, IEnumerable<byte[]>? crls = null)
    {
        CheckInit();

        return CallForBytes(Request("GENERATE_CERTBUNDLE", p =>
        {
            WriteBytesArray(p, "certificates", certificates);
            WriteBytesArray(p, "crls", crls);
        }));
    }

    public class CrlShortInfo
    {
        public string? Url { get; init; }
        public string CrlId { get; init; } = string.Empty;
        public string StatusSignature { get; init; } = string.Empty;
    }

    public class ValidateByCrlInfo
    {
        public string Status { get; init; } = string.Empty;
        public string? RevocationReason { get; init; }

        [JsonPropertyName("revocationTime")]
        public string? RevocationTimeRaw { get; init; }

        [JsonIgnore]
        public  DateTime? RevocationTime => RevocationTimeRaw != null ? ConvertUtcTimeToDateTime(RevocationTimeRaw) : null;
        public CrlShortInfo Full { get; init; } = new CrlShortInfo();
        public CrlShortInfo? Delta { get; init; }
    }

    /// <summary>The answer of an OCSP responder about a certificate</summary>
    public class ValidateByOcspInfo
    {
        /// <summary>The request and the response (DER); CERT_STATUS_BY_OCSP only</summary>
        public byte[]? RequestBytes { get; init; }
        public byte[]? Bytes { get; init; }

        /// <summary>The certificate is of an OCSP responder with the extension ocsp-no-check: its status is not asked for</summary>
        public bool OcspNoCheck { get; init; }

        /// <summary>
        /// Why the status is not asked for: "ocspNoCheck" or "noRevocationAvailable" (the extensions noRevAvail and
        /// validity-assured-short-term); null - it is asked for
        /// </summary>
        public string? RevocationNotChecked { get; init; }
        public string Status { get; init; } = string.Empty;
        public string? RevocationReason { get; init; }

        [JsonPropertyName("revocationTime")]
        public string? RevocationTimeRaw { get; init; }

        [JsonIgnore]
        public  DateTime? RevocationTime => RevocationTimeRaw != null ? ConvertUtcTimeToDateTime(RevocationTimeRaw) : null;

        public string ResponseStatus { get; init; } = string.Empty;
        public OcspResponderIdentifier? ResponderId { get; init; }
        public string StatusSignature { get; init; } = string.Empty;

        [JsonPropertyName("producedAt")]
        public string ProducedAtRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public  DateTime ProducedAt => ConvertUtcTimeToDateTime(ProducedAtRaw);

        [JsonPropertyName("thisUpdate")]
        public string ThisUpdateRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public  DateTime ThisUpdate => ConvertUtcTimeToDateTime(ThisUpdateRaw);

        [JsonPropertyName("nextUpdate")]
        public string? NextUpdateRaw { get; init; }

        [JsonIgnore]
        public  DateTime? NextUpdate => NextUpdateRaw != null ? ConvertUtcTimeToDateTime(NextUpdateRaw) : null;
        /// <summary>The certificates of the response / the one that signs it</summary>
        public List<string>? CertIds { get; init; }
        public string? CertId { get; init; }

        /// <summary>The certificate tells its status itself: the response is signed with its key, the CA does not confirm it; CERT_STATUS_BY_OCSP only</summary>
        public bool SignedBySubject { get; init; }

        /// <summary>The certificates of the response (DER); CERT_STATUS_BY_OCSP only</summary>
        public List<byte[]>? Certificates { get; init; }

        /// <summary>The right of the responder to answer for the issuer (RFC 6960, 4.2.2.2): "AUTHORIZED", "NOT_AUTHORIZED";
        /// "NOT_CHECKED" - the issuer or the certificate of the responder is not known; CERT_STATUS_BY_OCSP only</summary>
        public string? ResponderAuthorization { get; init; }

        /// <summary>The right of the responder is given by a trusted list; CERT_STATUS_BY_OCSP only</summary>
        public bool ResponderByTrustList { get; init; }

        /// <summary>The nonce of the response is the one of the request; null - the request has no nonce; CERT_STATUS_BY_OCSP only</summary>
        public bool? NonceMatches { get; init; }
    }

    public class CertValidation
    {
        [JsonPropertyName("validateTime")]
        public string ValidateTimeRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public  DateTime ValidateTime => ConvertUtcTimeToDateTime(ValidateTimeRaw);
        public string SubjectCertId { get; init; } = string.Empty;
        public Validity Validity { get; init; } = new Validity();
        public bool Expired { get; init; }
        public bool SelfSigned { get; init; }
        public bool Trusted { get; init; }
        public string StatusSignature { get; init; } = string.Empty;
        public string? IssuerCertId { get; init; }
        public ValidateByCrlInfo? ValidateByCRL { get; init; }
        public ValidateByOcspInfo? ValidateByOCSP { get; init; }
    }

    private class CertVerifyParams
    {
        public byte[]? Bytes { get; init; }
        public string? CertId { get; init; }
        public string? ValidationType { get; init; }
        public string? ValidateTime { get; init; }
        //  Sent only when true: the chain must end in a trusted root
        public bool? CheckTrustedRoot { get; init; }
    }

    private CertValidation VerifyCertRequest(byte[]? cert, string? certId, bool useOCSP, bool useCRL, DateTime? validateTime, bool checkTrustedRoot)
    {
        string? validationType = null;
        if (validateTime is not null || useCRL)
            validationType = "CRL";
        else if (useOCSP)
            validationType = "OCSP";

        return Call(Request("VERIFY_CERT", new CertVerifyParams()
        {
            Bytes = cert,
            CertId = certId,
            ValidationType = validationType,
            ValidateTime = TimeString(validateTime),
            CheckTrustedRoot = checkTrustedRoot ? true : null
        }, jsonCtx.CertVerifyParams), jsonCtx.CertValidation);
    }

    /// <summary>
    /// Verifies a certificate. If a certificate or a CRL is missing, the exception has it in Details
    /// </summary>
    /// <param name="checkTrustedRoot">the chain of the certificate must end in a trusted root (error CERT_NOT_TRUSTED otherwise)</param>
    public CertValidation VerifyCert(byte[] cert, bool useOCSP = false, bool useCRL = false, DateTime? validateTime = null, bool checkTrustedRoot = false)
    {
        return VerifyCertRequest(cert, null, useOCSP, useCRL, validateTime, checkTrustedRoot);
    }

    /// <summary>
    /// Verifies a certificate of the cache. If a certificate or a CRL is missing, the exception has it in Details
    /// </summary>
    /// <param name="checkTrustedRoot">the chain of the certificate must end in a trusted root (error CERT_NOT_TRUSTED otherwise)</param>
    public CertValidation VerifyCert(string certId, bool useOCSP = false, bool useCRL = false, DateTime? validateTime = null, bool checkTrustedRoot = false)
    {
        return VerifyCertRequest(null, certId, useOCSP, useCRL, validateTime, checkTrustedRoot);
    }

    /// <summary>
    /// The certificate to ask an OCSP responder about: its serial number and its issuer. The issuer is IssuerCertId - a
    /// certificate of the cache, or IssuerBytes with IssuerKeyHash, or IssuerNameHash with IssuerKeyHash
    /// </summary>
    public class OcspRequestParams
    {
        /// <summary>The address of the responder; null - the request is not sent, the result has only RequestBytes</summary>
        public string? Url { get; init; }
        public string SerialNumber { get; init; } = string.Empty;
        public string? IssuerCertId { get; init; }
        /// <summary>The hash algorithm of IssuerNameHash and IssuerKeyHash</summary>
        public HashAlgo? HashAlgo { get; init; }
        /// <summary>The name of the issuer (DER)</summary>
        public byte[]? IssuerBytes { get; init; }
        /// <summary>Hexadecimal</summary>
        public string? IssuerNameHash { get; init; }
        /// <summary>Hexadecimal</summary>
        public string? IssuerKeyHash { get; init; }
        /// <summary>The length of the nonce of the request; null or 0 - no nonce</summary>
        public int? NonceLen { get; init; }
    }

    /// <summary>
    /// The status of a certificate by OCSP (the method CERT_STATUS_BY_OCSP)
    /// </summary>
    public ValidateByOcspInfo GetCertStatusByOcsp(OcspRequestParams parameters)
    {
        return Call(Request("CERT_STATUS_BY_OCSP", p =>
        {
            WriteOptional(p, "url", parameters.Url);
            p.WriteString("serialNumber", parameters.SerialNumber);
            WriteOptional(p, "issuerCertId", parameters.IssuerCertId);
            WriteOptional(p, "hashAlgo", parameters.HashAlgo?.Oid());
            WriteOptional(p, "issuerBytes", parameters.IssuerBytes);
            WriteOptional(p, "issuerNameHash", parameters.IssuerNameHash);
            WriteOptional(p, "issuerKeyHash", parameters.IssuerKeyHash);
            WriteOptional(p, "nonceLen", parameters.NonceLen);
        }), jsonCtx.ValidateByOcspInfo);
    }

    public ValidateByOcspInfo GetCertByOcsp(string url, string issuerCertId, string serialNumber)
    {
        return GetCertStatusByOcsp(new OcspRequestParams() { Url = url, IssuerCertId = issuerCertId, SerialNumber = serialNumber });
    }
}
