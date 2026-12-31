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

using System.Text.Json;
using System.Text.Json.Serialization;

namespace UapkiNet;

public partial class Uapki
{
    /// <summary>
    /// Data to sign: Bytes, a file or memory of this process
    /// </summary>
    public class SignSource : DataSource
    {
        /// <summary>Bytes is the hash of the data; for a detached signature or the format RAW</summary>
        public bool IsDigest { get; init; }
        /// <summary>The type of the content (OID); null - data (1.2.840.113549.1.7.1)</summary>
        public string? ContentType { get; init; }
        /// <summary>Additional attributes of the signature; Bytes is the DER encoding of the value</summary>
        public List<AttributeInfo>? SignedAttributes { get; init; }
        public List<AttributeInfo>? UnsignedAttributes { get; init; }
    }

    /// <summary>
    /// The parameters of a CAdES, CMS or RAW signature (XAdES: XadesSignParams)
    /// </summary>
    public class SignParams
    {
        /// <summary>The signature algorithm; null - the library takes it by the key</summary>
        public SignAlgo? SignAlgo { get; init; }
        public SignatureFormat SignatureFormat { get; init; } = SignatureFormat.CAdES_BES;
        /// <summary>The hash of the data; null - the hash of the signature algorithm</summary>
        public HashAlgo? DigestAlgo { get; init; }
        /// <summary>The data are not in the signature</summary>
        public bool DetachedData { get; init; } = true;
        /// <summary>The certificate of the signer is in the signature</summary>
        public bool IncludeCert { get; init; } = true;
        /// <summary>The signature has the signing time - the time of this computer</summary>
        public bool IncludeTime { get; init; } = true;
        /// <summary>The signature has a time-stamp of the data</summary>
        public bool IncludeContentTS { get; init; }
        /// <summary>The identifier (OID) of the signature policy</summary>
        public string? SigPolicyId { get; init; }
        /// <summary>Do not check the status of the signer certificate</summary>
        public bool IgnoreCertStatus { get; init; }
        /// <summary>The chain of the signer certificate must end in a trusted root (with the certificate status check)</summary>
        public bool CheckTrustedRoot { get; init; }
        /// <summary>Freshness of the data on the status of the certificates for the time of the signature time-stamp obtained in
        /// the call (without one - for the time of the call), seconds 0-86400; null - not checked. Not with IgnoreCertStatus and
        /// not for a signature without the certificate (RAW, CMS without the certificate)</summary>
        public uint? RevocationFreshness { get; init; }
    }

    /// <summary>
    /// A signature made by Sign or BuildCmsStep2
    /// </summary>
    public class SignedDocument
    {
        /// <summary>Sign: the number of the data in the request, the first is 0</summary>
        public string Id { get; init; } = string.Empty;
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        public string? ContentType { get; init; }
        public byte[]? MessageDigest { get; init; }
        /// <summary>Remarks, e.g. the CRL of an OCSP responder not embedded (size limit)</summary>
        public List<string>? Warnings { get; init; }

        [JsonPropertyName("signingTime")]
        public string? SigningTimeRaw { get; init; }
        [JsonPropertyName("contentTimeStamp")]
        public string? ContentTimeStampRaw { get; init; }
        [JsonPropertyName("signatureTimeStamp")]
        public string? SignatureTimeStampRaw { get; init; }
        [JsonPropertyName("archiveTimeStamp")]
        public string? ArchiveTimeStampRaw { get; init; }

        [JsonIgnore]
        public DateTime? SigningTime => SigningTimeRaw != null ? ConvertUtcTimeToDateTime(SigningTimeRaw) : null;
        [JsonIgnore]
        public DateTime? ContentTimeStamp => ContentTimeStampRaw != null ? ConvertUtcTimeToDateTime(ContentTimeStampRaw) : null;
        [JsonIgnore]
        public DateTime? SignatureTimeStamp => SignatureTimeStampRaw != null ? ConvertUtcTimeToDateTime(SignatureTimeStampRaw) : null;
        [JsonIgnore]
        public DateTime? ArchiveTimeStamp => ArchiveTimeStampRaw != null ? ConvertUtcTimeToDateTime(ArchiveTimeStampRaw) : null;
    }

    public class SignResult
    {
        [JsonPropertyName("digestAlgo")]
        public string DigestAlgoOid { get; init; } = string.Empty;
        /// <summary>null - signed without a certificate</summary>
        public string? SignerCertId { get; init; }
        /// <summary>In the order of the data</summary>
        public List<SignedDocument> Signatures { get; init; } = new List<SignedDocument>();
    }

    private static string SignatureFormatString(SignatureFormat signFormat)
    {
        return signFormat switch
        {
            SignatureFormat.CAdES_BES => "CAdES-BES",
            SignatureFormat.CAdES_T => "CAdES-T",
            SignatureFormat.CAdES_C => "CAdES-C",
            SignatureFormat.CAdES_XL => "CAdES-XL",
            SignatureFormat.CAdES_LT => "CAdES-XL",
            SignatureFormat.CAdES_A => "CAdES-A",
            SignatureFormat.CAdES_LTA => "CAdES-A",
            SignatureFormat.CAdES_B_LT => "CAdES-B-LT",
            SignatureFormat.CAdES_B_LTA => "CAdES-B-LTA",
            SignatureFormat.CMS => "CMS",
            SignatureFormat.RAW => "RAW",
            _ => throw new ArgumentException("CAdES, CMS or RAW (XAdES: SignXades)", nameof(signFormat)),
        };
    }

    /// <summary>
    /// Signs the data by the selected key: a signature for each of the sources (the method SIGN). If a certificate or a
    /// CRL is missing, the exception has it in Details
    /// </summary>
    public SignResult Sign(IReadOnlyList<SignSource> sources, SignParams parameters)
    {
        var result = Call(Request("SIGN", p =>
        {
            p.WriteStartObject("signParams");
            p.WriteString("signatureFormat", SignatureFormatString(parameters.SignatureFormat));
            WriteOptional(p, "signAlgo", parameters.SignAlgo?.Oid());
            WriteOptional(p, "digestAlgo", parameters.DigestAlgo?.Oid());
            p.WriteBoolean("detachedData", parameters.DetachedData);
            p.WriteBoolean("includeCert", parameters.IncludeCert);
            p.WriteBoolean("includeTime", parameters.IncludeTime);
            p.WriteBoolean("includeContentTS", parameters.IncludeContentTS);
            if (parameters.SigPolicyId is not null)
            {
                p.WriteStartObject("signaturePolicy");
                p.WriteString("sigPolicyId", parameters.SigPolicyId);
                p.WriteEndObject();
            }
            p.WriteEndObject();

            WriteSignOptions(p, parameters.IgnoreCertStatus, parameters.CheckTrustedRoot, parameters.RevocationFreshness);

            p.WriteStartArray("dataTbs");
            for (int i = 0; i < sources.Count; i++)
            {
                p.WriteStartObject();
                p.WriteString("id", i.ToString());
                WriteData(p, sources[i]);
                p.WriteBoolean("isDigest", sources[i].IsDigest);
                WriteOptional(p, "type", sources[i].ContentType);
                WriteAttributes(p, "signedAttributes", sources[i].SignedAttributes);
                WriteAttributes(p, "unsignedAttributes", sources[i].UnsignedAttributes);
                p.WriteEndObject();
            }
            p.WriteEndArray();
        }), jsonCtx.SignResult);

        if (result.Signatures.Count != sources.Count)
            throw UnexpectedResponse();
        result.Signatures.Sort((a, b) => int.Parse(a.Id).CompareTo(int.Parse(b.Id)));
        return result;
    }

    private static void WriteSignOptions(Utf8JsonWriter p, bool ignoreCertStatus, bool checkTrustedRoot, uint? revocationFreshness)
    {
        p.WriteStartObject("options");
        if (ignoreCertStatus)
            p.WriteBoolean("ignoreCertStatus", true);
        if (checkTrustedRoot)
            p.WriteBoolean("checkTrustedRoot", true);
        if (revocationFreshness is not null)
            p.WriteNumber("revocationFreshness", revocationFreshness.Value);
        p.WriteEndObject();
    }

    /// <param name="algo">the signature algorithm; null - the library takes it by the key</param>
    /// <param name="checkTrustedRoot">the chain of the signer certificate must end in a trusted root (with the certificate status check)</param>
    public List<byte[]> Sign(List<byte[]> datas, SignAlgo? algo, SignatureFormat signFormat, bool detachedData, bool includeCert = true, bool ignoreCertStatus = false, bool isDigest = false, bool checkTrustedRoot = false)
    {
        return SignForBytes(datas.Select(data => new SignSource() { Bytes = data, IsDigest = isDigest }), algo, signFormat, detachedData, includeCert, ignoreCertStatus, checkTrustedRoot);
    }

    /// <summary>
    /// Detached signatures of files in one SIGN call; the library reads the files in blocks.
    /// Returns the signatures in the order of the files; nothing is written to disk
    /// </summary>
    public List<byte[]> SignFilesDetached(string[] files, SignAlgo? algo, SignatureFormat signFormat, bool includeCert = true, bool ignoreCertStatus = false, bool checkTrustedRoot = false)
    {
        return SignForBytes(files.Select(file => new SignSource() { File = file }), algo, signFormat, true, includeCert, ignoreCertStatus, checkTrustedRoot);
    }

    /// <summary>
    /// Detached signatures of files or content in memory in one SIGN call.
    /// Returns the signatures in the order of the sources; nothing is written to disk
    /// </summary>
    public List<byte[]> SignDetached(IReadOnlyList<SignSource> sources, SignAlgo? algo, SignatureFormat signFormat, bool includeCert = true, bool ignoreCertStatus = false, bool checkTrustedRoot = false)
    {
        return SignForBytes(sources, algo, signFormat, true, includeCert, ignoreCertStatus, checkTrustedRoot);
    }

    private List<byte[]> SignForBytes(IEnumerable<SignSource> sources, SignAlgo? algo, SignatureFormat signFormat, bool detachedData, bool includeCert, bool ignoreCertStatus, bool checkTrustedRoot)
    {
        return Sign(sources.ToList(), new SignParams()
        {
            SignAlgo = algo,
            SignatureFormat = signFormat,
            DetachedData = detachedData,
            IncludeCert = includeCert,
            IgnoreCertStatus = ignoreCertStatus,
            CheckTrustedRoot = checkTrustedRoot
        }).Signatures.Select(signature => signature.Bytes).ToList();
    }
}
