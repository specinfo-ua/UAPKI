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
    public enum XadesPackaging
    {
        /// <summary>The signature is inside the signed XML document</summary>
        Enveloped,
        /// <summary>The data are inside the signature</summary>
        Enveloping,
        /// <summary>The data are apart from the signature</summary>
        Detached
    }

    /// <summary>
    /// Data of an XAdES signature: to sign, or of a detached signature
    /// </summary>
    public class XadesData : DataSource
    {
        /// <summary>The URI of detached data in the signature; it may be omitted if the data are the only ones</summary>
        public string? Uri { get; init; }
        public string? MimeType { get; init; }
        /// <summary>Bytes is the hash of the data (detached data only)</summary>
        public bool IsDigest { get; init; }
        /// <summary>Verification: the algorithm of the hash with IsDigest; null - by its length</summary>
        public HashAlgo? DigestAlgo { get; init; }
    }

    /// <summary>
    /// The policy of a signature: its identifier (OID) and the hash of its document
    /// </summary>
    public class XadesSignaturePolicy
    {
        public string SigPolicyId { get; init; } = string.Empty;
        /// <summary>The algorithm of the hash DigestValue. It has no default value</summary>
        public HashAlgo? DigestAlgo { get; init; }
        public byte[] DigestValue { get; init; } = Array.Empty<byte>();
    }

    public class XadesSignParams
    {
        /// <summary>The signature algorithm; null - SIGN takes it by the key. BUILD_XADES_2PASS has no default value</summary>
        public SignAlgo? SignAlgo { get; init; }
        /// <summary>XAdES_B_B, XAdES_B_T, XAdES_B_LT or XAdES_B_LTA</summary>
        public SignatureFormat SignatureFormat { get; init; } = SignatureFormat.XAdES_B_B;
        public XadesPackaging Packaging { get; init; }
        /// <summary>The hash of the data; null - the hash of the signature algorithm</summary>
        public HashAlgo? DigestAlgo { get; init; }
        /// <summary>Enveloped: false - other persons may sign the document too; true - the transform enveloped-signature,
        /// a signature added later breaks this one</summary>
        public bool EnvelopedSignatureTransform { get; init; }
        /// <summary>Add a time-stamp of the data</summary>
        public bool IncludeContentTS { get; init; }
        public XadesSignaturePolicy? SignaturePolicy { get; init; }
        /// <summary>Do not check the status of the signer certificate (XAdES_B_B and XAdES_B_T)</summary>
        public bool IgnoreCertStatus { get; init; }
        /// <summary>The chain of the signer certificate must end in a trusted root (with the certificate status check)</summary>
        public bool CheckTrustedRoot { get; init; }
        /// <summary>SignXades and BuildXadesStep2: freshness of the data on the status of the certificates for the time of the
        /// signature time-stamp obtained in the call (XAdES_B_B - for the time of the call), seconds 0-86400, as
        /// SignParams.RevocationFreshness; null - not checked</summary>
        public uint? RevocationFreshness { get; init; }
        /// <summary>BuildXadesStep1 only: the signing time; null - the time of this computer</summary>
        public DateTime? SigningTime { get; init; }
    }

    /// <summary>
    /// A signed document: the document with the signature inside it or, for a detached signature, the signature
    /// </summary>
    public class XadesSignature
    {
        /// <summary>The number of the document in the request</summary>
        public string? Id { get; init; }
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        /// <summary>The attribute Id of the signature</summary>
        public string SignatureId { get; init; } = string.Empty;
        /// <summary>SignXades: the hash algorithm of the signature and the certificate of the signer</summary>
        [JsonIgnore]
        public string? DigestAlgoOid { get; internal set; }
        [JsonIgnore]
        public string? SignerCertId { get; internal set; }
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

    /// <summary>
    /// The result of the first pass of BUILD_XADES_2PASS
    /// </summary>
    public class XadesStep1
    {
        /// <summary>The document with the signature without its value</summary>
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        public string SignatureId { get; init; } = string.Empty;
        /// <summary>The data to sign: ds:SignedInfo in the canonical form</summary>
        public byte[] SignedInfo { get; init; } = Array.Empty<byte>();
        /// <summary>The hash of SignedInfo by the algorithm of the signature</summary>
        public byte[] DigestBytes { get; init; } = Array.Empty<byte>();
        [JsonPropertyName("digestAlgo")]
        public string DigestAlgoOid { get; init; } = string.Empty;

        [JsonPropertyName("signingTime")]
        public string SigningTimeRaw { get; init; } = string.Empty;
        [JsonPropertyName("contentTimeStamp")]
        public string? ContentTimeStampRaw { get; init; }

        [JsonIgnore]
        public DateTime SigningTime => ConvertUtcTimeToDateTime(SigningTimeRaw);
        [JsonIgnore]
        public DateTime? ContentTimeStamp => ContentTimeStampRaw != null ? ConvertUtcTimeToDateTime(ContentTimeStampRaw) : null;
    }

    /// <summary>
    /// What an XAdES signature signs (VERIFY): the document, an element of it or external data
    /// </summary>
    public class XadesReference
    {
        public string? Uri { get; init; }
        /// <summary>
        /// "DOCUMENT", "ELEMENT" or "EXTERNAL"; "NONE" - the transforms leave nothing of the document, it is not signed
        /// </summary>
        public string Scope { get; init; } = string.Empty;
        /// <summary>The name of the signed element (ELEMENT)</summary>
        public string? Element { get; init; }
        public string? Type { get; init; }
        public string? MimeType { get; init; }
        public string? Description { get; init; }
        [JsonPropertyName("digestAlgo")]
        public string DigestAlgoOid { get; init; } = string.Empty;
        public byte[]? DigestValue { get; init; }
        public string Status { get; init; } = string.Empty;
        /// <summary>The data are named by a signed ds:Manifest, not by the signature itself</summary>
        public bool InManifest { get; init; }
        /// <summary>The signed octets, after the transforms (not for external data)</summary>
        public byte[]? Bytes { get; init; }
        /// <summary>Instead of Bytes: the index of the item of References (the first one is 0) that has the same data</summary>
        public int? SameDataAs { get; init; }
    }

    private class XadesSignaturesList
    {
        public string? DigestAlgo { get; init; }
        public string? SignerCertId { get; init; }
        public List<XadesSignature> Signatures { get; init; } = new List<XadesSignature>();
    }

    private static void WriteXadesData(Utf8JsonWriter p, IReadOnlyList<XadesData>? data)
    {
        if (data is null)
            return;
        p.WriteStartArray("references");
        foreach (var it in data)
        {
            p.WriteStartObject();
            WriteData(p, it);
            WriteOptional(p, "uri", it.Uri);
            WriteOptional(p, "mimeType", it.MimeType);
            if (it.IsDigest)
                p.WriteBoolean("isDigest", true);
            WriteOptional(p, "digestAlgo", it.DigestAlgo?.Oid());
            p.WriteEndObject();
        }
        p.WriteEndArray();
    }

    private static void WriteXadesSignParams(Utf8JsonWriter p, XadesSignParams parameters)
    {
        WriteOptional(p, "signAlgo", parameters.SignAlgo?.Oid());
        p.WriteString("packaging", parameters.Packaging.ToString().ToUpperInvariant());
        WriteOptional(p, "digestAlgo", parameters.DigestAlgo?.Oid());
        if (parameters.EnvelopedSignatureTransform)
            p.WriteBoolean("envelopedSignatureTransform", true);
        if (parameters.IncludeContentTS)
            p.WriteBoolean("includeContentTS", true);
        if (parameters.SignaturePolicy is not null)
        {
            p.WriteStartObject("signaturePolicy");
            p.WriteString("sigPolicyId", parameters.SignaturePolicy.SigPolicyId);
            WriteOptional(p, "digestAlgo", parameters.SignaturePolicy.DigestAlgo?.Oid());
            p.WriteBase64String("digestValue", parameters.SignaturePolicy.DigestValue);
            p.WriteEndObject();
        }
    }

    private static string XadesFormatString(SignatureFormat format)
    {
        return format switch
        {
            SignatureFormat.XAdES_B_B => "XAdES-B-B",
            SignatureFormat.XAdES_B_T => "XAdES-B-T",
            SignatureFormat.XAdES_B_LT => "XAdES-B-LT",
            SignatureFormat.XAdES_B_LTA => "XAdES-B-LTA",
            _ => throw new ArgumentException("XAdES-B-B, XAdES-B-T, XAdES-B-LT or XAdES-B-LTA", nameof(format))
        };
    }

    /// <summary>
    /// An XAdES signature by the selected key (method SIGN): one signature of all the data. Enveloped - one XML document
    /// </summary>
    public XadesSignature SignXades(IReadOnlyList<XadesData> data, XadesSignParams parameters)
    {
        string cmd = Request("SIGN", p =>
        {
            p.WriteStartObject("signParams");
            p.WriteString("signatureFormat", XadesFormatString(parameters.SignatureFormat));
            WriteXadesSignParams(p, parameters);
            p.WriteEndObject();
            WriteSignOptions(p, parameters.IgnoreCertStatus, parameters.CheckTrustedRoot, parameters.RevocationFreshness);
            p.WriteStartArray("dataTbs");
            p.WriteStartObject();
            p.WriteString("id", "0");
            WriteXadesData(p, data);
            p.WriteEndObject();
            p.WriteEndArray();
        });

        var result = Call(cmd, jsonCtx.XadesSignaturesList);
        var signature = result.Signatures.FirstOrDefault() ?? throw UnexpectedResponse();
        signature.DigestAlgoOid = result.DigestAlgo;
        signature.SignerCertId = result.SignerCertId;
        return signature;
    }

    public XadesSignature SignXades(byte[] data, XadesSignParams parameters)
    {
        return SignXades(new[] { new XadesData() { Bytes = data } }, parameters);
    }

    /// <summary>
    /// The first pass of an XAdES signature made in two passes (BUILD_XADES_2PASS, step1): what the key signs.
    /// certId - the signer certificate in the cache. SignatureFormat and the options of the parameters are for the second pass
    /// </summary>
    public XadesStep1 BuildXadesStep1(string certId, IReadOnlyList<XadesData> data, XadesSignParams parameters)
    {
        string cmd = Request("BUILD_XADES_2PASS", p =>
        {
            p.WriteStartObject("step1");
            p.WriteString("certId", certId);
            WriteXadesSignParams(p, parameters);
            WriteOptional(p, "signingTime", TimeString(parameters.SigningTime));
            WriteXadesData(p, data);
            p.WriteEndObject();
        });

        return CallTwoPass(cmd, "step1", jsonCtx.XadesStep1);
    }

    /// <summary>
    /// The second pass (BUILD_XADES_2PASS, step2): the value of the signature (ECDSA - DER) is verified and set, then the
    /// time-stamps and the validation data of SignatureFormat are added. data - as in the first pass
    /// </summary>
    public XadesSignature BuildXadesStep2(XadesStep1 step1, byte[] signature, IReadOnlyList<XadesData> data, XadesSignParams parameters)
    {
        string cmd = Request("BUILD_XADES_2PASS", p =>
        {
            p.WriteStartObject("step2");
            p.WriteString("signatureFormat", XadesFormatString(parameters.SignatureFormat));
            p.WriteBase64String("bytes", step1.Bytes);
            p.WriteString("signatureId", step1.SignatureId);
            p.WriteBase64String("signBytes", signature);
            if (parameters.Packaging == XadesPackaging.Detached)
                WriteXadesData(p, data);
            WriteSignOptions(p, parameters.IgnoreCertStatus, parameters.CheckTrustedRoot, parameters.RevocationFreshness);
            p.WriteEndObject();
        });

        return CallTwoPass(cmd, "step2", jsonCtx.XadesSignature);
    }

    /// <summary>
    /// Verifies the XAdES signatures of a document (method VERIFY). data - of a detached signature with several
    /// references: each with its Uri. A document without external data is verified by Verify too
    /// </summary>
    /// <param name="returnContent">the result has the signed octets (XadesReference.Bytes); null - the default of the library</param>
    public ValidationResult VerifyXades(byte[] document, IReadOnlyList<XadesData>? data, ValidationOptions? options = null, bool? returnContent = null)
    {
        string cmd = Request("VERIFY", p =>
        {
            p.WriteStartObject("signature");
            p.WriteBase64String("bytes", document);
            WriteXadesData(p, data);
            p.WriteEndObject();
            if (options is not null)
            {
                p.WritePropertyName("options");
                JsonSerializer.Serialize(p, options, jsonCtx.ValidationOptions);
            }
            WriteOptional(p, "returnContent", returnContent);
        });

        return CallVerify(cmd);
    }

    private EtsiValidationResult VerifyXadesEtsiRequest(byte[] document, IReadOnlyList<XadesData>? data, string? policyName, ValidationPolicy? policy, int? signerInfoIndex)
    {
        string cmd = Request("VERIFY", p =>
        {
            p.WriteStartObject("signature");
            p.WriteBase64String("bytes", document);
            WriteXadesData(p, data);
            p.WriteEndObject();
            p.WritePropertyName("options");
            JsonSerializer.Serialize(p, NewEtsiOptions(policyName, policy, signerInfoIndex), jsonCtx.EtsiOptions);
            WriteOptional(p, "returnContent", EtsiReturnContent);
        });

        return Call(cmd, jsonCtx.EtsiValidationResult);
    }

    /// <summary>
    /// Validates the XAdES signatures of a document with the validation type "FULL-ETSI" and a predefined policy, see VerifyEtsi.
    /// data - of a detached signature, see VerifyXades. A document without external data is validated by VerifyEtsi too
    /// </summary>
    public EtsiValidationResult VerifyXadesEtsi(byte[] document, IReadOnlyList<XadesData>? data, string? policyName = null, int? signerInfoIndex = null)
    {
        return VerifyXadesEtsiRequest(document, data, policyName, null, signerInfoIndex);
    }

    /// <summary>
    /// Validates the XAdES signatures of a document with the validation type "FULL-ETSI" and a policy given by values
    /// </summary>
    public EtsiValidationResult VerifyXadesEtsi(byte[] document, IReadOnlyList<XadesData>? data, ValidationPolicy policy, int? signerInfoIndex = null)
    {
        return VerifyXadesEtsiRequest(document, data, null, policy, signerInfoIndex);
    }

    /// <summary>
    /// Augments an XAdES signature to XAdES_B_T, XAdES_B_LT or XAdES_B_LTA (method AUGMENT_XADES). data - of a detached
    /// signature. If the validation does not give TOTAL-VALID, the result has no Bytes, its ErrorCode is NOT_ALLOWED and
    /// SignatureInfos explain why
    /// </summary>
    public AugmentResult AugmentXades(byte[] document, IReadOnlyList<XadesData>? data, SignatureFormat format,
        AugmentOptions? options = null, int? signerInfoIndex = null)
    {
        string cmd = Request("AUGMENT_XADES", p =>
        {
            p.WriteString("signatureFormat", XadesFormatString(format));
            p.WriteStartObject("signature");
            p.WriteBase64String("bytes", document);
            WriteXadesData(p, data);
            p.WriteEndObject();
            if (signerInfoIndex is not null)
                p.WriteNumber("signerInfoIndex", signerInfoIndex.Value);
            if (options is not null)
            {
                p.WritePropertyName("options");
                JsonSerializer.Serialize(p, options, jsonCtx.AugmentOptions);
            }
        });

        return CallAugment(cmd);
    }
}
