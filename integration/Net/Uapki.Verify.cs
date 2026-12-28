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

using System.Globalization;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using UapkiNet.JsonConverters;

namespace UapkiNet;

public partial class Uapki
{
    public class SignaturePolicy
    {
        public string SigPolicyId { get; init; } = string.Empty;
    }

    public class TimeStampInfo
    {
        [JsonPropertyName("genTime")]
        public string GenTimeRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public DateTime GenTime => ConvertUtcTimeToDateTime(GenTimeRaw);

        public string PolicyId { get; init; } = string.Empty;

        [JsonPropertyName("hashAlgo")]
        public string HashAlgoOid { get; init; } = string.Empty;

        [JsonPropertyName("hashedMessage")]
        public string HashedMessageRaw { get; init; } = string.Empty;

        public string StatusDigest { get; init; } = string.Empty;
        public string StatusSignature { get; init; } = string.Empty;
        /// <summary>
        /// Status of the certificate of the TSA at the time of the time-stamp: "VALID" - the time-stamp is used, "INVALID",
        /// "INDETERMINATE" - it is not used. null - not validated: the validation type STRUCT or a time-stamp that is not
        /// valid itself
        /// </summary>
        public string? StatusCertificate { get; init; }
        public string SignerCertId { get; init; } = string.Empty;
    }

    public class HashInfo
    {
        [JsonPropertyName("hashAlgo")]
        public string? HashAlgoOid { get; init; }
        public string? HashAlgoParams { get; init; }
        public byte[]? HashValue { get; init; }
    }

    public class CertRefInfo
    {
        public HashInfo? CertHash { get; init; }
        public DistinguishedName? Issuer { get; init; }
        public string? SerialNumber { get; init; }
        public string? Status { get; init; }
    }

    public class CrlIdentifier
    {
        public DistinguishedName? CrlIssuer { get; init; }

        [JsonPropertyName("crlIssuedTime")]
        public string CrlIssuedTimeRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public  DateTime CrlIssuedTime => ConvertUtcTimeToDateTime(CrlIssuedTimeRaw);

        [JsonPropertyName("crlNumber")]
        public string? CrlNumberRaw { get; init; }

        [JsonIgnore]
        public  BigInteger? CrlNumber => ParseCrlNumber(CrlNumberRaw);
    }

    public class CrlId
    {
        public HashInfo? CrlHash { get; init; }
        public CrlIdentifier? CrlIdentifier { get; init; }
    }

    [JsonConverter(typeof(KeyIdOrDistinguishedNameConverter))]
    public class OcspResponderIdentifier
    {
        public string? IdByKeyId { get; init; }
        public DistinguishedName? IdByName { get; init; }
    }

    public class OcspIdentifier
    {
        public OcspResponderIdentifier ResponderId { get; init; } = new OcspResponderIdentifier();

        [JsonPropertyName("producedAt")]
        public string ProducedAtRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public DateTime ProducedAt => ConvertUtcTimeToDateTime(ProducedAtRaw);
    }

    public class OcspId
    {
        public OcspIdentifier OcspIdentifier { get; init; } = new OcspIdentifier();
        public HashInfo? OcspHash { get; init; }
    }

    public class RevocationRefInfo
    {
        public List<CrlId>? CrlIds { get; init; }
        public List<OcspId>? OcspIds { get; init; }
        /// <summary>References of another kind</summary>
        public AttributeInfo? OtherRev { get; init; }
    }

    /// <summary>
    /// The CRL that tells the status of a certificate of the chain
    /// </summary>
    public class ChainCrlInfo
    {
        public string CrlId { get; init; } = string.Empty;
        /// <summary>The name of the issuer of the CRL</summary>
        [JsonPropertyName("CN")]
        public string CN { get; init; } = string.Empty;
        public string? IssuerCertId { get; init; }
        public string StatusSignature { get; init; } = string.Empty;
        /// <summary>"GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"</summary>
        public string Status { get; init; } = string.Empty;
        public string? RevocationReason { get; init; }

        [JsonPropertyName("thisUpdate")]
        public string ThisUpdateRaw { get; init; } = string.Empty;
        [JsonPropertyName("nextUpdate")]
        public string NextUpdateRaw { get; init; } = string.Empty;
        [JsonPropertyName("revocationTime")]
        public string? RevocationTimeRaw { get; init; }
        [JsonPropertyName("crlNumber")]
        public string? CrlNumberRaw { get; init; }
        [JsonPropertyName("deltaCrlIndicator")]
        public string? DeltaCrlIndicatorRaw { get; init; }

        [JsonIgnore]
        public DateTime ThisUpdate => ConvertUtcTimeToDateTime(ThisUpdateRaw);
        [JsonIgnore]
        public DateTime NextUpdate => ConvertUtcTimeToDateTime(NextUpdateRaw);
        [JsonIgnore]
        public DateTime? RevocationTime => RevocationTimeRaw != null ? ConvertUtcTimeToDateTime(RevocationTimeRaw) : null;
        [JsonIgnore]
        public BigInteger? CrlNumber => ParseCrlNumber(CrlNumberRaw);
        [JsonIgnore]
        public BigInteger? DeltaCrlIndicator => ParseCrlNumber(DeltaCrlIndicatorRaw);
    }

    /// <summary>
    /// The OCSP response that tells the status of a certificate of the chain
    /// </summary>
    public class ChainOcspInfo
    {
        /// <summary>Where the response is from: "SIGNATURE", "CACHE"...</summary>
        public string Source { get; init; } = string.Empty;
        public string ResponseStatus { get; init; } = string.Empty;
        public string StatusSignature { get; init; } = string.Empty;
        /// <summary>The certificate that signs the response</summary>
        public string? SignerCertId { get; init; }
        /// <summary>The responder is recognized by a trusted list, not by the key of the CA</summary>
        public bool ResponderByTrustList { get; init; }
        /// <summary>The responder is not authorized for the CA of the certificate</summary>
        public bool ResponderNotAuthorized { get; init; }
        /// <summary>"GOOD", "REVOKED", "UNKNOWN" or "UNDEFINED"</summary>
        public string Status { get; init; } = string.Empty;
        public string? RevocationReason { get; init; }

        [JsonPropertyName("producedAt")]
        public string ProducedAtRaw { get; init; } = string.Empty;
        [JsonPropertyName("thisUpdate")]
        public string ThisUpdateRaw { get; init; } = string.Empty;
        [JsonPropertyName("nextUpdate")]
        public string? NextUpdateRaw { get; init; }
        [JsonPropertyName("revocationTime")]
        public string? RevocationTimeRaw { get; init; }

        [JsonIgnore]
        public DateTime ProducedAt => ConvertUtcTimeToDateTime(ProducedAtRaw);
        [JsonIgnore]
        public DateTime ThisUpdate => ConvertUtcTimeToDateTime(ThisUpdateRaw);
        [JsonIgnore]
        public DateTime? NextUpdate => NextUpdateRaw != null ? ConvertUtcTimeToDateTime(NextUpdateRaw) : null;
        [JsonIgnore]
        public DateTime? RevocationTime => RevocationTimeRaw != null ? ConvertUtcTimeToDateTime(RevocationTimeRaw) : null;
    }

    public class CertChainInfo
    {
        public string SubjectCertId { get; init; } = string.Empty;
        [JsonPropertyName("CN")]
        public string CN { get; init; } = string.Empty;
        public string Entity { get; init; } = string.Empty;
        public string Source { get; init; } = string.Empty;
        public Validity Validity { get; init; } = new Validity();
        public bool Expired { get; init; }
        public bool SelfSigned { get; init; }
        public bool Trusted { get; init; }
        public string IssuerCertId { get; init; } = string.Empty;
        public string StatusSignature { get; init; } = string.Empty;
        public string StatusValidation { get; init; } = string.Empty;
        /// <summary>What the status of the certificate is known by; null - not used</summary>
        [JsonPropertyName("validateByCRL")]
        public ChainCrlInfo? ValidateByCrl { get; init; }
        [JsonPropertyName("validateByOCSP")]
        public ChainOcspInfo? ValidateByOcsp { get; init; }
    }

    public class ExpectedCertInfo
    {
        public string Entity { get; init; } = string.Empty;
        public DistinguishedName? Issuer { get; init; }
        public string? SerialNumber { get; init; }
        /// <summary>The name of the issuer (DER)</summary>
        public byte[]? IssuerBytes { get; init; }
        public string? KeyId { get; init; }
        /// <summary>The certificate of an OCSP responder: the name or the key identifier of the responder</summary>
        public OcspResponderIdentifier? ResponderId { get; init; }
    }

    public class CrlFullInfo
    {
        public string CrlNumber { get; init; } = string.Empty;

        [JsonPropertyName("thisUpdate")]
        public string ThisUpdateRaw { get; init; } = string.Empty;

        [JsonPropertyName("nextUpdate")]
        public string NextUpdateRaw { get; init; } = string.Empty;
    }

    public class ExpectedCrlInfo
    {
        public string AuthorityKeyId { get; init; } = string.Empty;
        public DistinguishedName? Issuer { get; init; }
        public string? Url { get; init; }
        public CrlFullInfo? Full { get; init; }
    }

    public class SignatureData
    {
        public string SignerCertId { get; init; } = string.Empty;
        public Certificate? SignerCertInfo { get; set; }
        public string SignatureFormat { get; init; } = string.Empty;
        public string Status { get; init; } = string.Empty;
        public bool ValidSignatures { get; init; }
        public bool ValidDigests { get; init; }
        [JsonPropertyName("bestSignatureTime")]
        public string BestSignatureTimeRaw { get; init; } = string.Empty;

        [JsonIgnore]
        public  DateTime BestSignatureTime => ConvertUtcTimeToDateTime(BestSignatureTimeRaw);

        [JsonPropertyName("signAlgo")]
        public string SignAlgoOid { get; init; } = string.Empty;

        [JsonIgnore]
        public  SignAlgo SignAlgo => SignAlgoOid.ToSignAlgo();

        [JsonPropertyName("digestAlgo")]
        public string DigestAlgoOid { get; init; } = string.Empty;

        public string StatusSignature { get; init; } = string.Empty;
        public string StatusMessageDigest { get; init; } = string.Empty;

        [JsonPropertyName("signingTime")]
        public string? SigningTimeRaw { get; init; }
        [JsonIgnore]
        public  DateTime? SigningTime => SigningTimeRaw != null ? ConvertUtcTimeToDateTime(SigningTimeRaw) : null;

        public SignaturePolicy? SignaturePolicy { get; init; }
        public string StatusEssCert { get; init; } = string.Empty;
        /// <summary>The content time-stamp, of several valid ones - the latest</summary>
        public TimeStampInfo? ContentTS { get; init; }
        /// <summary>All the content time-stamps, if there is more than one</summary>
        public List<TimeStampInfo>? ContentTimeStamps { get; init; }
        /// <summary>The signature time-stamp, of several valid ones - the earliest</summary>
        public TimeStampInfo? SignatureTS { get; init; }
        /// <summary>All the signature time-stamps, if there is more than one</summary>
        public List<TimeStampInfo>? SignatureTimeStamps { get; init; }
        public TimeStampInfo? ArchiveTS { get; init; }
        /// <summary>All the archive time-stamps (re-archiving), if there is more than one; ArchiveTS is the first</summary>
        public List<TimeStampInfo>? ArchiveTimeStamps { get; init; }
        public string? StatusCertificateRefs { get; init; }
        public List<CertRefInfo>? CertificateRefs { get; init; }
        public List<string>? CertValues { get; init; }
        public List<RevocationRefInfo>? RevocationRefs { get; init; }
        public List<AttributeInfo>? SignedAttributes { get; init; }
        public List<AttributeInfo>? UnsignedAttributes { get; init; }
        /// <summary>XAdES: what is signed</summary>
        public List<XadesReference>? References { get; init; }
        public List<CertChainInfo>? CertificateChain { get; init; }
        public List<ExpectedCertInfo>? ExpectedCerts { get; init; }
        public List<ExpectedCrlInfo>? ExpectedCrls { get; init; }
        public List<string>? Warnings { get; init; }

        /// <summary>The report on this signature is not complete: the error; null - complete</summary>
        public string? ReportError { get; init; }
    }

    public class ContentInfo
    {
        public string Type { get; init; } = string.Empty;
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
    }

    public class ValidationResult
    {
        public ContentInfo? Content { get; init; }
        public List<string>? CertIds { get; init; }
        public List<SignatureData>? SignatureInfos { get; init; }
    }

    private class SignedData
    {
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        public byte[]? Content { get; init; }
        public string? File { get; init; }
        // Content in the memory of this process: address (hex, big-endian) and size
        public string? Ptr { get; init; }
        public ulong? Size { get; init; }
        // Content is the hash of the data (AUGMENT_CMS, VERIFY)
        public bool? IsDigest { get; init; }
        // OID of its algorithm (VERIFY)
        public string? DigestAlgo { get; init; }
    }

    /// <summary>
    /// The options of the VERIFY method; a property that is null is not sent (the default of the library)
    /// </summary>
    public class ValidationOptions
    {
        /// <summary>"FULL", "CHAIN", "STRUCT"</summary>
        public string? ValidationType { get; init; }
        /// <summary>Use CRLs only (by default as "validationByCrl" of INIT)</summary>
        public bool? OnlyCrl { get; init; }
        /// <summary>Verify one signer (the first index is 0); null - all signers</summary>
        public int? VerifySignerInfoIndex { get; init; }
        /// <summary>A certificate with an unknown critical extension is unusable (RFC 5280, 4.2); default false</summary>
        public bool? CheckCriticalExtensions { get; init; }
        /// <summary>The CAs remove the expired certificates from the revocation data (RFC 5280, 3.3): data issued after
        /// a certificate expired does not prove it is not revoked; default false</summary>
        public bool? CaRemovesExpiredCerts { get; init; }
    }

    private class VerifyParams
    {
        public SignedData? Signature { get; init; }
        public ValidationOptions? Options {get; init; }
        public bool? ReturnContent { get; init; }
    }

    public ValidationResult Verify(byte[] signature, byte[]? content, string validationType = "FULL")
    {
        return Verify(signature, content, new ValidationOptions() { ValidationType = validationType });
    }

    /// <summary>
    /// Verifies a signature with all the options of the VERIFY method
    /// </summary>
    /// <param name="isDigest">content is the hash of the data</param>
    /// <param name="returnContent">the result has the content of the signature; null - the default of the library</param>
    /// <param name="digestAlgo">the algorithm of the hash with isDigest; null - by its length</param>
    public ValidationResult Verify(byte[] signature, byte[]? content, ValidationOptions options, bool isDigest = false, bool? returnContent = null,
        HashAlgo? digestAlgo = null)
    {
        return VerifyRequest(new VerifyParams()
        {
            Signature = new SignedData() { Bytes = signature, Content = content, IsDigest = isDigest ? true : null, DigestAlgo = digestAlgo?.Oid() },
            Options = options,
            ReturnContent = returnContent
        });
    }

    /// <summary>
    /// Verifies a signature without encapsulated content against content in the memory of this process.
    /// The library hashes the content in place: no copies, no base64. One VERIFY call; the content is not returned
    /// </summary>
    public ValidationResult Verify(byte[] signature, IntPtr content, ulong contentSize, string validationType = "FULL")
    {
        return Verify(signature, content, contentSize, new ValidationOptions() { ValidationType = validationType });
    }

    /// <summary>
    /// Verifies a signature without encapsulated content against content in the memory of this process,
    /// with all the options of the VERIFY method
    /// </summary>
    public ValidationResult Verify(byte[] signature, IntPtr content, ulong contentSize, ValidationOptions options)
    {
        return VerifyRequest(new VerifyParams()
        {
            Signature = new SignedData() { Bytes = signature, Ptr = AddressHex(content), Size = contentSize },
            Options = options,
            ReturnContent = false
        });
    }

    /// <summary>
    /// Verifies a detached signature against a content file; the library reads the file in blocks.
    /// One VERIFY call; nothing is written to disk
    /// </summary>
    public ValidationResult VerifyDetached(byte[] signature, string contentFile, string validationType = "FULL")
    {
        return VerifyDetached(signature, contentFile, new ValidationOptions() { ValidationType = validationType });
    }

    /// <summary>
    /// Verifies a detached signature against a content file, with all the options of the VERIFY method
    /// </summary>
    public ValidationResult VerifyDetached(byte[] signature, string contentFile, ValidationOptions options)
    {
        return VerifyRequest(new VerifyParams()
        {
            Signature = new SignedData() { Bytes = signature, File = contentFile },
            Options = options,
            ReturnContent = false
        });
    }

    private ValidationResult VerifyRequest(VerifyParams parameters)
    {
        return CallVerify(Request("VERIFY", parameters, jsonCtx.VerifyParams));
    }

    private ValidationResult CallVerify(string request)
    {
        using var response = JsonDocument.Parse(Process(request));
        var result = ResultOf(response, jsonCtx.ValidationResult);
        //  With a report on the signatures the error is only that they are not valid: the report tells it
        if (result?.SignatureInfos is null)
            ThrowOnError(response);
        return result ?? throw UnexpectedResponse();
    }

    private class RawVerifyResult
    {
        public string StatusSignature { get; init; } = string.Empty;
    }

    /// <summary>
    /// Verifies the value of a signature (the format RAW: no CMS) by the public key of the signer. data.IsDigest -
    /// Bytes is the hash of the data. digestAlgo - for RSASSA-PSS only: its hash, null - SHA-256.
    /// The result is "VALID", "INVALID" or "FAILED" (not verified)
    /// </summary>
    public string VerifyRaw(SignSource data, byte[] signature, SignAlgo signAlgo, SignerPublicKey signerKey, HashAlgo? digestAlgo = null)
    {
        return Call(Request("VERIFY", p =>
        {
            p.WriteStartObject("signature");
            p.WriteBase64String("bytes", signature);
            if (data.Bytes is not null)
                p.WriteBase64String("content", data.Bytes);
            else
                WriteData(p, data);
            p.WriteBoolean("isDigest", data.IsDigest);
            p.WriteEndObject();
            p.WriteStartObject("signParams");
            p.WriteString("signAlgo", signAlgo.Oid());
            WriteOptional(p, "digestAlgo", digestAlgo?.Oid());
            p.WriteEndObject();
            WriteSignerPublicKey(p, signerKey);
        }), jsonCtx.RawVerifyResult).StatusSignature;
    }
}
