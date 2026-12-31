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
using UapkiNet.Polyfil;

namespace UapkiNet;

public partial class Uapki
{
    /// <summary>
    /// Дані першого проходу двопрохідного методу: що підписувати і, якщо задано алгоритм гешування, геш цих даних
    /// </summary>
    public class TwoPassTbs
    {
        /// <summary>Дані, що підписуються (signedAttributes або CertificationRequestInfo)</summary>
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        /// <summary>Геш поля Bytes; null, якщо алгоритм гешування не задано</summary>
        public byte[]? DigestBytes { get; init; }
        /// <summary>Тип контенту (BUILD_CMS_2PASS)</summary>
        public string? ContentType { get; init; }

        [JsonPropertyName("signingTime")]
        public string? SigningTimeRaw { get; init; }

        /// <summary>Час підпису в підписаних атрибутах (BUILD_CMS_2PASS); null, якщо його не додано</summary>
        [JsonIgnore]
        public DateTime? SigningTime => SigningTimeRaw != null ? ConvertUtcTimeToDateTime(SigningTimeRaw) : null;
    }

    /// <summary>
    /// Параметри першого проходу BUILD_CMS_2PASS
    /// </summary>
    public class CmsStep1Params
    {
        /// <summary>Алгоритм гешування: ним обчислено MessageDigest і ним гешуються підписані атрибути. Обов'язковий:
        /// значення за замовчуванням немає</summary>
        public HashAlgo? DigestAlgo { get; init; }
        /// <summary>Параметри алгоритму гешування (DER)</summary>
        public byte[]? DigestAlgoParams { get; init; }
        /// <summary>Геш повідомлення (контенту)</summary>
        public byte[] MessageDigest { get; init; } = Array.Empty<byte>();
        /// <summary>Тип контенту; null - дані (1.2.840.113549.1.7.1)</summary>
        public string? ContentType { get; init; }
        /// <summary>Додати час хосту (signingTime)</summary>
        public bool IncludeTime { get; init; }
        /// <summary>Додати цей час підпису замість часу хосту</summary>
        public DateTime? SigningTime { get; init; }
        /// <summary>Сертифікат підписувача в кеші сертифікатів; для CAdES обов'язковий</summary>
        public string? CertId { get; init; }
        /// <summary>Додати атрибут signingCertificateV2 (обов'язковий для CAdES)</summary>
        public bool IncludeSigningCert { get; init; }
        /// <summary>Додати позначку часу від даних</summary>
        public bool IncludeContentTS { get; init; }
        /// <summary>Додаткові підписані атрибути; Bytes - значення в DER</summary>
        public List<AttributeInfo>? SignedAttributes { get; init; }
    }

    /// <summary>
    /// Параметри другого проходу BUILD_CMS_2PASS
    /// </summary>
    public class CmsStep2Params
    {
        /// <summary>Підписані атрибути з першого проходу</summary>
        public byte[] SignedAttributes { get; init; } = Array.Empty<byte>();
        public SignatureFormat SignatureFormat { get; init; } = SignatureFormat.CAdES_BES;
        /// <summary>Алгоритм підпису, яким обчислено Signature. Обов'язковий: значення за замовчуванням немає</summary>
        public SignAlgo? SignAlgo { get; init; }
        /// <summary>Параметри алгоритму підпису (DER)</summary>
        public byte[]? SignAlgoParams { get; init; }
        /// <summary>Значення підпису підписаних атрибутів у кодуванні алгоритму (ECDSA - DER)</summary>
        public byte[] Signature { get; init; } = Array.Empty<byte>();
        /// <summary>Алгоритм гешування першого проходу. Обов'язковий: значення за замовчуванням немає</summary>
        public HashAlgo? DigestAlgo { get; init; }
        /// <summary>Параметри алгоритму гешування (DER)</summary>
        public byte[]? DigestAlgoParams { get; init; }
        /// <summary>Сертифікат підписувача в кеші сертифікатів; для CAdES обов'язковий</summary>
        public string? CertId { get; init; }
        /// <summary>Ідентифікатор ключа; лише для CMS без CertId</summary>
        public string? KeyId { get; init; }
        /// <summary>Контент, якщо підпис не від'єднаний</summary>
        public byte[]? Content { get; init; }
        /// <summary>Додаткові непідписані атрибути; Bytes - значення в DER</summary>
        public List<AttributeInfo>? UnsignedAttributes { get; init; }
        public bool IncludeCert { get; init; }
        public bool IgnoreCertStatus { get; init; }
        public bool CheckTrustedRoot { get; init; }
        /// <summary>Свіжість даних про статус сертифікатів на час позначки часу підпису, яку отримує другий прохід (без
        /// позначки - на час виклику), секунди 0-86400, як SignParams.RevocationFreshness; null - не перевіряється</summary>
        public uint? RevocationFreshness { get; init; }
    }

    /// <summary>
    /// Параметри першого проходу BUILD_CSR_2PASS
    /// </summary>
    public class CsrStep1Params
    {
        /// <summary>Опис власника ключа (DER-кодований Name); null - порожній</summary>
        public byte[]? Subject { get; init; }
        /// <summary>Відкритий ключ цілком (DER-кодований SubjectPublicKeyInfo); тоді Algorithm, Parameters і PublicKey не потрібні</summary>
        public byte[]? SubjectPublicKeyInfo { get; init; }
        /// <summary>Алгоритм відкритого ключа</summary>
        public string Algorithm { get; init; } = string.Empty;
        /// <summary>Параметри алгоритму відкритого ключа (DER)</summary>
        public byte[]? Parameters { get; init; }
        /// <summary>Значення відкритого ключа (вміст BIT STRING)</summary>
        public byte[] PublicKey { get; init; } = Array.Empty<byte>();
        /// <summary>Ідентифікатор ключа для розширення subjectKeyIdentifier</summary>
        public byte[]? SubjectKeyIdentifier { get; init; }
        public string[]? ExtendedKeyUsage { get; init; }
        /// <summary>Атестат особистого ключа</summary>
        public byte[]? KeyAttestation { get; init; }
        /// <summary>Інші розширення: ExtnId, Critical і ExtnValue (DER)</summary>
        public List<Extension>? Extensions { get; init; }
        /// <summary>Алгоритм гешування: якщо задано, перший прохід повертає і геш даних</summary>
        public HashAlgo? DigestAlgo { get; init; }
    }

    /// <summary>
    /// Перший прохід двопрохідного підпису PKCS#7 (BUILD_CMS_2PASS, step1): підписані атрибути і їхній геш
    /// </summary>
    public TwoPassTbs BuildCmsStep1(CmsStep1Params parameters)
    {
        CheckInit();

        return CallTwoPass(Request("BUILD_CMS_2PASS", p =>
        {
            p.WriteStartObject("step1");
            WriteOptional(p, "digestAlgo", parameters.DigestAlgo?.Oid());
            WriteOptional(p, "digestAlgoParams", parameters.DigestAlgoParams);
            WriteOptional(p, "contentType", parameters.ContentType);
            p.WriteBase64String("messageDigest", parameters.MessageDigest);
            p.WriteBoolean("includeTime", parameters.IncludeTime);
            WriteOptional(p, "signingTime", TimeString(parameters.SigningTime));
            WriteOptional(p, "certId", parameters.CertId);
            p.WriteBoolean("includeSigningCert", parameters.IncludeSigningCert);
            p.WriteBoolean("includeContentTS", parameters.IncludeContentTS);
            WriteAttributes(p, "signedAttributes", parameters.SignedAttributes);
            p.WriteEndObject();
        }), "step1", jsonCtx.TwoPassTbs);
    }

    /// <summary>
    /// Другий прохід двопрохідного підпису PKCS#7 (BUILD_CMS_2PASS, step2): готовий підпис і зауваження до нього
    /// </summary>
    public SignedDocument BuildCmsStep2(CmsStep2Params parameters)
    {
        CheckInit();

        return CallTwoPass(Request("BUILD_CMS_2PASS", p =>
        {
            p.WriteStartObject("step2");
            p.WriteBase64String("bytes", parameters.SignedAttributes);
            p.WriteString("signatureFormat", SignatureFormatString(parameters.SignatureFormat));
            WriteOptional(p, "signAlgo", parameters.SignAlgo?.Oid());
            WriteOptional(p, "signAlgoParams", parameters.SignAlgoParams);
            p.WriteBase64String("signBytes", parameters.Signature);
            WriteOptional(p, "digestAlgo", parameters.DigestAlgo?.Oid());
            WriteOptional(p, "digestAlgoParams", parameters.DigestAlgoParams);
            WriteOptional(p, "certId", parameters.CertId);
            WriteOptional(p, "keyId", parameters.KeyId);
            WriteOptional(p, "contentBytes", parameters.Content);
            WriteAttributes(p, "unsignedAttributes", parameters.UnsignedAttributes);
            p.WriteBoolean("includeCert", parameters.IncludeCert);
            WriteSignOptions(p, parameters.IgnoreCertStatus, parameters.CheckTrustedRoot, parameters.RevocationFreshness);
            p.WriteEndObject();
        }), "step2", jsonCtx.SignedDocument);
    }

    /// <summary>
    /// Перший прохід двопрохідного запиту на сертифікат (BUILD_CSR_2PASS, step1): CertificationRequestInfo і його геш
    /// </summary>
    public TwoPassTbs BuildCsrStep1(CsrStep1Params parameters)
    {
        return CallTwoPass(Request("BUILD_CSR_2PASS", p =>
        {
            p.WriteStartObject("step1");
            WriteOptional(p, "subject", parameters.Subject);
            p.WriteStartObject("subjectPublicKeyInfo");
            if (parameters.SubjectPublicKeyInfo is not null)
                p.WriteBase64String("bytes", parameters.SubjectPublicKeyInfo);
            else
            {
                p.WriteString("algorithm", parameters.Algorithm);
                WriteOptional(p, "parameters", parameters.Parameters);
                p.WriteBase64String("publicKey", parameters.PublicKey);
            }
            p.WriteEndObject();
            p.WriteStartObject("extensionRequest");
            WriteOptional(p, "subjectKeyIdentifier", parameters.SubjectKeyIdentifier is null ? null : Hex.ToHexString(parameters.SubjectKeyIdentifier));
            WriteStrings(p, "extendedKeyUsage", parameters.ExtendedKeyUsage);
            WriteOptional(p, "pkaBytes", parameters.KeyAttestation);
            if (parameters.Extensions is not null)
            {
                p.WriteStartArray("extensions");
                foreach (var extension in parameters.Extensions)
                {
                    p.WriteStartObject();
                    p.WriteString("extnId", extension.ExtnId);
                    p.WriteBoolean("critical", extension.Critical ?? false);
                    p.WriteBase64String("extnValue", extension.ExtnValue);
                    p.WriteEndObject();
                }
                p.WriteEndArray();
            }
            p.WriteEndObject();
            WriteOptional(p, "digestAlgo", parameters.DigestAlgo?.Oid());
            p.WriteEndObject();
        }), "step1", jsonCtx.TwoPassTbs);
    }

    /// <summary>
    /// Другий прохід двопрохідного запиту на сертифікат (BUILD_CSR_2PASS, step2): готовий запит
    /// </summary>
    /// <param name="signAlgoParams">параметри алгоритму підпису (DER)</param>
    public byte[] BuildCsrStep2(byte[] certificationRequestInfo, SignAlgo signAlgo, byte[] signature, byte[]? signAlgoParams = null)
    {
        return CallTwoPass(Request("BUILD_CSR_2PASS", p =>
        {
            p.WriteStartObject("step2");
            p.WriteBase64String("bytes", certificationRequestInfo);
            p.WriteString("signAlgo", signAlgo.Oid());
            WriteOptional(p, "signAlgoParams", signAlgoParams);
            p.WriteBase64String("signBytes", signature);
            p.WriteEndObject();
        }), "step2", jsonCtx.TwoPassTbs).Bytes;
    }
}
