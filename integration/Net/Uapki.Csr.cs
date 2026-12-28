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

namespace UapkiNet;

public partial class Uapki
{
    /// <summary>
    /// Параметри запиту на сертифікат (метод GET_CSR); null - як вирішить бібліотека
    /// </summary>
    public class CsrParams
    {
        public SignAlgo? SignAlgo { get; init; }
        /// <summary>Параметри алгоритму підпису (DER)</summary>
        public byte[]? SignAlgoParams { get; init; }
        /// <summary>Опис власника ключа (DER-кодований Name); null - порожній</summary>
        public byte[]? Subject { get; init; }
        /// <summary>Розширення, які запитуються для сертифіката (DER-кодовані Extensions)</summary>
        public byte[]? Extensions { get; init; }
        /// <summary>Запит формує бібліотека, навіть якщо сховище ключів уміє сформувати його саме</summary>
        public bool? IgnoreProviderGetCsr { get; init; }
    }

    /// <summary>
    /// Запит на сертифікат (PKCS #10) для вибраного ключа
    /// </summary>
    public byte[] GetCsr(CsrParams parameters)
    {
        return CallForBytes(Request("GET_CSR", p =>
        {
            WriteOptional(p, "signAlgo", parameters.SignAlgo?.Oid());
            WriteOptional(p, "signAlgoParams", parameters.SignAlgoParams);
            WriteOptional(p, "subject", parameters.Subject);
            WriteOptional(p, "attributes", parameters.Extensions);
            WriteOptional(p, "ignoreProviderGetCsr", parameters.IgnoreProviderGetCsr);
        }));
    }

    public byte[] GetCsr(SignAlgo? signAlgo = null)
    {
        return GetCsr(new CsrParams() { SignAlgo = signAlgo });
    }

    public class ExtensionRequest
    {
        public string[]? ExtendedKeyUsage { get; set; }
        public string? SubjectKeyIdentifier { get; set; }
        /// <summary>Атестація ключа (DER)</summary>
        public byte[]? PkaBytes { get; set; }
        public Extension[]? Extensions { get; set; }
    }

    public class VerifyCsrInfo
    {
        public int Version { get; set; }
        public DistinguishedName? Subject { get; set; }
        public List<AttributeInfo>? Attributes { get; set; }
        public string? KeyId { get; set; }
        public string? KeyId2 { get; set; }
        public string? StatusSignature { get; set; }
        public SignatureInfo? SignatureInfo { get; set; }
        public SubjectPublicKeyInfo? SubjectPublicKeyInfo { get; set; }
        public ExtensionRequest? ExtensionRequest { get; set; }
    }

    public VerifyCsrInfo VerifyCsr(byte[] csr)
    {
        return Call(Request("VERIFY_CSR", p => p.WriteBase64String("bytes", csr)), jsonCtx.VerifyCsrInfo);
    }
}
