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
    /// Відкритий ключ підписувача: сертифікат, ідентифікатор сертифіката в кеші або SubjectPublicKeyInfo - одне з трьох
    /// </summary>
    public class SignerPublicKey
    {
        public byte[]? Certificate { get; init; }
        public string? CertId { get; init; }
        /// <summary>SubjectPublicKeyInfo (DER)</summary>
        public byte[]? Spki { get; init; }
    }

    private static void WriteSignerPublicKey(Utf8JsonWriter p, SignerPublicKey key)
    {
        p.WriteStartObject("signerPubkey");
        WriteOptional(p, "certificate", key.Certificate);
        WriteOptional(p, "certId", key.CertId);
        WriteOptional(p, "spki", key.Spki);
        p.WriteEndObject();
    }

    public class DigestInfo
    {
        [JsonPropertyName("hashAlgo")]
        public string HashAlgoOid { get; init; } = string.Empty;
        [JsonPropertyName("signAlgo")]
        public string? SignAlgoOid { get; init; }
        public byte[] Bytes { get; init; } = Array.Empty<byte>();
        /// <summary>Bytes - не геш, а представлення повідомлення (mu) алгоритму ML-DSA</summary>
        public bool MessageRepresentative { get; init; }
    }

    /// <summary>
    /// Геш даних (метод DIGEST): за алгоритмом гешування hashAlgo або за алгоритмом підпису signAlgo.
    /// Для ML-DSA з signerKey результат - представлення повідомлення (mu), яке підписує ключ
    /// </summary>
    public DigestInfo Digest(DataSource data, HashAlgo? hashAlgo, SignAlgo? signAlgo = null, SignerPublicKey? signerKey = null)
    {
        return Call(Request("DIGEST", p =>
        {
            WriteOptional(p, "hashAlgo", hashAlgo?.Oid());
            WriteOptional(p, "signAlgo", signAlgo?.Oid());
            if (signerKey is not null)
                WriteSignerPublicKey(p, signerKey);
            WriteData(p, data);
        }), jsonCtx.DigestInfo);
    }

    public byte[] GetDigest(byte[] bytes, HashAlgo? hashAlgo, SignAlgo? signAlgo = null)
    {
        return Digest(new DataSource() { Bytes = bytes }, hashAlgo, signAlgo).Bytes;
    }

    public byte[] GetFileDigest(string file, HashAlgo? hashAlgo, SignAlgo? signAlgo = null)
    {
        return Digest(new DataSource() { File = file }, hashAlgo, signAlgo).Bytes;
    }
}
