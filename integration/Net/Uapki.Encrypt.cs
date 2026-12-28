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
    /// Що зашифрувати: Bytes, файл або пам'ять цього процесу
    /// </summary>
    public class ContentToEncrypt : DataSource
    {
        /// <summary>Тип даних (OID); null - дані (1.2.840.113549.1.7.1)</summary>
        public string? Type { get; init; }
        /// <summary>Алгоритм шифрування (OID); null - вибирає бібліотека за ключем першого отримувача</summary>
        public string? EncryptionAlgo { get; init; }
        /// <summary>Параметри алгоритму шифрування (DER); null - випадкові значення</summary>
        public byte[]? EncryptionAlgoParams { get; init; }
        /// <summary>Ключ шифрування даних; null - випадковий</summary>
        public byte[]? DataEncryptionKey { get; init; }
    }

    /// <summary>
    /// Отримувач зашифрованих даних. Алгоритми (OID), яких не задано, вибирає бібліотека за ключем отримувача
    /// </summary>
    public class EncryptRecipient
    {
        /// <summary>Сертифікат отримувача в кеші</summary>
        public string CertId { get; init; } = string.Empty;
        /// <summary>Функція формування ключа</summary>
        public string? KdfAlgo { get; init; }
        /// <summary>Захист ключа шифрування даних</summary>
        public string? KeyWrapAlgo { get; init; }
        /// <summary>RSA: RSAES-OAEP або RSAES-PKCS1-v1_5</summary>
        public string? KeyEncryptionAlgo { get; init; }
        /// <summary>RSAES-OAEP: алгоритм гешування; null - SHA-256</summary>
        public HashAlgo? DigestAlgo { get; init; }
    }

    /// <summary>
    /// Куди бібліотека записує результат: файл (наявний замінюється) або пам'ять цього процесу - Ptr і Size
    /// </summary>
    public class DataOutput
    {
        public string? File { get; init; }
        public IntPtr Ptr { get; init; }
        public ulong Size { get; init; }
    }

    private static void WriteOutput(Utf8JsonWriter p, DataOutput? output)
    {
        if (output is null) return;
        p.WriteStartObject("output");
        WriteData(p, new DataSource() { File = output.File, Ptr = output.Ptr, Size = output.Size });
        p.WriteEndObject();
    }

    public class EncryptParams
    {
        public ContentToEncrypt Content { get; init; } = new ContentToEncrypt();
        public List<EncryptRecipient> Recipients { get; init; } = new List<EncryptRecipient>();
        /// <summary>Сертифікати відправника в кеші, які додаються до зашифрованих даних</summary>
        public List<string>? OriginatorCertIds { get; init; }
        /// <summary>Незахищені атрибути; Bytes - значення в DER</summary>
        public List<AttributeInfo>? UnprotectedAttrs { get; init; }
        /// <summary>null - результат у полі Bytes</summary>
        public DataOutput? Output { get; init; }
    }

    public class EncryptResult
    {
        /// <summary>Зашифровані дані (CMS EnvelopedData); null, якщо їх записано в EncryptParams.Output</summary>
        public byte[]? Bytes { get; init; }
        /// <summary>Скільки октетів записано в EncryptParams.Output</summary>
        public ulong? Size { get; init; }
    }

    /// <summary>
    /// Зашифровує дані для отримувачів (метод ENCRYPT)
    /// </summary>
    public EncryptResult Encrypt(EncryptParams parameters)
    {
        CheckInit();

        return Call(Request("ENCRYPT", p =>
        {
            p.WriteStartObject("content");
            WriteData(p, parameters.Content);
            WriteOptional(p, "type", parameters.Content.Type);
            WriteOptional(p, "encryptionAlgo", parameters.Content.EncryptionAlgo);
            WriteOptional(p, "encryptionAlgoParams", parameters.Content.EncryptionAlgoParams);
            WriteOptional(p, "dataEncryptionKey", parameters.Content.DataEncryptionKey);
            p.WriteEndObject();

            p.WriteStartArray("recipientInfos");
            foreach (var recipient in parameters.Recipients)
            {
                p.WriteStartObject();
                p.WriteString("certId", recipient.CertId);
                WriteOptional(p, "kdfAlgo", recipient.KdfAlgo);
                WriteOptional(p, "keyWrapAlgo", recipient.KeyWrapAlgo);
                WriteOptional(p, "keyEncryptionAlgo", recipient.KeyEncryptionAlgo);
                WriteOptional(p, "digestAlgo", recipient.DigestAlgo?.Oid());
                p.WriteEndObject();
            }
            p.WriteEndArray();

            WriteStrings(p, "originatorCertIds", parameters.OriginatorCertIds);
            WriteAttributes(p, "unprotectedAttrs", parameters.UnprotectedAttrs);
            WriteOutput(p, parameters.Output);
        }), jsonCtx.EncryptResult);
    }

    // ГОСТ 28147 з kdf ГОСТ 34.311: encryptionAlgo = "1.2.804.2.1.1.1.1.1.1.3", kdfAlgo = "1.2.804.2.1.1.1.1.3.4"
    // Калина-256 з kdf Купина-256: encryptionAlgo = "1.2.804.2.1.1.1.1.1.3.3.2", kdfAlgo = "1.2.804.2.1.1.1.1.3.7"
    // Без kdfAlgo його вибирає бібліотека за ключем кожного отримувача, тож ключі отримувачів можуть бути різних алгоритмів
    public byte[] Encrypt(byte[] plain, List<string> recipientsCerts, string encryptionAlgo = "1.2.804.2.1.1.1.1.1.3.3.2", string? kdfAlgo = null)
    {
        return Encrypt(new EncryptParams()
        {
            Content = new ContentToEncrypt() { Bytes = plain, EncryptionAlgo = encryptionAlgo },
            Recipients = recipientsCerts.Select(certId => new EncryptRecipient() { CertId = certId, KdfAlgo = kdfAlgo }).ToList()
        }).Bytes ?? throw UnexpectedResponse();
    }

    public class DecryptedContent
    {
        /// <summary>null, якщо дані записано в output або не розшифровано</summary>
        public byte[]? Bytes { get; init; }
        /// <summary>Скільки октетів записано в output</summary>
        public ulong? Size { get; init; }
        public string Type { get; init; } = string.Empty;
    }

    /// <summary>
    /// Зашифровані дані, їхній алгоритм (OID) і параметри
    /// </summary>
    public class EncryptedContent
    {
        /// <summary>Лише з DecryptOptions.ReturnEncryptedContent</summary>
        public byte[]? Bytes { get; init; }
        public string? Algorithm { get; init; }
        public byte[]? Parameters { get; init; }
        /// <summary>Лише з DecryptOptions.ReturnEncryptionKey</summary>
        public byte[]? DataEncryptionKey { get; init; }
    }

    /// <summary>
    /// Ключ отримувача: за видавцем і серійним номером сертифіката або за ідентифікатором ключа
    /// </summary>
    public class RecipientKey
    {
        public DistinguishedName? Issuer { get; init; }
        /// <summary>Ім'я видавця (DER)</summary>
        public byte[]? IssuerBytes { get; init; }
        public string? SerialNumber { get; init; }
        public string? KeyId { get; init; }
        /// <summary>Сертифікат отримувача, якщо він є в кеші</summary>
        public string? CertId { get; init; }
    }

    public class DecryptedData
    {
        public DecryptedContent Content { get; init; } = new DecryptedContent();
        public EncryptedContent? EncryptedContent { get; init; }
        public List<RecipientKey>? RecipientKeys { get; init; }
        /// <summary>Ключ, яким дані розшифровано</summary>
        public string? RecipientKeyId { get; init; }
        /// <summary>Сертифікати відправника в зашифрованих даних</summary>
        public List<string>? OriginatorCertIds { get; init; }
        public string? OriginatorCertId { get; init; }
        public List<AttributeInfo>? UnprotectedAttrs { get; init; }
        /// <summary>Сертифікати, яких бракує</summary>
        public List<ExpectedCertInfo>? ExpectedCerts { get; init; }
    }

    public class DecryptOptions
    {
        /// <summary>Не розшифровувати, лише розібрати: кому і яким алгоритмом зашифровано. Ключ не потрібен</summary>
        public bool NoDecrypt { get; init; }
        public bool ReturnEncryptedContent { get; init; }
        public bool ReturnEncryptionKey { get; init; }
    }

    /// <summary>
    /// Розшифровує дані вибраним ключем (метод DECRYPT). output - куди записати розшифроване; null - у Content.Bytes.
    /// Якщо бракує сертифіката, він є в Details винятку
    /// </summary>
    public DecryptedData Decrypt(DataSource envelope, DecryptOptions? options = null, DataOutput? output = null)
    {
        if (options?.NoDecrypt == true)
            CheckInit();
        else
            CheckStorage();

        return Call(Request("DECRYPT", p =>
        {
            WriteData(p, envelope);
            WriteOutput(p, output);
            if (options is not null)
            {
                p.WriteStartObject("options");
                p.WriteBoolean("noDecrypt", options.NoDecrypt);
                p.WriteBoolean("returnEncryptedContent", options.ReturnEncryptedContent);
                p.WriteBoolean("returnEncryptionKey", options.ReturnEncryptionKey);
                p.WriteEndObject();
            }
        }), jsonCtx.DecryptedData);
    }

    public DecryptedData Decrypt(byte[] bytes)
    {
        return Decrypt(new DataSource() { Bytes = bytes });
    }
}
