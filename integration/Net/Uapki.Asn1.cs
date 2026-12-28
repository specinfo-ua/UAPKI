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

namespace UapkiNet;

public partial class Uapki
{
    /// <summary>
    /// Елемент ASN.1: його тип (Tag) і значення - одне з полів Value, Text, Boolean, Integer відповідно до типу
    /// </summary>
    public class Asn1Item
    {
        /// <summary>
        /// "BOOLEAN", "INTEGER", "BIT_STRING", "OCTET_STRING", "NULL", "OID", "ENUMERATED", "UTF8_STRING", "PRINTABLE_STRING",
        /// "IA5_STRING", "BMP_STRING", "UTC_TIME", "GENERALIZED_TIME", "SEQUENCE", "SET"; інший - десяткове число
        /// </summary>
        public string Tag { get; init; } = string.Empty;
        /// <summary>INTEGER, BIT_STRING, OCTET_STRING: октети значення</summary>
        public byte[]? Value { get; init; }
        /// <summary>OID, рядки, час ("yyyy-MM-dd HH:mm:ss", UTC)</summary>
        public string? Text { get; init; }
        public bool? Boolean { get; init; }
        /// <summary>ENUMERATED, невеликі INTEGER і BIT_STRING; час - мілісекунди від 1970-01-01</summary>
        public long? Integer { get; init; }
        /// <summary>Рядки: октети без перекодування; лише в результаті</summary>
        public byte[]? Bytes { get; init; }
        /// <summary>Елемент не розкодовано</summary>
        public bool Error { get; init; }
    }

    private class Asn1DecodedItem
    {
        public string? Id { get; init; }
        //  Рядок або число
        public JsonElement? Tag { get; init; }
        //  Рядок (текст або Base64), число або логічне значення
        public JsonElement? Value { get; init; }
        public long? Integer { get; init; }
        public byte[]? Bytes { get; init; }
        public bool Error { get; init; }
    }

    private class Asn1DecodeResult
    {
        public List<Asn1DecodedItem> Decoded { get; init; } = new List<Asn1DecodedItem>();
    }

    private class Asn1EncodedItem
    {
        public string? Id { get; init; }
        public byte[]? Bytes { get; init; }
        public bool Error { get; init; }
    }

    private class Asn1EncodeResult
    {
        public List<Asn1EncodedItem> Encoded { get; init; } = new List<Asn1EncodedItem>();
    }

    private static Asn1Item ToAsn1Item(Asn1DecodedItem item)
    {
        var tag = item.Tag?.ToString() ?? string.Empty;
        var kind = item.Value?.ValueKind;
        bool isOctets = tag == "INTEGER" || tag == "BIT_STRING" || tag == "OCTET_STRING";
        return new Asn1Item()
        {
            Tag = tag,
            Value = kind == JsonValueKind.String && isOctets ? item.Value!.Value.GetBytesFromBase64() : null,
            Text = kind == JsonValueKind.String && !isOctets ? item.Value!.Value.GetString() : null,
            Boolean = kind == JsonValueKind.True ? true : kind == JsonValueKind.False ? false : null,
            Integer = kind == JsonValueKind.Number ? item.Value!.Value.GetInt64() : item.Integer,
            Bytes = item.Bytes,
            Error = item.Error
        };
    }

    /// <summary>
    /// Розкодовує елементи ASN.1 (метод ASN1_DECODE); результат - у тому самому порядку
    /// </summary>
    public List<Asn1Item> Asn1Decode(IEnumerable<byte[]> encoded)
    {
        return Call(Request("ASN1_DECODE", p =>
        {
            p.WriteStartArray("items");
            foreach (var bytes in encoded)
            {
                p.WriteStartObject();
                p.WriteBase64String("bytes", bytes);
                p.WriteEndObject();
            }
            p.WriteEndArray();
        }), jsonCtx.Asn1DecodeResult).Decoded.Select(ToAsn1Item).ToList();
    }

    public Asn1Item Asn1Decode(byte[] encoded)
    {
        return Asn1Decode(new[] { encoded })[0];
    }

    /// <summary>
    /// Кодує елементи ASN.1 (метод ASN1_ENCODE) типів BOOLEAN, INTEGER, OCTET_STRING, NULL, OID, UTF8_STRING,
    /// PRINTABLE_STRING, IA5_STRING, UTC_TIME, GENERALIZED_TIME; результат - у тому самому порядку, null - не закодовано
    /// </summary>
    public List<byte[]?> Asn1Encode(IEnumerable<Asn1Item> items)
    {
        return Call(Request("ASN1_ENCODE", p =>
        {
            p.WriteStartArray("items");
            foreach (var item in items)
            {
                p.WriteStartObject();
                p.WriteString("tag", item.Tag);
                WriteOptional(p, "value", item.Value);
                WriteOptional(p, "value", item.Text);
                WriteOptional(p, "value", item.Boolean);
                if (item.Integer is not null)
                    p.WriteNumber("integer", item.Integer.Value);
                p.WriteEndObject();
            }
            p.WriteEndArray();
        }), jsonCtx.Asn1EncodeResult).Encoded.Select(it => it.Error ? null : it.Bytes).ToList();
    }

    public byte[] Asn1Encode(Asn1Item item)
    {
        return Asn1Encode(new[] { item })[0] ?? throw new UapkiException(0x1005, "INVALID_PARAMETER");
    }
}
