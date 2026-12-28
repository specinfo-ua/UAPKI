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

using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace UapkiNet;

public partial class Uapki
{
    private static readonly JsonWriterOptions requestWriterOpts = new JsonWriterOptions
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>
    /// Запит без параметрів: {"method":"..."}
    /// </summary>
    private static string Request(string method)
    {
        return BuildRequest(method, null);
    }

    /// <summary>
    /// Запит з параметрами, які записує writeParameters: {"method":"...","parameters":{...}}
    /// </summary>
    private static string Request(string method, Action<Utf8JsonWriter> writeParameters)
    {
        return BuildRequest(method, writer =>
        {
            writer.WriteStartObject();
            writeParameters(writer);
            writer.WriteEndObject();
        });
    }

    /// <summary>
    /// Запит з параметрами-об'єктом, серіалізованим за typeInfo: {"method":"...","parameters":{...}}
    /// </summary>
    private static string Request<T>(string method, T parameters, JsonTypeInfo<T> typeInfo)
    {
        return BuildRequest(method, writer => JsonSerializer.Serialize(writer, parameters, typeInfo));
    }

    private static string BuildRequest(string method, Action<Utf8JsonWriter>? writeParameters)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, requestWriterOpts))
        {
            writer.WriteStartObject();
            writer.WriteString("method", method);
            if (writeParameters is not null)
            {
                writer.WritePropertyName("parameters");
                writeParameters(writer);
            }
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    /// <summary>
    /// Що бібліотека повідомляє про помилку, крім її коду
    /// </summary>
    [JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Skip)]
    public class ErrorDetails
    {
        /// <summary>Сертифікати, яких бракує</summary>
        public List<ExpectedCertInfo>? ExpectedCerts { get; init; }
        /// <summary>СВС, яких бракує</summary>
        public List<ExpectedCrlInfo>? ExpectedCrls { get; init; }
        /// <summary>ADD_TRUST_LIST: чому список не прийнято</summary>
        public string? Detail { get; init; }
        /// <summary>ADD_TRUST_LIST: помилка розбору XML і номер октету, на якому вона виявлена</summary>
        public string? XmlError { get; init; }
        public long? XmlErrorOffset { get; init; }
    }

    //  Відповідь бібліотеки: {"errorCode":0,"method":"...","result":{...}}
    private static int ErrorCodeOf(JsonDocument response)
    {
        return response.RootElement.GetProperty("errorCode").GetInt32();
    }

    private static T? ResultOf<T>(JsonDocument response, JsonTypeInfo<T> typeInfo) where T : class
    {
        return response.RootElement.TryGetProperty("result", out var result) ? result.Deserialize(typeInfo) : null;
    }

    private static UapkiException UnexpectedResponse()
    {
        return new UapkiException(0x2001, "INTERNAL_ERROR");
    }

    private static void ThrowOnError(JsonDocument response)
    {
        int error = ErrorCodeOf(response);
        if (error == 0) return;

        var name = response.RootElement.TryGetProperty("error", out var text) ? text.GetString() : null;
        throw new UapkiException(error, name, ResultOf(response, jsonCtx.ErrorDetails));
    }

    /// <summary>
    /// Виконує запит, результат якого не потрібен; помилка бібліотеки - UapkiException
    /// </summary>
    private void Call(string request)
    {
        using var response = JsonDocument.Parse(Process(request));
        ThrowOnError(response);
    }

    /// <summary>
    /// Виконує запит і повертає поле result відповіді; помилка бібліотеки - UapkiException
    /// </summary>
    private T Call<T>(string request, JsonTypeInfo<T> typeInfo) where T : class
    {
        using var response = JsonDocument.Parse(Process(request));
        ThrowOnError(response);
        return ResultOf(response, typeInfo) ?? throw UnexpectedResponse();
    }

    /// <summary>
    /// Виконує двопрохідний метод і повертає поле "step1" або "step2" результату
    /// </summary>
    private T CallTwoPass<T>(string request, string step, JsonTypeInfo<T> typeInfo) where T : class
    {
        using var response = JsonDocument.Parse(Process(request));
        ThrowOnError(response);
        return response.RootElement.GetProperty("result").GetProperty(step).Deserialize(typeInfo) ?? throw UnexpectedResponse();
    }

    private class BytesOnly
    {
        public byte[]? Bytes { get; init; }
    }

    /// <summary>
    /// Виконує запит, результат якого - поле bytes
    /// </summary>
    private byte[] CallForBytes(string request)
    {
        return Call(request, jsonCtx.BytesOnly).Bytes ?? throw UnexpectedResponse();
    }

    /// <summary>
    /// Дані для методу: Bytes, файл File (бібліотека читає його частинами) або пам'ять цього процесу - Ptr і Size.
    /// Пам'ять має залишатися доступною до завершення виклику
    /// </summary>
    public class DataSource
    {
        public byte[]? Bytes { get; init; }
        public string? File { get; init; }
        public IntPtr Ptr { get; init; }
        public ulong Size { get; init; }
    }

    //  Адреса в пам'яті цього процесу: поле ptr запиту
    private static string AddressHex(IntPtr ptr)
    {
        var address = (ulong)ptr.ToInt64();
        return IntPtr.Size == 8 ? address.ToString("X16") : ((uint)address).ToString("X8");
    }

    private static void WriteData(Utf8JsonWriter p, DataSource data)
    {
        if (data.Bytes is not null)
            p.WriteBase64String("bytes", data.Bytes);
        else if (data.File is not null)
            p.WriteString("file", data.File);
        else
        {
            p.WriteString("ptr", AddressHex(data.Ptr));
            p.WriteNumber("size", data.Size);
        }
    }

    //  Час у запитах бібліотеки - UTC
    private static string? TimeString(DateTime? time)
    {
        return time?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss");
    }

    //  Необов'язкові поля запиту: null не записується
    private static void WriteOptional(Utf8JsonWriter p, string name, string? value)
    {
        if (value is not null) p.WriteString(name, value);
    }

    private static void WriteOptional(Utf8JsonWriter p, string name, byte[]? value)
    {
        if (value is not null) p.WriteBase64String(name, value);
    }

    private static void WriteOptional(Utf8JsonWriter p, string name, bool? value)
    {
        if (value is not null) p.WriteBoolean(name, value.Value);
    }

    private static void WriteOptional(Utf8JsonWriter p, string name, int? value)
    {
        if (value is not null) p.WriteNumber(name, value.Value);
    }

    private static void WriteStrings(Utf8JsonWriter p, string name, IEnumerable<string>? values)
    {
        if (values is null) return;
        p.WriteStartArray(name);
        foreach (var value in values)
            p.WriteStringValue(value);
        p.WriteEndArray();
    }

    private static void WriteBytesArray(Utf8JsonWriter p, string name, IEnumerable<byte[]>? values)
    {
        if (values is null) return;
        p.WriteStartArray(name);
        foreach (var value in values)
            p.WriteBase64StringValue(value);
        p.WriteEndArray();
    }

    private static void WriteAttributes(Utf8JsonWriter p, string name, IEnumerable<AttributeInfo>? attributes)
    {
        if (attributes is null) return;
        p.WriteStartArray(name);
        foreach (var attribute in attributes)
        {
            p.WriteStartObject();
            p.WriteString("type", attribute.Type);
            WriteOptional(p, "bytes", attribute.Bytes);
            p.WriteEndObject();
        }
        p.WriteEndArray();
    }
}
