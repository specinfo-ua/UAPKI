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

using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace UapkiNet;

public partial class Uapki
{
    private static  JsonSerializerOptions jsonOpts = new JsonSerializerOptions
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false
    };

    private static  Json jsonCtx = new Json(jsonOpts);

    [JsonSerializable(typeof(ErrorDetails))]
    [JsonSerializable(typeof(BytesOnly))]
    [JsonSerializable(typeof(Config))]
    [JsonSerializable(typeof(InitResponse))]
    [JsonSerializable(typeof(VersionInfo))]
    [JsonSerializable(typeof(SelfTestResult))]
    [JsonSerializable(typeof(CmProviders))]
    [JsonSerializable(typeof(KeyStoragesList))]
    [JsonSerializable(typeof(KeyStorage))]
    [JsonSerializable(typeof(KeyStorageInfo))]
    [JsonSerializable(typeof(OpenKeyStorageParams))]
    [JsonSerializable(typeof(OpenKeyStorageLoginParams))]
    [JsonSerializable(typeof(OpenKeyStorageRequest))]
    [JsonSerializable(typeof(KeysList))]
    [JsonSerializable(typeof(Key))]
    [JsonSerializable(typeof(KeyId))]
    [JsonSerializable(typeof(KeyState))]
    [JsonSerializable(typeof(ExportedKey))]
    [JsonSerializable(typeof(Certificate))]
    [JsonSerializable(typeof(ListCertsParams))]
    [JsonSerializable(typeof(CertsList))]
    [JsonSerializable(typeof(CertsAddParams))]
    [JsonSerializable(typeof(AddedCerts))]
    [JsonSerializable(typeof(CertsSearchParams))]
    [JsonSerializable(typeof(FoundCerts))]
    [JsonSerializable(typeof(CertRemoveParams))]
    [JsonSerializable(typeof(CertVerifyParams))]
    [JsonSerializable(typeof(CertValidation))]
    [JsonSerializable(typeof(ValidateByOcspInfo))]
    [JsonSerializable(typeof(CrlInfo))]
    [JsonSerializable(typeof(CrlsList))]
    [JsonSerializable(typeof(AddedCrl))]
    [JsonSerializable(typeof(TrustListInfo))]
    [JsonSerializable(typeof(TrustListsInfo))]
    [JsonSerializable(typeof(DigestInfo))]
    [JsonSerializable(typeof(VerifyCsrInfo))]
    [JsonSerializable(typeof(SignResult))]
    [JsonSerializable(typeof(VerifyParams))]
    [JsonSerializable(typeof(ValidationResult))]
    [JsonSerializable(typeof(ValidationOptions))]
    [JsonSerializable(typeof(RawVerifyResult))]
    [JsonSerializable(typeof(EtsiVerifyParams))]
    [JsonSerializable(typeof(EtsiValidationResult))]
    [JsonSerializable(typeof(ValidationPolicy))]
    [JsonSerializable(typeof(AugmentParams))]
    [JsonSerializable(typeof(AugmentOptions))]
    [JsonSerializable(typeof(AugmentResult))]
    [JsonSerializable(typeof(ModifyCmsParameters))]
    [JsonSerializable(typeof(ModifyCmsResult))]
    [JsonSerializable(typeof(TwoPassTbs))]
    [JsonSerializable(typeof(XadesStep1))]
    [JsonSerializable(typeof(XadesSignature))]
    [JsonSerializable(typeof(XadesSignaturesList))]
    [JsonSerializable(typeof(EncryptResult))]
    [JsonSerializable(typeof(DecryptedData))]
    [JsonSerializable(typeof(Asn1DecodeResult))]
    [JsonSerializable(typeof(Asn1EncodeResult))]
    private partial class Json : JsonSerializerContext
    {
    }
}
