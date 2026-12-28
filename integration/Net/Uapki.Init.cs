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
    public class CertCacheInfo
    {
        public uint CountTrustedCerts { get; init; }
        public uint CountCerts { get; init; }
    }

    public class CrlCacheInfo
    {
        public uint CountCrls { get; init; }
        public bool UseDeltaCrl { get; init; }
    }

    /// <summary>An address of a trusted list (Config.TrustListCache.TrustListUrls) and the last request to it</summary>
    public class TrustListUpdateInfo
    {
        public string Url { get; init; } = string.Empty;
        [JsonPropertyName("checkTime")]
        public string? CheckTimeRaw { get; init; }
        /// <summary>"UPDATED" - the list is downloaded and accepted, "NOT_MODIFIED" - the server has the list that is
        /// accepted, "FAILED" - no answer or the list of the answer is not accepted; null until the address is asked</summary>
        public string? State { get; init; }
        /// <summary>The error of "FAILED": CONNECTION_ERROR, HTTP_STATUS_NOT_OK or the error of ADD_TRUST_LIST</summary>
        public int ErrorCode { get; init; }
        public string? Error { get; init; }
        /// <summary>The trusted list accepted from this address; null until a list is accepted</summary>
        public string? ListId { get; init; }

        /// <summary>The time of the last request to the address, UTC; null until the address is asked</summary>
        [JsonIgnore]
        public DateTime? CheckTime => CheckTimeRaw != null ? ConvertUtcTimeToDateTime(CheckTimeRaw) : null;
    }

    public class TrustListCacheInfo
    {
        //  The lists of the directory: 0 without the directory
        public uint CountLists { get; init; }
        public uint CountRefusedLists { get; init; }
        /// <summary>The accepted lists whose next update time is passed</summary>
        public uint CountListsNextUpdatePassed { get; init; }
        /// <summary>The addresses of the trusted lists and the last request to each of them; null without the addresses</summary>
        public List<TrustListUpdateInfo>? Updates { get; init; }
    }

    /// <summary>A provider that is not loaded</summary>
    public class FailedCmProvider
    {
        public string Lib { get; init; } = string.Empty;
        public int ErrorCode { get; init; }
        public string Error { get; init; } = string.Empty;
    }

    public class CmProvidersInfo
    {
        /// <summary>How many providers INIT asks for</summary>
        public uint Requested { get; init; }
        public uint Loaded { get; init; }
        public List<FailedCmProvider> Failed { get; init; } = new List<FailedCmProvider>();
    }

    /// <summary>The result of INIT: the parameters the library works with</summary>
    public class InitResponse
    {
        public int CountCmProviders { get; init; }
        public CmProvidersInfo CmProviders { get; init; } = new CmProvidersInfo();
        public CertCacheInfo CertCache { get; init; } = new CertCacheInfo();
        public CrlCacheInfo CrlCache { get; init; } = new CrlCacheInfo();
        /// <summary>Present when the directory of trusted lists or their addresses are set</summary>
        public TrustListCacheInfo? TrustListCache { get; init; }
        public OcspParams? Ocsp { get; init; }
        public TspParams? Tsp { get; init; }
        public ProxyParams? Proxy { get; init; }
        public bool Offline { get; init; }
        public bool ValidationByCrl { get; init; }
        public uint TimeStampOrderTolerance { get; init; }
        public bool TrustListOcspResponders { get; init; }
        /// <summary>The name of the policy of Config.ValidationPolicy: ValidationPolicyName, "custom" - given by values</summary>
        public string ValidationPolicy { get; init; } = string.Empty;
    }

    private void CheckInit()
    {
        if (UapkiInfo is null)
            throw new UapkiException(0x1009, "NOT_INITIALIZED");
    }

    public string Init(Config parameters)
    {
        if (UapkiInfo is not null)
            return "{}";

        OpenedKeyStorage = null;
        SelectedKey = null;

        if (parameters.CertCache?.Path is not null)
            Directory.CreateDirectory(parameters.CertCache.Path);

        if (parameters.CrlCache?.Path is not null)
            Directory.CreateDirectory(parameters.CrlCache.Path!);

        if (parameters.TrustListCache?.Path is not null)
            Directory.CreateDirectory(parameters.TrustListCache.Path);

        string init_cmd = Request("INIT", parameters, jsonCtx.Config);

        var res = Process(init_cmd);
        UapkiInfo = new UapkiLibraryInfo(this, res);
        return res;
    }

    public string Init(string? config = null)
    {
        if (UapkiInfo is not null)
            return "{}";

        OpenedKeyStorage = null;
        SelectedKey = null;

        if (config is null || config == "")
            config = defaultConfig;

        var conf = JsonSerializer.Deserialize(config, jsonCtx.Config) ?? throw new UapkiException(0x1003, "INVALID_JSON_FORMAT");
        return Init(conf);
    }

    public void Deinit()
    {
        CheckInit();

        if (OpenedKeyStorage != null)
            CloseKeyStorage();

        Call(Request("DEINIT"));
        UapkiInfo = null;
    }
}
