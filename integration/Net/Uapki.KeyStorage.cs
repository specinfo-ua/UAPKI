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
    public class KeyStorage
    {
        public string Id { get; init; } = string.Empty;
        public string Manufacturer { get; init; } = string.Empty;
        public string Model { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public string Serial { get; init; } = string.Empty;
        public string Label { get; init; } = string.Empty;
        public bool PasswordCountLow { get; init; } = false;
        public bool PasswordFinalTry { get; init; } = false;
        public bool PasswordLocked { get; init; } = false;
        public bool PasswordToBeChanged { get; init; } = false;
        public uint PasswordAttemptsLeft { get; init; } = 255;
        public uint PasswordMinLen { get; init; } = 6;
        public uint PasswordMaxLen { get; init; } = 64;

        //  What only a PKCS #11 token has (STORAGES, STORAGE_INFO)
        /// <summary>The PKCS #11 module of the token</summary>
        public string? Module { get; init; }
        /// <summary>The flags of the token (CK_TOKEN_INFO), hexadecimal</summary>
        public string? Flags { get; init; }
        public uint? MaxSessionCount { get; init; }
        public uint? SessionCount { get; init; }
        public uint? MaxRwSessionCount { get; init; }
        public uint? RwSessionCount { get; init; }
        public uint? TotalPublicMemory { get; init; }
        public uint? FreePublicMemory { get; init; }
        public uint? TotalPrivateMemory { get; init; }
        public uint? FreePrivateMemory { get; init; }
        public string? HardwareVersion { get; init; }
        public string? FirmwareVersion { get; init; }
        /// <summary>The clock of the token as it gives it (YYYYMMDDhhmmss00), empty - no clock</summary>
        public string? UtcTime { get; init; }

        [JsonIgnore]
        public string ProviderId { get; internal set; } = string.Empty;

        [JsonIgnore]
        public List<Key>? Keys { get; internal set; }

        public KeyStorage() { }

        public KeyStorage(string fileName, string providerId)
        {
            Id = fileName;
            ProviderId = providerId;
            Manufacturer = "SPECINFOSYSTEMS";
            Description = "FILE";
            Model = "FILE";
            Label = fileName;
            Serial = Path.GetFileName(fileName);
        }
    }

    private void CheckStorage(KeyStorageOpenMode requiredMode = KeyStorageOpenMode.RO)
    {
        CheckInit();

        if (OpenedKeyStorage is null)
            throw new UapkiException(0x1019, "STORAGE_NOT_OPEN");

        if (requiredMode == KeyStorageOpenMode.RW && OpenedKeyStorage.Mode == KeyStorageOpenMode.RO)
            throw new UapkiException(0x0412, "READONLY_SESSION");
    }

    private class KeyStoragesList
    {
        public List<KeyStorage>? Storages { get; init; }
    }

    public List<KeyStorage> GetKeyStorages(List<CmProvider>? providers = null)
    {
        CheckInit();

        var keyStorages = new List<KeyStorage>();

        providers ??= UapkiInfo!.Providers;

        foreach (var provider in providers)
        {
            if (!provider.SupportListStorages)
                continue;

            List<KeyStorage>? storages;
            try
            {
                storages = Call(Request("STORAGES", p => p.WriteString("provider", provider.Id)), jsonCtx.KeyStoragesList).Storages;
            }
            catch (UapkiException)
            {
                //  A provider that cannot list its storages now (no PKCS#11 module is loaded, a token fails) gives none:
                //  the storages of the other providers are still listed
                continue;
            }

            foreach (var storage in storages ?? new List<KeyStorage>())
            {
                storage.ProviderId = provider.Id;
                keyStorages.Add(storage);
            }
        }

        return keyStorages;
    }

    /// <summary>
    /// What a storage tells about itself, without opening it (the method STORAGE_INFO). The provider PKCS12 does not
    /// support it
    /// </summary>
    public KeyStorage GetKeyStorageInfo(string providerId, string storageId)
    {
        CheckInit();

        var storage = Call(Request("STORAGE_INFO", p =>
        {
            p.WriteString("provider", providerId);
            p.WriteString("storage", storageId);
        }), jsonCtx.KeyStorage);
        storage.ProviderId = providerId;
        return storage;
    }

    public class OpenedKeyStorageInfo
    {
        public KeyStorage Storage { get; internal set; } = new KeyStorage();
        public KeyStorageInfo StorageInfo { get; init; } = new KeyStorageInfo();
        public KeyStorageOpenMode Mode { get; init; }
    }

    //  .P12 and .PFX in any case of letters are written to as .p12 and .pfx are
    private static bool IsPkcs12Extension(string ext)
    {
        return ext.Equals(".p12", StringComparison.OrdinalIgnoreCase) || ext.Equals(".pfx", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The result of OPEN</summary>
    public class KeyStorageInfo
    {
        public string Id { get; init; } = string.Empty;
        public string Description { get; init; } = string.Empty;
        public string Manufacturer { get; init; } = string.Empty;
        public string Model { get; init; } = string.Empty;
        public string Serial { get; init; } = string.Empty;
        public string Label { get; init; } = string.Empty;
        /// <summary>The PKCS #11 module of the token</summary>
        public string? Module { get; init; }
        public List<MechanismInfo>? Mechanisms { get; init; }
        //  Certificates of the storage that were not read when it was opened (the library of version 3)
        public int? CertsNotRead { get; init; }
        //  The token has PIV slots: Key.PivSlot, GenerateKey(..., pivSlot)
        public bool Piv { get; init; }
    }

    public class OpenKeyStorageLoginParams
    {
        public uint? Partition { get; init; }
        public string? UserType { get; init; }
    }

    /// <summary>The parameters "openParams" of OPEN</summary>
    public class OpenKeyStorageExtParams
    {
        public string? DeviceType { get; init; }
        /// <summary>PKCS12, CREATE: how the new file is encrypted (by default as set at INIT)</summary>
        public PfxConfig? CreatePfx { get; init; }
        /// <summary>PKCS12: the file itself for the storage "file://memory" (see OpenKeyStorageInMemory)</summary>
        public byte[]? Bytes { get; init; }
    }

    private class OpenKeyStorageParams
    {
        public string? Provider { get; init; }
        public string? Storage { get; init; }
        public string? Password { get; init; }
        public string? Mode { get; init; }
        public string? Username { get; init; }
        public OpenKeyStorageExtParams? OpenParams { get; init; }
    }

    public void OpenKeyStorage(KeyStorage storage, string passwd, KeyStorageOpenMode mode, OpenKeyStorageLoginParams? loginParams = null, OpenKeyStorageExtParams? openParams = null)
    {
        if (OpenedKeyStorage is not null)
            CloseKeyStorage();

        //  A file of another format (JKS, PKCS #8) is only read
        if (mode == KeyStorageOpenMode.RW && storage.ProviderId == "PKCS12" && !IsPkcs12Extension(Path.GetExtension(storage.Id)))
            mode = KeyStorageOpenMode.RO;

        var parameters = new OpenKeyStorageParams()
        {
            Provider = storage.ProviderId,
            Storage = storage.Id,
            Password = passwd,
            Mode = mode.ToString(),
            Username = loginParams is not null ? JsonSerializer.Serialize(loginParams, jsonCtx.OpenKeyStorageLoginParams) : null,
            OpenParams = openParams
        };

        OpenedKeyStorage = new()
        {
            StorageInfo = Call(Request("OPEN", parameters, jsonCtx.OpenKeyStorageParams), jsonCtx.KeyStorageInfo),
            Storage = storage,
            Mode = (mode == KeyStorageOpenMode.RO) ? KeyStorageOpenMode.RO : KeyStorageOpenMode.RW
        };

        UpdateKeysInOpenedStorage(true);
    }

    public void OpenKeyStorage(string fileName, string passwd, KeyStorageOpenMode mode)
    {
        OpenKeyStorage(new KeyStorage(fileName, "PKCS12"), passwd, mode);
    }

    /// <summary>
    /// Opens a key file (PKCS #12, JKS, PKCS #8) given by its bytes; the storage is only read
    /// </summary>
    public void OpenKeyStorageInMemory(byte[] storageBytes, string passwd)
    {
        OpenKeyStorage(new KeyStorage("file://memory", "PKCS12"), passwd, KeyStorageOpenMode.RO, null, new OpenKeyStorageExtParams() { Bytes = storageBytes });
    }

    private class OpenKeyStorageRequest
    {
        public string? Method { get; init; }
        public OpenKeyStorageParams? Parameters { get; init; }
    }

    public string OpenKeyStorageCmd(string open_cmd)
    {
        if (OpenedKeyStorage is not null)
            CloseKeyStorage();

        var req = JsonSerializer.Deserialize(open_cmd, jsonCtx.OpenKeyStorageRequest) ?? throw new UapkiException(0x1003, "INVALID_JSON_FORMAT");
        var res = Process(open_cmd);
        using var response = JsonDocument.Parse(res);
        if (ErrorCodeOf(response) == 0)
        {
            if (req.Parameters?.Storage is null || req.Parameters?.Provider is null)
                throw UnexpectedResponse();

            OpenedKeyStorage = new OpenedKeyStorageInfo()
            {
                Storage = new KeyStorage(req.Parameters.Storage, req.Parameters.Provider),
                StorageInfo = ResultOf(response, jsonCtx.KeyStorageInfo) ?? throw UnexpectedResponse(),
                //  Without the mode the library opens a storage for reading and writing
                Mode = (req.Parameters.Mode == "RO") ? KeyStorageOpenMode.RO : KeyStorageOpenMode.RW
            };

            UpdateKeysInOpenedStorage(true);
        }

        return res;
    }

    public void CloseKeyStorage()
    {
        CheckStorage();

        //  The library forgets the storage even when its provider fails to close it (a token pulled out):
        //  the state here is cleared in any case, or no storage could be opened until the restart
        try
        {
            Call(Request("CLOSE"));
        }
        finally
        {
            OpenedKeyStorage = null;
            SelectedKey = null;
        }
    }

    public void ChangePassword(string newPassword)
    {
        CheckStorage(KeyStorageOpenMode.RW);

        Call(Request("CHANGE_PASSWORD", p => p.WriteString("newPassword", newPassword)));
    }
}
